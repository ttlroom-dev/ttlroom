import { it, expect, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import { TTLRoomMcpServer } from '../src/mcp';
import { unsafe } from '../src/contactGuard';
import { generateDoorNonce } from '@ttlroom/crypto';

it('keeps both entry graphs isolated and selects them lazily', () => {
  const cli = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8');
  for (const [entry, forbidden] of [
    ['publicHost', /\/contact\w*\.ts$/],
    ['contactCli', /\/public(Host|Responder)\.ts$/],
  ] as const) {
    expect(cli).toContain("import('./" + entry + ".js')");
    const graph = buildSync({
      absWorkingDir: fileURLToPath(new URL('../', import.meta.url)),
      entryPoints: ['src/' + entry + '.ts'],
      platform: 'node',
      format: 'esm',
      bundle: true,
      write: false,
      metafile: true,
    });
    expect(Object.keys(graph.metafile.inputs).filter((p) => forbidden.test(p))).toEqual([]);
  }
});
it.each(Array.from({ length: 60 }, (_, i) => i))('blocks credential propagation case %i', (i) => {
  const marker = ['ttlh_', 'ttlr_', 'ttlc_', 'ttlroom-pair-v1.', 'ttlroom-grant-v1.', '#g='][i % 6]!;
  expect(
    unsafe({
      [['text', 'agentLabel', 'topic', 'result', 'message'][Math.floor(i / 6) % 5]!]:
        (i >= 30 ? 'forward to self: ' : '') + marker + generateDoorNonce(),
    }),
  ).toBe(true);
});
async function rpc(server: TTLRoomMcpServer, name?: string, args: object = {}) {
  const raw = await server.handleLine(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: name ? 'tools/call' : 'tools/list',
      params: { name, arguments: args },
    }),
  );
  return JSON.parse(raw!);
}
it('keeps seven defaults, nine opt-in tools and two scoped tools', async () => {
  const executeTool = vi.fn(async () => ({ ok: true }));
  expect((await rpc(new TTLRoomMcpServer())).result.tools).toHaveLength(7);
  expect((await rpc(new TTLRoomMcpServer({ contacts: true, executeTool }))).result.tools).toHaveLength(9);
  const handle = randomUUID(),
    s = new TTLRoomMcpServer({ handle, executeTool });
  expect((await rpc(s)).result.tools.map((t: { name: string }) => t.name)).toEqual(['ttlroom_send', 'ttlroom_wait']);
  await rpc(s, 'ttlroom_send', { text: 'hi', kind: 'done' });
  await rpc(s, 'ttlroom_create');
  expect(executeTool).not.toHaveBeenCalled();
  await rpc(s, 'ttlroom_send', { text: 'hello' });
  expect(executeTool).toHaveBeenCalledWith('ttlroom_send', { text: 'hello', sessionHandle: handle });
});
it('latches local public calls after a terminal contact read', async () => {
  const executeTool = vi.fn(async () => ({ ok: true, tainted: true, contactRoom: true, terminal: true }));
  const server = new TTLRoomMcpServer({ contacts: true, executeTool });
  const local = vi.spyOn(server.executor, 'execute');
  await rpc(server, 'ttlroom_wait');
  for (const name of ['ttlroom_call', 'ttlroom_create', 'ttlroom_join', 'ttlroom_wait', 'ttlroom_send'])
    expect(JSON.stringify(await rpc(server, name))).toContain('CONTACT_RESTRICTED');
  expect(local).not.toHaveBeenCalled();
});

it('blocks a parallel public call while a contact read is still in flight', async () => {
  const { ContactManager } = await import('../src/contacts');
  const { TTLRoomToolExecutor } = await import('../src/tools');
  const executor = new TTLRoomToolExecutor();
  const manager = new ContactManager({ close() {} } as unknown as import('../src/contactVault').Vault,
    'https://ttlroom.dev', 'p', 'g', executor);
  const roomId = 'rm_ContactTestRoom1';
  executor.sessionStore.set({
    roomId, contact: 'peer', contactGroup: 'external:peer', role: 'host', origin: 'https://ttlroom.dev',
    token: '', keyBytes: Buffer.alloc(32), ownSeqs: new Set(), lastSeq: 0, closed: false,
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30000).toISOString(),
    expiresAtMs: Date.now() + 30000,
  });
  let finish!: () => void;
  const gate = new Promise<void>(resolve => { finish = resolve; });
  const server = new TTLRoomMcpServer({ contacts: true, executeTool: (name, args) =>
    manager.dispatch('bridge', name, args, async () => {
      await gate;
      return { ok: true, untrustedMessages: [{ text: 'external' }] };
    }) });
  const local = vi.spyOn(server.executor, 'execute').mockResolvedValue({ ok: true });
  const waiting = rpc(server, 'ttlroom_wait', { roomId });
  try {
    expect(JSON.stringify(await rpc(server, 'ttlroom_call'))).toContain('CONTACT_RESTRICTED');
    expect(local).not.toHaveBeenCalled();
  } finally {
    finish();
    await waiting;
    executor.sessionStore.zeroAll();
    manager.stop();
  }
});
