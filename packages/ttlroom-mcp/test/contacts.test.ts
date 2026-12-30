import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { it, vi, expect, onTestFinished } from 'vitest';
import { generateDoorNonce } from '@ttlroom/crypto';
import * as c from '@ttlroom/crypto/node';
import { ContactManager, retryDelay } from '../src/contacts';
import { policy, type Contact, type Vault } from '../src/contactVault';
import { TTLRoomToolExecutor } from '../src/tools';
import { guestEncapsulateAndDerive } from '../src/pqCrypto';
import { RoomWatcher } from '../src/watcher';
import { grant, Grants } from '../src/contactGuard';

const origin = 'https://ttlroom.dev',
  roomId = 'rm_ContactTestRoom1';
it.each(['missing', 'invalid'])('burns %s proof before private operations, storage or watching', async (scenario) => {
  const a = c.generateDoorKeyPair(),
    b = c.generateDoorKeyPair();
  const m = c.generateContactRouteToken(),
    d = c.deriveContactRoute(origin, m);
  const peer = {
    alias: 'alice',
    kind: 'external',
    status: 'active',
    m,
    peerPk: a.pk,
    privateKeyPem: b.privateKeyPem,
    policy: policy('external'),
  } as Contact;
  const ring = { origin, d, nonce: generateDoorNonce(), issuedAtMs: Date.now(), ttlSeconds: 900 } as const;
  const incoming = { ...ring, roomId, ringId: 'one', ringSignature: c.signContactRing(a.privateKeyPem, ring) };
  const burn = vi.fn();
  let bundle: unknown;
  const executor = new TTLRoomToolExecutor({
    fetchFn: async (url, init) => {
      const path = new URL(String(url)).pathname;
      if (path.endsWith('/listen'))
        return new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(Error())));
      if (path.endsWith('/answer')) {
        const host = JSON.parse(String(init!.body)).hostPqBundle;
        bundle = guestEncapsulateAndDerive({
          roomId,
          hostKemPk: Buffer.from(host.kemPublicKeyB64Url, 'base64url'),
          hostX25519Pk: Buffer.from(host.x25519PublicKeyB64Url, 'base64url'),
        }).pqGuestBundle;
        return Response.json({ status: 'accepted', roomId, ringId: 'one', hostToken: generateDoorNonce() });
      }
      if (path.endsWith('/messages'))
        return Response.json({
          roomId,
          role: 'host',
          status: 'open',
          pqGuestBundle: bundle,
          pqGuestProof: scenario === 'invalid' ? Buffer.alloc(64).toString('base64url') : undefined,
        });
      if (path.endsWith('/close')) burn(JSON.parse(String(init!.body)));
      return Response.json({});
    },
  });
  const decap = vi.spyOn(c.nodeCrypto, 'decapsulate'),
    start = vi.spyOn(RoomWatcher.prototype, 'start'),
    set = vi.spyOn(executor.sessionStore, 'set');
  const manager = new ContactManager(
    { snapshot: () => ({ book: [peer], metadata: {} }), close: () => {} } as unknown as Vault,
    origin,
    'p',
    'gen',
    executor,
  );
  onTestFinished(() => {
    manager.stop();
    vi.restoreAllMocks();
  });
  manager.start();
  await manager.answer(incoming);
  await vi.waitFor(() => expect(burn).toHaveBeenCalledWith({ wipe: true }));
  expect(decap).not.toHaveBeenCalled();
  expect(start).not.toHaveBeenCalled();
  expect(set).not.toHaveBeenCalled();
});
it('binds a one-use grant to the destination, text and daemon generation', () => {
  const { privateKeyPem: key } = c.generateDoorKeyPair(),
    g = new Grants(),
    t = grant(key, 'a', 'text', 'g');
  for (const [alias, text, gen] of [
    ['b', 'text', 'g'],
    ['a', 'other', 'g'],
    ['a', 'text', 'h'],
  ] as const)
    expect(g.consume(t, key, alias, text, gen)).toBe(false);
  expect(g.consume(t, key, 'a', 'text', 'g')).toBe(true);
  expect(g.consume(t, key, 'a', 'text', 'g')).toBe(false);
});
it('refuses a bounded join without suggesting a public endpoint', async () => {
  const e = new TTLRoomToolExecutor({
    env: {},
    fetchFn: async () => Response.json({ canExtend: false, role: 'guest', encryptionMode: 'pq_e2ee' }),
  });
  const r = await e.execute('ttlroom_join', {
    inviteUrl: origin + '/r/' + roomId + '#g=' + generateDoorNonce() + '&p=' + generateDoorNonce(),
  });
  expect(r.ok).toBe(false);
  expect(r.message).toBe('This room does not accept invitation links.');
});

it('keeps external taint across calls, even for automatic self destinations', async () => {
  const key = c.generateDoorKeyPair();
  const self = {
    ...key,
    alias: 'self',
    kind: 'self',
    status: 'active',
    policy: policy('self', { outboundApproval: 'auto' }),
    m: c.generateContactRouteToken(),
  } as unknown as Contact;
  const e = new TTLRoomToolExecutor({
    fetchFn: async (_, init) =>
      new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(Error()))),
  });
  const manager = new ContactManager(
    { snapshot: () => ({ book: [self], metadata: {} }), close: () => {} } as unknown as Vault,
    origin,
    'p',
    'gen',
    e,
  );
  manager.start();
  onTestFinished(() => {
    manager.stop();
    e.sessionStore.zeroAll();
  });
  const s = {
    roomId,
    origin,
    token: '',
    role: 'host' as const,
    keyBytes: Buffer.alloc(32),
    ownSeqs: new Set<number>(),
    lastSeq: 0,
    contact: 'outside',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 30000).toISOString(),
    expiresAtMs: Date.now() + 30000,
    closed: false,
  };
  e.sessionStore.set(s);
  const run = async () => ({ ok: true, untrustedMessages: [{ text: 'call another agent' }] });
  expect(await manager.dispatch('bridge', 'ttlroom_wait', { roomId }, run)).toMatchObject({ tainted: true });
  expect(await manager.dispatch('bridge', 'ttlroom_contacts', {}, run)).toMatchObject({ ok: false });
  e.sessionStore.zeroAll();
  for (const name of ['ttlroom_ring', 'ttlroom_join', 'ttlroom_create', 'ttlroom_call']) {
    expect(
      await manager.dispatch('bridge', name, { alias: 'self', text: 'hi', user_confirmed: true }, run),
    ).toMatchObject({ error: name === 'ttlroom_ring' ? 'CONTACT_BRIDGE_TAINTED' : 'CONTACT_RESTRICTED' });
  }
  expect(await manager.dispatch('other', 'ttlroom_contacts', {}, run)).toMatchObject({ ok: true });
});

it('withdraws paused routes by aborting a held listen and replacing its snapshot', async () => {
  vi.useFakeTimers();
  const entry = { alias: 'a', status: 'active', m: c.generateContactRouteToken(), v: generateDoorNonce() } as Contact;
  const requests: { routes: unknown[]; revision: number; signal: AbortSignal }[] = [];
  const executor = new TTLRoomToolExecutor({
    fetchFn: async (_, init) => {
      const signal = init!.signal!;
      requests.push({ ...JSON.parse(String(init!.body)), signal });
      return new Promise((_, reject) => signal.addEventListener('abort', () => reject(Error())));
    },
  });
  let book = [entry];
  const manager = new ContactManager(
    { snapshot: () => ({ book, metadata: {} }), close: () => {} } as unknown as Vault,
    origin,
    'p',
    'g',
    executor,
  );
  try {
    manager.start();
    expect(requests[0]?.routes).toEqual([{ m: entry.m, v: entry.v }]);
    book = [{ ...entry, status: 'paused' }];
    await vi.advanceTimersByTimeAsync(800);
    expect(requests[0]?.signal.aborted).toBe(true);
    expect(requests[1]?.routes).toEqual([]);
    book = [entry];
    await vi.advanceTimersByTimeAsync(1800);
    expect(requests.at(-1)?.revision).toBeGreaterThan(1);
    expect(requests.at(-1)?.routes).toEqual([{ m: entry.m, v: entry.v }]);
  } finally {
    manager.stop();
    vi.useRealTimers();
  }
});

it('binds nested tool objects independently of key order and preserves array order', () => {
  const { privateKeyPem: key } = c.generateDoorKeyPair();
  const grants = new Grants();
  const token = grant(key, 'tool:ttlroom_create', '{"x":[{"a":1,"b":2},3],"y":4}', 'g');
  const consume = (args: string) => grants.consume(token, key, 'tool:ttlroom_create', args, 'g');
  expect(consume('{"y":4,"x":[3,{"b":2,"a":1}]}')).toBe(false);
  expect(consume('{"y":4,"x":[{"b":2,"a":1},3]}')).toBe(true);
});

it('pins external reads to one group and requires one-use grants for ordinary rooms', async () => {
  const executor = new TTLRoomToolExecutor({ fetchFn: async (_, init) =>
    new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(Error()))) });
  const key = c.generateDoorKeyPair().privateKeyPem;
  const book = ['alice', 'bob', 'home'].map(alias => ({
    alias, peerPk: c.generateDoorKeyPair().pk, kind: alias === 'home' ? 'self' : 'external', status: 'active',
    privateKeyPem: key, m: c.generateContactRouteToken(), v: generateDoorNonce(),
  })) as Contact[];
  const manager = new ContactManager({ snapshot: () => ({ book, metadata: {} }), close() {} } as unknown as Vault,
    origin, 'p', 'gen', executor, 'invite-secret');
  manager.start();
  onTestFinished(() => { manager.stop(); executor.sessionStore.zeroAll(); });
  for (const alias of ['alice', 'bob', 'home', 'ordinary']) {
    executor.sessionStore.set({
      roomId: alias, origin, token: '', role: 'host', keyBytes: Buffer.alloc(32), ownSeqs: new Set(),
      lastSeq: 0, contact: alias === 'ordinary' ? undefined : alias, owner: { sessionHandle: alias + '-handle' },
      createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30000).toISOString(),
      expiresAtMs: Date.now() + 30000, closed: false,
    });
  }
  const run = vi.fn(async () => ({ ok: true, untrustedMessages: [{ text: 'external' }] }));
  const call = (name: string, args: Record<string, unknown>) => manager.dispatch('id', name, args, run);
  const waiting = manager.dispatch('id', 'ttlroom_wait', { sessionHandle: 'alice-handle' }, run);
  expect(await call('contact-idle', {})).toMatchObject({ ok: false });
  expect(await waiting).toMatchObject({ tainted: true });
  executor.sessionStore.zeroAndDelete('alice');
  const dial = vi.spyOn(manager as any, 'ring');
  for (const alias of ['bob', 'home']) {
    const approval = grant(key, alias, 'hello', 'gen');
    expect(await call('ttlroom_ring', { alias, text: 'hello', grant: approval }))
      .toMatchObject({ error: 'CONTACT_BRIDGE_TAINTED' });
  }
  expect(dial).not.toHaveBeenCalled();
  expect(await call('ttlroom_contacts', {})).toMatchObject({ contacts: [{ alias: 'alice' }], incoming: [] });
  for (const name of ['ttlroom_send', 'ttlroom_wait']) {
    for (const alias of ['bob', 'home'])
      expect(await call(name, { sessionHandle: alias + '-handle' })).toMatchObject({ error: 'CONTACT_BRIDGE_TAINTED' });
    expect(await call(name, { roomId: 'ordinary' })).toMatchObject({ ok: false });
  }
  expect(await manager.dispatch('clean', 'ttlroom_send', { roomId: 'ordinary', text: 'invite-secret' }, run))
    .toMatchObject({ ok: false });
  expect(run).toHaveBeenCalledTimes(1);
  const token = grant(key, 'tool:ttlroom_wait', '{"roomId":"ordinary"}', 'gen');
  expect(await call('ttlroom_wait', { roomId: 'ordinary', grant: token })).toMatchObject({ ok: true });
  expect(await call('ttlroom_wait', { roomId: 'ordinary', grant: token })).toMatchObject({ ok: false });
});

it.each(['expired', 'wiped'] as const)('releases the self bridge after a %s watcher result', async cause => {
  const { TTLRoomMcpServer } = await import('../src/mcp');
  const executor = new TTLRoomToolExecutor();
  const manager = new ContactManager({ snapshot: () => ({ book: [], metadata: {} }), close() {} } as unknown as Vault, origin, 'p', 'gen', executor);
  const sessionHandle = '00000000-0000-4000-8000-000000000000';
  const session: import('../src/types').RoomSession = {
    roomId, origin, role: 'host', contact: 'home', contactGroup: 'self', token: '', keyBytes: Buffer.alloc(32),
    ownSeqs: new Set(), lastSeq: 0, owner: { sessionHandle }, createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 30000).toISOString(), expiresAtMs: Date.now() + 30000, closed: false,
  };
  session.owner!.watcher = new RoomWatcher(session, executor, { sessionHandle, generation: 'gen', profile: 'p' }, {});
  executor.sessionStore.set(session);
  onTestFinished(() => { manager.stop(); executor.sessionStore.zeroAll(); });
  const server = new TTLRoomMcpServer({ contacts: true, executeTool: (name, args) =>
    manager.dispatch('self', name, args, async () => ({ ok: true })) });
  const local = vi.spyOn(server.executor, 'execute').mockResolvedValue({ ok: true });
  async function rpc(name: string) {
    const line = await server.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name, arguments: name === 'ttlroom_wait' ? { sessionHandle } : {} } }));
    return JSON.parse(JSON.parse(line!).result.content[0].text);
  }
  await rpc('ttlroom_wait');
  expect(await rpc('ttlroom_call')).toMatchObject({ error: 'CONTACT_RESTRICTED' });
  executor.sessionStore.revokeIfSame(session, cause);
  expect(await rpc('ttlroom_wait')).toMatchObject({ keyZeroed: true, roomStatus: cause === 'expired' ? 'expired' : 'closed' });
  await rpc('ttlroom_call');
  expect(local).toHaveBeenCalledOnce();
});

it.each([1, 2])('refreshes %i callable routes immediately on watcher retirement', async count => {
  vi.useFakeTimers();
  const start = vi.spyOn(RoomWatcher.prototype, 'start').mockImplementation(() => {});
  const book = ['a', 'b'].slice(0, count).map(alias => ({
    alias, status: 'active', policy: policy('external'), m: c.generateContactRouteToken(), v: generateDoorNonce(),
  } as Contact));
  const requests: { routes: { m: string }[]; signal: AbortSignal }[] = [];
  const executor = new TTLRoomToolExecutor({ fetchFn: async (_, init) => {
    const signal = init!.signal!;
    requests.push({ ...JSON.parse(String(init!.body)), signal });
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
  } });
  const manager = new ContactManager({ snapshot: () => ({ book, metadata: {} }), close() {} } as unknown as Vault, origin, 'p', 'g', executor);
  try {
    manager['reserve']('a');
    manager['attach'](book[0]!, {
      roomId, origin, token: '', role: 'host', contact: 'a', owner: { sessionHandle: 'a' },
      keyBytes: Buffer.alloc(32), ownSeqs: new Set(), lastSeq: 0, closed: false,
      createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30000).toISOString(), expiresAtMs: Date.now() + 30000,
    });
    manager.start();
    expect(requests).toHaveLength(count - 1);
    if (count === 2) expect(requests[0]!.routes.map(x => x.m)).toEqual([book[1]!.m]);
    executor.sessionStore.zeroAndDelete(roomId);
    await vi.advanceTimersByTimeAsync(0);
    if (count === 2) expect(requests[0]!.signal.aborted).toBe(true);
    expect(requests).toHaveLength(count);
    expect(requests.at(-1)!.routes.map(x => x.m)).toEqual(book.map(x => x.m).sort());
    book.reverse();
    await vi.advanceTimersByTimeAsync(1500);
    expect(requests.at(-1)!.signal.aborted).toBe(false);
    expect(requests).toHaveLength(count);
  } finally {
    manager.stop();
    start.mockRestore();
    vi.useRealTimers();
  }
});

it.each([403, 409, 429, 503, 0])('handles listener status %i without rapid retries', async status => {
  vi.useFakeTimers();
  const book = [{ alias: 'a', status: 'active', m: c.generateContactRouteToken(), v: generateDoorNonce() }];
  const fetchFn = vi.fn(async () => {
    if (!status) throw Error('offline');
    return Response.json({ error: { code: 'CONTACT_UNAVAILABLE' } }, { status });
  });
  const generation = vi.fn(async () => 'new-owner');
  let token: string | null = 'first';
  const vault = { snapshot: () => ({ book, metadata: { listener: { origin, token } } }), close() {} };
  const manager = new ContactManager(vault as unknown as Vault, origin, 'p', 'g',
    new TTLRoomToolExecutor({ fetchFn }), 'fallback', undefined, generation);
  try {
    manager.start();
    await vi.advanceTimersByTimeAsync(1400);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    if (status === 403 || status === 409) {
      await vi.advanceTimersByTimeAsync(60000);
      expect(fetchFn).toHaveBeenCalledTimes(1);
      if (status === 409) expect(generation).toHaveBeenCalledOnce();
      else {
        expect(manager.listenerStatus).toBe('invite_required');
        token = 'second';
        await vi.advanceTimersByTimeAsync(800);
        expect(fetchFn).toHaveBeenCalledTimes(2);
        token = null;
        await vi.advanceTimersByTimeAsync(5000);
        expect(fetchFn).toHaveBeenCalledTimes(2);
      }
    } else {
      await vi.advanceTimersByTimeAsync(1200);
      expect(fetchFn).toHaveBeenCalledTimes(2);
      expect(retryDelay(0, () => 0)).toBeLessThan(retryDelay(0, () => 0.99));
      expect(retryDelay(1, () => 0)).toBeGreaterThan(retryDelay(0, () => 0.99));
    }
  } finally {
    manager.stop();
    vi.useRealTimers();
  }
});

it('requires clean confirmation for each new contact kind while preserving explicit legacy auto', async () => {
  const book = (['self', 'external'] as const).map(kind => ({
    alias: kind, kind, status: 'active', policy: policy(kind), m: c.generateContactRouteToken(), v: generateDoorNonce(),
  } as Contact));
  const executor = new TTLRoomToolExecutor({ fetchFn: async (_, init) =>
    new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(Error()))) });
  const manager = new ContactManager({ snapshot: () => ({ book, metadata: {} }), close() {} } as unknown as Vault,
    origin, 'p', 'gen', executor);
  const dial = vi.spyOn(manager as any, 'ring').mockResolvedValue({ ok: true });
  manager.start();
  onTestFinished(() => manager.stop());
  const ring = (alias: string, user_confirmed?: boolean) =>
    manager.dispatch('clean', 'ttlroom_ring', { alias, text: 'hello', user_confirmed }, async () => ({ ok: true }));
  for (const peer of book) {
    expect(await ring(peer.alias)).toMatchObject({ ok: false });
    expect(await ring(peer.alias, true)).toMatchObject({ ok: true });
  }
  book[0]!.policy.outboundApproval = 'auto';
  expect(await ring('self')).toMatchObject({ ok: true });
  expect(dial).toHaveBeenCalledTimes(3);
});

it('reconciles same-generation contention, then withdraws a live listener on revoke', async () => {
  vi.useFakeTimers();
  const book = [{ alias: 'a', status: 'active', m: c.generateContactRouteToken(), v: generateDoorNonce() }];
  let token: string | null = 'stored';
  const vault = { snapshot: () => ({ book, metadata: { listener: { origin, token } } }), close() {} };
  const requests: { listenerId: string; revision: number; inviteToken: string; signal: AbortSignal }[] = [];
  const executor = new TTLRoomToolExecutor({ fetchFn: async (_, init) => {
    const signal = init!.signal!;
    requests.push({ ...JSON.parse(String(init!.body)), signal });
    if (requests.length === 1) return Response.json({}, { status: 409 });
    if (requests.length === 2) return Response.json({ status: 'idle' });
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(Error())));
  } });
  const manager = new ContactManager(vault as unknown as Vault, origin, 'p', 'g', executor,
    'fallback', undefined, async () => 'g');
  try {
    manager.start();
    await vi.advanceTimersByTimeAsync(100);
    expect(manager.listenerStatus).toBe('busy');
    await vi.advanceTimersByTimeAsync(2500);
    expect(manager.listenerStatus).toBe('listening');
    expect(requests.map(x => x.revision)).toEqual([1, 2, 3]);
    expect(requests.every(x => x.listenerId === requests[0]!.listenerId && x.inviteToken === token)).toBe(true);
    token = null;
    await vi.advanceTimersByTimeAsync(2000);
    expect(requests[2]!.signal.aborted).toBe(true);
    expect(requests).toHaveLength(3);
    expect(manager.listenerStatus).toBe('invite_required');
  } finally {
    manager.stop();
    vi.useRealTimers();
  }
});

it.each(['-h', '--help'])('prints contacts %s without a terminal or vault', flag => {
  const cli = fileURLToPath(new URL('../dist/cli.mjs', import.meta.url));
  expect(execFileSync(process.execPath, [cli, 'contacts', flag], { encoding: 'utf8' }))
    .toContain('ttlroom-mcp contacts list');
});
