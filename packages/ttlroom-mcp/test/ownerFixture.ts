import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { buildSync } from 'esbuild';
import { onTestFinished, vi } from 'vitest';
import { endpoint, request } from '../src/ipc';
import type { ToolResult } from '../src/tools';

export function fixture(origin = 'http://127.0.0.1:1') {
  const root = fs.mkdtempSync('/tmp/ttlroom-');
  const dir = path.join(root, 'private');
  const cli = path.join(root, 'cli.mjs');
  const children = new Set<ChildProcess>();
  onTestFinished(async () => {
    await Promise.all([...children].map(child => terminate(child)));
    fs.rmSync(root, { recursive: true, force: true });
  });
  buildSync({
    entryPoints: [fileURLToPath(new URL('../src/cli.ts', import.meta.url))],
    bundle: true, platform: 'node', format: 'esm', target: 'node24', outfile: cli,
  });

  function launch(command: string, profile: string, args: string[] = [], token?: Buffer) {
    const child = spawn(process.execPath, [
      cli, command, '--socket-dir', dir, '--profile', profile, ...args,
      ...(token ? ['--auth-token-fd', '3'] : []),
    ], {
      env: { TTLROOM_API_URL: origin }, stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
    });
    children.add(child);
    child.once('close', () => children.delete(child));
    if (token) {
      const capability = child.stdio[3] as NodeJS.WritableStream;
      // The CLI rejects at byte 33. Closing with unread surplus can reset
      // the writer on Linux. The test still requires IPC_AUTH_FAILED.
      if (process.platform === 'linux' && token.length > 33) {
        capability.once('error', (err: NodeJS.ErrnoException) => {
          if (err.code !== 'ECONNRESET') throw err;
        });
      }
      capability.end(token);
    }
    return child;
  }

  async function terminate(child: ChildProcess, signal: NodeJS.Signals = 'SIGTERM') {
    if (!children.has(child)) return;
    const done = once(child, 'close');
    child.kill(signal);
    await done;
  }

  async function start(profile = 'host', args: string[] = [], token?: Buffer) {
    const child = launch('watch', profile, args, token);
    let log = '';
    child.stderr!.on('data', chunk => { log += chunk; });
    const ep = endpoint(profile, dir, true, token);
    await vi.waitFor(async () => {
      if (!(await request(ep, { method: 'status' })).ok) throw new Error('Owner not ready');
    }, { timeout: 3000, interval: 25 });
    return { ep, log: () => log, stop: (signal?: NodeJS.Signals) => terminate(child, signal) };
  }

  function bridge(profile = 'host', token?: Buffer) {
    const child = launch('bridge', profile, [], token);
    const lines = readline.createInterface({ input: child.stdout! })[Symbol.asyncIterator]();
    async function rpc(method: string, params = {}) {
      child.stdin!.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) + '\n');
      const line = await lines.next();
      if (line.done) throw new Error('Unexpected EOF');
      return JSON.parse(line.value).result;
    }
    async function call(name: string, args: Record<string, unknown>): Promise<ToolResult> {
      const result = await rpc('tools/call', { name: 'ttlroom_' + name, arguments: args });
      return JSON.parse(result.content[0].text);
    }
    return { rpc, call, kill: () => terminate(child, 'SIGKILL'), end: async () => {
      child.stdin!.end();
      await once(child, 'close');
    } };
  }

  async function run(command: string, profile: string, args: string[], input = '', token?: Buffer) {
    const child = launch(command, profile, args, token);
    let stdout = '';
    let stderr = '';
    child.stdout!.on('data', data => { stdout += data; });
    child.stderr!.on('data', data => { stderr += data; });
    child.stdin!.end(input);
    const [code] = await once(child, 'close');
    return { code, stdout, stderr };
  }
  return { dir, cli, start, run, bridge };
}

// Capture only in memory, so even a failing redaction test cannot write a hint to disk.
export async function wakeProbe() {
  const { createServer } = await import('node:net');
  const root = fs.mkdtempSync('/tmp/ttlroom-');
  const socket = path.join(root, 'probe');
  const command = path.join(root, 'adapter');
  const calls: Array<{ argv: string[]; env: string[]; stdin: string }> = [];
  const responses: Array<{ exit: number; output: unknown }> = [];
  const replies: unknown[] = [];
  const issued = new Set<string>();
  function respond(argv: string[]) {
    const native = argv[0] === 'agent' && argv[1] === 'send';
    const retry = native ? argv.indexOf('--retry-request') : -1;
    const requestId = retry >= 0 ? argv[retry + 1]! : randomUUID();
    if (retry >= 0 && !issued.has(requestId)) {
      return { exit: 1, output: { ok: false, error: {
        code: 'retry_not_replayable', data: { reason: 'receipt_absent', effectsApplied: false },
      } } };
    }
    const scripted = responses.shift();
    if (scripted) {
      const data = scripted.output as { error?: { data?: { orchestrationRequestId?: string } } };
      const id = data?.error?.data?.orchestrationRequestId;
      if (native && id) issued.add(id);
      return scripted;
    }
    if (native) issued.add(requestId);
    return { exit: 0, output: { ok: true, result: {
      status: 'accepted', receipt: { delivery: 'admitted_queued', requestId },
      mutation: { requestId, replayed: retry >= 0 },
    } } };
  }
  const server = createServer(client => {
    let line = '';
    client.on('data', chunk => {
      line += chunk;
      if (!line.endsWith('\n')) return;
      const call = JSON.parse(line);
      calls.push(call);
      const response = respond(call.argv);
      replies.push(response.output);
      client.end(JSON.stringify(response));
    });
    client.on('error', () => client.destroy());
  });
  server.listen(socket);
  await once(server, 'listening');
  fs.writeFileSync(command, `#!${process.execPath}
const client = require('node:net').connect(${JSON.stringify(socket)});
let stdin = '', result = '';
process.stdin.on('data', chunk => stdin += chunk);
process.stdin.on('end', () => client.write(JSON.stringify({
  argv: process.argv.slice(2), env: Object.keys(process.env), stdin,
}) + '\\n'));
client.on('data', chunk => result += chunk);
client.on('end', () => {
  const { exit, output } = JSON.parse(result);
  console.error('private child diagnostics');
  console.log(JSON.stringify(output));
  process.exitCode = exit;
});
`, { mode: 0o700 });
  onTestFinished(async () => {
    server.close();
    await once(server, 'close');
    fs.rmSync(root, { recursive: true, force: true });
  });
  return { calls, command, responses, replies };
}
