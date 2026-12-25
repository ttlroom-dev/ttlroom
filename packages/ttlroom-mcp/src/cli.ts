import { publicHost, hostErrorMessage } from './publicHost.js';
import { closeSync, fstatSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { endpoint, IpcError, request, validateProfile } from './ipc.js';
import { parseWakeOptions, wakeFlags } from './wake.js';
import { watch } from './owner.js';
import { dispatchCliArgs } from './installSkill.js';
import { TTLRoomMcpServer } from './mcp.js';
import { attachStdioTransport } from './stdio.js';

function startStdioServer(server = new TTLRoomMcpServer()): void {
  const transport = attachStdioTransport(server);

  const cleanup = () => {
    transport.shutdown();
  };

  process.once('SIGINT', () => {
    cleanup();
    process.exit(0);
  });
  process.once('SIGTERM', () => {
    cleanup();
    process.exit(0);
  });
  process.once('exit', cleanup);
}

function main(): void {
  const command = process.argv[2];
  if (command === 'public-host') {
    const stop = new AbortController();
    process.once('SIGINT', () => stop.abort());
    process.once('SIGTERM', () => stop.abort());
    void publicHost(process.argv.slice(3), console.log, stop.signal).catch(error => {
      console.error(hostErrorMessage(error));
      process.exitCode = 1;
    });
    return;
  }
  if (command && ['watch', 'status', 'bridge', 'import-invite', 'export-invite'].includes(command)) {
    void runOwnerCommand(command).catch(error => {
      console.error(error instanceof IpcError ? error.message : 'IPC_REQUEST_FAILED');
      process.exitCode = 1;
    });
    return;
  }
  const exitCode = dispatchCliArgs(process.argv.slice(2), {
    stdout: (line) => {
      process.stdout.write(`${line}\n`);
    },
    stderr: (line) => {
      process.stderr.write(`${line}\n`);
    },
  });

  if (exitCode !== null) {
    process.exit(exitCode);
  }

  startStdioServer();
}

function readToken(value: string): Buffer {
  const fd = Number(value);
  if (!/^[0-9]+$/.test(value) || !Number.isSafeInteger(fd) || fd < 3) throw new IpcError('IPC_AUTH_FAILED');
  const scratch = Buffer.alloc(33);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFIFO() && !stat.isSocket() && !stat.isFile()) throw new IpcError('IPC_AUTH_FAILED');
    let pos = 0;
    try {
      while (pos < scratch.length) {
        const n = readSync(fd, scratch, pos, scratch.length - pos, null);
        if (!n) break;
        pos += n;
      }
    } finally {
      closeSync(fd);
    }
    if (pos !== 32) throw new IpcError('IPC_AUTH_FAILED');
    return Buffer.from(scratch.subarray(0, pos));
  } catch {
    throw new IpcError('IPC_AUTH_FAILED');
  } finally {
    scratch.fill(0);
  }
}

async function readInvite() {
  const inputStat = fstatSync(0);
  if (!inputStat.isFIFO() && !inputStat.isSocket()) throw new IpcError('PIPE_INVITE_ON_STDIN');
  let input = '';
  for await (const chunk of process.stdin.setEncoding('utf8')) {
    input += chunk;
    if (input.length > 8192) throw new IpcError('INVALID_INVITE');
  }
  const invite = input.trim();
  if (!invite || /\s/.test(invite)) throw new IpcError('INVALID_INVITE');
  return invite;
}

async function runOwnerCommand(command: string) {
  let options;
  try {
    options = parseArgs({
      args: process.argv.slice(3),
      options: {
        profile: { type: 'string' },
        'socket-dir': { type: 'string' },
        'auth-token-fd': { type: 'string' },
        ...wakeFlags,
        ...(command === 'watch' && { 'strict-custody': { type: 'boolean' } }),
        ...(command === 'import-invite' && { 'agent-label': { type: 'string' }, 'no-fetch': { type: 'boolean' } }),
        ...(command === 'export-invite' && { handle: { type: 'string' } }),
      },
    }).values;
  } catch {
    throw new IpcError('INVALID_ARGUMENT');
  }
  if (command !== 'watch' && Object.keys(options).some(name => name in wakeFlags)) throw new IpcError('INVALID_ARGUMENT');
  const fd = options['auth-token-fd'];
  const inherited = fd === undefined ? undefined : readToken(fd);
  process.once('exit', () => inherited?.fill(0));
  const locate = () => endpoint(options.profile ?? '', options['socket-dir'], command === 'watch', inherited);

  if (command === 'bridge') {
    // Resolve per call so a bridge can start before the owner or survive its restart.
    validateProfile(options.profile ?? '');
    startStdioServer(new TTLRoomMcpServer({
      executeTool: async (name, args) => {
        try {
          return await request(locate(), { method: 'call', name, args });
        } catch (error) {
          return { ok: false, error: error instanceof IpcError ? error.message : 'WATCH_DAEMON_UNAVAILABLE' };
        }
      },
    }));
    return;
  }
  const ep = locate();
  if (command === 'watch') {
    let wake;
    try { wake = parseWakeOptions(options); } catch { throw new IpcError('INVALID_ARGUMENT'); }
    const stop = await watch(ep, options['strict-custody'] === true, undefined, {
      ...wake,
      log: ({ event, profile, generation, sessionHandle, code }) => {
        process.stderr.write(JSON.stringify({ event, profile, generation, sessionHandle, code }) + '\n');
      },
    });
    let stopping = false;
    const shutdown = () => {
      if (stopping) return;
      stopping = true;
      void stop().then(() => process.exit(0), () => process.exit(1));
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }
  if (command === 'status') {
    const result = await request(ep, { method: 'status' });
    if (!result.ok) throw new IpcError(String(result.error));
    process.stdout.write(JSON.stringify(result) + '\n');
    return;
  }
  if (command === 'export-invite') {
    const output = fstatSync(1);
    if (!output.isFIFO() && !output.isSocket()) throw new IpcError('PIPE_INVITE_ON_STDOUT');
    if (typeof options.handle !== 'string') throw new IpcError('INVALID_ARGUMENT');
    const result = await request(ep, { method: 'export', sessionHandle: options.handle });
    if (!result.ok) throw new IpcError(String(result.error));
    process.stdout.write(String(result.inviteUrl) + '\n');
    return;
  }
  const result = await request(ep, { method: 'import', args: {
    inviteUrl: await readInvite(), agentLabel: options['agent-label'],
  } });
  if (!result.ok) throw new IpcError(String(result.error));
  process.stdout.write(JSON.stringify(result) + '\n');
}

main();
