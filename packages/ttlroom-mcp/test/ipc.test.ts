import { execFileSync, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { connect, createServer, type Socket } from 'node:net';
import { createHmac, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { expect, it, vi } from 'vitest';
import { generateDoorNonce } from '@ttlroom/crypto';
import { endpoint, IpcError, publish, request } from '../src/ipc';
import { watch } from '../src/owner';
import { TTLRoomToolExecutor } from '../src/tools';
import { fixture } from './ownerFixture';

it.each(['pq_e2ee', 'e2ee'])('rejects public rooms via %s join and owner import-invite', async encryptionMode => {
  const fetchFn = vi.fn(async () => Response.json({ canExtend: false, role: 'guest', encryptionMode }));
  const executor = new TTLRoomToolExecutor({ env: {}, fetchFn });
  const ep = endpoint('guest', fixture().dir, true);
  const stop = await watch(ep, false, executor, { enabled: false });
  try {
    const inviteUrl = 'https://ttlroom.dev/r/rm_PublicTestVector0001#g=' + generateDoorNonce() +
      (encryptionMode === 'pq_e2ee' ? '&p=' : '&k=') + generateDoorNonce();
    const rejection = { ok: false, error: 'PUBLIC_ROOM_JOIN_FORBIDDEN' };
    expect(await executor.execute('ttlroom_join', { inviteUrl })).toMatchObject(rejection);
    expect(await request(ep, { method: 'import', args: { inviteUrl } })).toMatchObject(rejection);
    expect(fetchFn).toHaveBeenCalledTimes(2);
  } finally { await stop(); }
});

it('restricts filesystem access, rejects wrong credentials and profiles and recovers stale sockets', async () => {
  const f = fixture();
  const { ep, stop } = await f.start();
  for (const file of [f.dir, path.dirname(ep.socket), ep.socket, ep.token]) {
    const stat = fs.lstatSync(file);
    expect(stat.mode & 0o777).toBe(stat.isDirectory() ? 0o700 : 0o600);
  }
  expect(fs.statSync(ep.token).size).toBe(32);
  expect(await request({ ...ep, inherited: randomBytes(32) }, { method: 'status' }))
    .toMatchObject({ error: 'IPC_AUTH_FAILED' });
  expect(await request({ ...ep, profile: 'other' }, { method: 'status' }))
    .toMatchObject({ error: 'IPC_PROFILE_MISMATCH' });
  expect((await f.run('watch', 'host', [])).stderr.trim()).toBe('PROFILE_ALREADY_RUNNING');
  const old = fs.readFileSync(ep.token);
  await stop('SIGKILL');
  expect(fs.existsSync(ep.socket)).toBe(true);
  const fresh = await f.start();
  expect(fs.readFileSync(ep.token).equals(old)).toBe(false);
  await fresh.stop('SIGINT');
  expect(fs.existsSync(ep.socket) || fs.existsSync(ep.token)).toBe(false);
  expect((await request(ep, { method: 'status' })).error).toBe('WATCH_DAEMON_UNAVAILABLE');
});

it('rejects unsafe directories, socket and credential symlinks, invalid profiles and byte overflow', async () => {
  const { dir } = fixture();
  for (const name of ['../a', '.', 'x'.repeat(65), '']) {
    expect(() => endpoint(name, dir, true)).toThrow('INVALID_PROFILE');
  }
  const prefix = '/tmp/é';
  expect(() => endpoint('a', prefix + 'x'.repeat(100 - Buffer.byteLength(prefix + '/a/ipc')), true))
    .toThrow('SOCKET_PATH_TOO_LONG');
  const ep = endpoint('a', dir, true);
  fs.symlinkSync(dir, path.join(dir, 'b'));
  expect(() => endpoint('b', dir, true)).toThrow('UNSAFE_IPC_PATH');
  for (const file of [ep.socket, ep.token, ep.exportToken]) {
    fs.symlinkSync('absent', file);
    await expect(watch(ep)).rejects.toThrow('UNSAFE_IPC_PATH');
    fs.unlinkSync(file);
  }
  fs.chmodSync(dir, 0o755);
  expect(() => endpoint('a', dir)).toThrow('UNSAFE_IPC_PATH');
});

it('supports a raw inherited 32-byte capability without a fallback auth file', async () => {
  const f = fixture();
  const token = randomBytes(32);
  const { ep } = await f.start('host', [], token);
  expect(fs.readdirSync(path.dirname(ep.socket))).toEqual(['ipc']);
  const guest = f.bridge('host', token);
  expect((await guest.rpc('initialize')).serverInfo.name).toBe('ttlroom-mcp');
  expect((await guest.rpc('resources/read', { uri: 'ttlroom://skill' })).contents[0].uri).toBe('ttlroom://skill');
  expect((await guest.call('close', {})).error).toBe('USER_CONFIRMATION_REQUIRED');
  await guest.end();
  expect((await f.bridge().call('close', {})).error).toBe('IPC_AUTH_FAILED');
});

it('rejects positional or flagged invites without echoing input', async () => {
  const f = fixture();
  for (const args of [['invalid-url'], ['--invite', 'invalid-url']]) {
    expect(await f.run('import-invite', 'host', args)).toEqual({ code: 1, stdout: '', stderr: 'INVALID_ARGUMENT — run ttlroom-mcp --help\n' });
  }
});

it('calls zeroAll on graceful owner shutdown', async () => {
  const f = fixture();
  const executor = new TTLRoomToolExecutor();
  const zero = vi.spyOn(executor.sessionStore, 'zeroAll');
  const stop = await watch(endpoint('a', f.dir, true), false, executor);
  await stop();
  expect(zero).toHaveBeenCalledOnce();
});

it('rejects non-sticky writable parents and symlinks above the private directory', () => {
  const { dir } = fixture();
  fs.symlinkSync(path.dirname(dir), dir);
  expect(() => endpoint('host', path.join(dir, 'alias'), true)).toThrow('UNSAFE_IPC_PATH');
  fs.unlinkSync(dir);
  fs.mkdirSync(dir);
  fs.chmodSync(dir, 0o777);
  expect(() => endpoint('host', path.join(dir, 'unsafe'), true)).toThrow('UNSAFE_IPC_PATH');
});

it('allows only one concurrent recovery of a stale socket and restores the process mask', async () => {
  const { ep, stop } = await fixture().start();
  await stop('SIGKILL');
  const mask = process.umask();
  const results = await Promise.allSettled([watch(ep), watch(ep)]);
  const winners = results.filter(result => result.status === 'fulfilled');
  try {
    expect(winners).toHaveLength(1);
    expect(results.find(result => result.status === 'rejected')?.reason.message).toBe('PROFILE_ALREADY_RUNNING');
    expect(process.umask()).toBe(mask);
    expect(fs.statSync(ep.socket).mode & 0o777).toBe(0o600);
    expect((await request(ep, { method: 'status' })).ok).toBe(true);
  } finally {
    await Promise.all(winners.map(winner => winner.value()));
  }
});

it('atomically replaces capabilities and rejects a FIFO or hardlink in place of the token', async () => {
  const { ep } = await fixture().start();
  const original = fs.openSync(ep.token, 'r');
  try {
    const previous = fs.fstatSync(original);
    const remove = publish(ep.token, randomBytes(32));
    expect(fs.statSync(ep.token).ino).not.toBe(previous.ino);
    expect(fs.statSync(ep.token).size).toBe(32);
    fs.linkSync(ep.token, ep.exportToken);
    expect((await request(ep, { method: 'status' })).error).toBe('IPC_AUTH_FAILED');
    fs.unlinkSync(ep.exportToken);
    remove();
    execFileSync('mkfifo', [ep.token]);
    expect((await request(ep, { method: 'status' })).error).toBe('IPC_AUTH_FAILED');
    fs.unlinkSync(ep.token);
  } finally {
    fs.closeSync(original);
  }
});

it('rejects short, overlong and invalid inherited descriptors as authentication failures', async () => {
  const f = fixture();
  const failure = { code: 1, stdout: '', stderr: 'IPC_AUTH_FAILED\n' };
  for (const length of [31, 33, 64]) {
    expect(await f.run('bridge', 'host', [], '', randomBytes(length))).toEqual(failure);
  }
  expect(await f.run('bridge', 'host', ['--auth-token-fd', '999999'])).toEqual(failure);
});

it('rejects regular-file stdin before parsing an invite', async () => {
  const f = fixture();
  await f.start();
  const fd = fs.openSync(f.cli, 'r');
  try {
    const result = spawnSync(process.execPath, [f.cli, 'import-invite', '--profile', 'host', '--socket-dir', f.dir], {
      stdio: [fd, 'pipe', 'pipe'], encoding: 'utf8', timeout: 3000,
    });
    expect(result.status).toBe(1);
    expect(result.stdout).toBe('');
    expect(result.stderr.trim()).toBe('PIPE_INVITE_ON_STDIN');
  } finally {
    fs.closeSync(fd);
  }
});

it('propagates authenticated dispatch errors and distinguishes local misses from relay failures', async () => {
  const ep = endpoint('host', fixture().dir, true);
  const executor = new TTLRoomToolExecutor();
  const execute = vi.spyOn(executor, 'execute');
  const stop = await watch(ep, false, executor);
  const call = (name: string) => request(ep, { method: 'call', name, args: {} });
  try {
    expect(await call('contact-idle')).toEqual({ ok: true });
    expect(await call('authorize-local')).toEqual({ ok: false, error: 'CONTACT_RESTRICTED' });
    execute.mockRejectedValueOnce(new IpcError('WATCH_DAEMON_UNAVAILABLE'));
    expect((await call('ttlroom_send')).error).toBe('WATCH_DAEMON_UNAVAILABLE');
    execute.mockRejectedValueOnce(new Error('private details'));
    expect(await call('ttlroom_send')).toEqual({ ok: false, error: 'IPC_REQUEST_FAILED' });
    expect((await request(ep, { method: 'call', name: 'ttlroom_send', args: null! })).error).toBe('INVALID_ARGUMENT');
    const remote = { ok: false, error: 'ROOM_NOT_FOUND', httpStatus: 404 };
    execute.mockResolvedValue(remote);
    expect(await call('ttlroom_send')).toEqual(remote);
    expect(await request(ep, { method: 'import', args: { fetchExisting: true } })).toEqual(remote);
    expect(execute.mock.lastCall?.[1].fetchExisting).toBe(false);
    execute.mockResolvedValue({ ok: false, error: 'ROOM_NOT_FOUND' });
    expect((await call('ttlroom_join')).error).toBe('ROOM_NOT_FOUND');
    expect((await call('ttlroom_create')).error).toBe('ROOM_NOT_FOUND');
    expect((await call('ttlroom_wait')).error).toBe('SESSION_NOT_FOUND');
  } finally {
    await stop();
  }
});

function hello(socket: Socket) {
  socket.write(JSON.stringify({ profile: 'host', nonce: randomBytes(32).toString('hex') }) + '\n');
  return once(socket, 'data');
}

it('rejects trailing bytes and bounds simultaneous incomplete handshakes', async () => {
  const { ep } = await fixture().start();
  const invalid = connect(ep.socket);
  invalid.write('{}\nextra');
  const [reply] = await once(invalid, 'data');
  expect(JSON.parse(reply).error).toBe('INVALID_ARGUMENT');
  await once(invalid, 'close');
  const pending: Socket[] = [];
  try {
    for (let i = 0; i < 32; i++) {
      const socket = connect(ep.socket);
      pending.push(socket);
      await hello(socket);
    }
    expect((await request(ep, { method: 'status' })).error).toBe('WATCH_BUSY');
  } finally {
    for (const socket of pending) socket.destroy();
  }
});

it('enforces a handshake deadline even when the client sends more bytes', async () => {
  const ep = endpoint('host', fixture().dir, true);
  const stop = await watch(ep);
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  const socket = connect(ep.socket);
  try {
    await hello(socket);
    vi.advanceTimersByTime(4000);
    // Linux can reset a Unix socket when the deadline discards unread input.
    // events.once('close') rejects on that error before observing the close.
    const errors: string[] = [];
    socket.on('error', (err: NodeJS.ErrnoException) => errors.push(err.code ?? 'unknown'));
    const closed = new Promise<void>(resolve => socket.once('close', () => resolve()));
    socket.write('{');
    await vi.advanceTimersByTimeAsync(999);
    expect(socket.destroyed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await closed;
    expect(socket.destroyed).toBe(true);
    if (errors.length) {
      expect(process.platform).toBe('linux');
      expect(errors).toEqual(['ECONNRESET']);
    }
  } finally {
    socket.destroy();
    vi.useRealTimers();
    await stop();
  }
});

// Simulate a stalled or malformed peer after verifying its real challenge proof.
async function replyAfterHello(reply: (socket: Socket) => void) {
  const key = randomBytes(32);
  const ep = endpoint('host', fixture().dir, true, key);
  const server = createServer(socket => {
    socket.on('error', () => socket.destroy());
    socket.once('data', bytes => {
      const nonce = randomBytes(32).toString('hex');
      const challenge = 'owner:host:' + JSON.parse(bytes.toString()).nonce + ':' + nonce;
      const proof = createHmac('sha256', key).update(challenge).digest('hex');
      socket.write(JSON.stringify({ nonce, proof }) + '\n');
      socket.once('data', () => reply(socket));
    });
  });
  server.listen(ep.socket);
  await once(server, 'listening');
  fs.chmodSync(ep.socket, 0o600);
  try {
    return await request(ep, { method: 'status' });
  } finally {
    server.close();
  }
}

it('bounds response size and elapsed time after hello and preserves pre-envelope errors', async () => {
  const failure = await replyAfterHello(socket => socket.end('{"error":"INVALID_ARGUMENT"}\n'));
  expect(failure.error).toBe('INVALID_ARGUMENT');
  const large = await replyAfterHello(socket => socket.end(JSON.stringify({ data: 'x'.repeat(1024 * 1024) }) + '\n'));
  expect(large.error).toBe('WATCH_DAEMON_UNAVAILABLE');
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const stalled = await replyAfterHello(() => vi.advanceTimersByTime(60_000));
    expect(stalled.error).toBe('WATCH_DAEMON_UNAVAILABLE');
  } finally {
    vi.useRealTimers();
  }
});

it('rejects truncated GCM tags and invalid ciphertext without deprecation warnings', async () => {
  const warning = vi.spyOn(process, 'emitWarning');
  try {
    for (const length of [16, 27, 48]) {
      const result = await replyAfterHello(socket => {
        socket.end(JSON.stringify({ data: randomBytes(length).toString('base64') }) + '\n');
      });
      expect(result.error).toBe('IPC_AUTH_FAILED');
    }
    expect(warning).not.toHaveBeenCalled();
  } finally {
    warning.mockRestore();
  }
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { resolve, promise };
}

function testSession() {
  return {
    roomId: 'rm_0123456789abcdef', role: 'host' as const, origin: 'http://127.0.0.1:1',
    keyBytes: randomBytes(32), token: randomBytes(32).toString('base64url'),
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(),
    expiresAtMs: Date.now() + 60_000, lastSeq: 0, ownSeqs: new Set<number>(), closed: false,
  };
}

it('aborts a pending long poll on shutdown while allowing a queued operation to finish', async () => {
  const ep = endpoint('host', fixture().dir, true);
  const session = testSession();
  const polling = deferred<AbortSignal>();
  const executor = new TTLRoomToolExecutor({
    fetchFn: async (_url, init) => {
      const signal = init!.signal!;
      polling.resolve(signal);
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    },
  });
  executor.sessionStore.set(session);
  const stop = await watch(ep, false, executor);
  const wait = request(ep, { method: 'call', name: 'ttlroom_wait', args: { roomId: session.roomId } });
  const signal = await polling.promise;
  const queued = deferred<void>();
  const release = deferred<void>();
  vi.spyOn(executor, 'execute').mockImplementationOnce(async () => {
    queued.resolve();
    await release.promise;
    return { ok: true };
  });
  const send = request(ep, { method: 'call', name: 'ttlroom_send', args: {} });
  await queued.promise;
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const shutdown = stop();
    expect(signal.aborted).toBe(true);
    expect((await wait).error).toBe('WATCH_DAEMON_UNAVAILABLE');
    await vi.advanceTimersByTimeAsync(1500);
    expect(session.closed).toBe(false);
    release.resolve();
    await shutdown;
    expect(session.closed).toBe(true);
    expect((await send).error).toBe('WATCH_DAEMON_UNAVAILABLE');
  } finally {
    release.resolve();
    vi.useRealTimers();
    await stop();
  }
});

it('wipes a session inserted by a create completing after the shutdown deadline', async () => {
  const ep = endpoint('host', fixture().dir, true);
  const executor = new TTLRoomToolExecutor();
  const session = testSession();
  const started = deferred<void>();
  const release = deferred<void>();
  vi.spyOn(executor, 'execute').mockImplementationOnce(async () => {
    started.resolve();
    await release.promise;
    executor.sessionStore.set(session);
    return { ok: true, roomId: session.roomId };
  });
  const stop = await watch(ep, false, executor);
  const create = request(ep, { method: 'call', name: 'ttlroom_create', args: {} });
  await started.promise;
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const shutdown = stop();
    await vi.advanceTimersByTimeAsync(5000);
    await shutdown;
    expect((await create).ok).toBe(false);
    release.resolve();
    await new Promise(resolve => setImmediate(resolve));
    expect(executor.sessionStore.size).toBe(0);
    expect(session.keyBytes.equals(Buffer.alloc(32))).toBe(true);
    expect(session.token).toBe('');
  } finally {
    release.resolve();
    vi.useRealTimers();
    await stop();
  }
});

it('isolates contact sessions and soft-closed handles across owner IPC methods', async () => {
  const { ContactManager } = await import('../src/contacts');
  const { RoomWatcher } = await import('../src/watcher');
  const ep = endpoint('contacts', fixture().dir, true);
  const executor = new TTLRoomToolExecutor({ env: {} });
  const origin = 'https://ttlroom.dev';
  const manager = new ContactManager({ load: () => [], close() {} } as unknown as import('../src/contactVault').Vault,
    origin, 'contacts', 'gen', executor);
  const stop = await watch(ep, true, executor, {}, () => manager);
  const roomId = 'rm_ContactRoomTest1', handle = '00000000-0000-4000-8000-000000000000';
  const session: import('../src/types').RoomSession = {
    roomId, origin, role: 'host', contact: 'alice', token: 'private', keyBytes: Buffer.alloc(32), ownSeqs: new Set(),
    lastSeq: 0, owner: { sessionHandle: handle, guestInviteUrl: 'private' }, createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 30000).toISOString(), expiresAtMs: Date.now() + 30000, closed: false,
  };
  session.owner!.watcher = new RoomWatcher(session, executor, { sessionHandle: handle, generation: 'gen', profile: 'contacts' }, {});
  executor.sessionStore.set(session);
  try {
    await manager.dispatch('id', 'ttlroom_wait', { roomId }, async () => ({ ok: true, untrustedMessages: [{ text: 'data' }] }));
    for (const closed of [false, true]) {
      if (closed) executor.sessionStore.retainClosedIfSame(session);
      expect(await request(ep, { method: 'status' })).toMatchObject({ sessions: 0, rooms: [], generation: expect.any(String) });
      for (const req of [
        { method: 'drain', handle, sessionHandle: 'x' }, { method: 'ack', handle, sessionHandle: 'x', batchId: 'batch' },
        { method: 'status', handle, sessionHandle: 'x' }, { method: 'resolveHandle', handle: 'x', sessionHandle: handle },
        { method: 'export', handle: 'x', sessionHandle: handle },
        { method: 'status', handle }, { method: 'status', roomId }, { method: 'drain', handle },
        { method: 'ack', roomId, batchId: 'batch' }, { method: 'export', sessionHandle: handle },
        { method: 'resolveHandle', sessionHandle: handle }, { method: 'import', args: { inviteUrl: 'url' } },
        { method: 'call', name: 'ttlroom_close', args: { sessionId: roomId } },
        { method: 'call', name: 'ttlroom_wait', args: { sessionHandle: handle } },
      ] as const) expect(await request(ep, req)).toMatchObject({ error: 'SESSION_NOT_FOUND' });
    }
  } finally { await stop(); }
});

it('admits 32 operations, refuses overload explicitly, then accepts control requests', async () => {
  const ep = endpoint('busy', fixture().dir, true);
  const executor = new TTLRoomToolExecutor();
  const release = deferred<void>();
  const execute = vi.spyOn(executor, 'execute').mockImplementation(async () => {
    await release.promise;
    return { ok: true };
  });
  const stop = await watch(ep, false, executor);
  try {
    const pending = Array.from({ length: 32 }, () => request(ep, { method: 'call', name: 'ttlroom_wait', args: {} }));
    await vi.waitFor(() => expect(execute).toHaveBeenCalledTimes(32));
    expect(await request(ep, { method: 'status' })).toMatchObject({ error: 'WATCH_BUSY', retryable: true });
    release.resolve();
    expect((await Promise.all(pending)).every(result => result.ok)).toBe(true);
    await vi.waitFor(async () => expect((await request(ep, { method: 'status' })).ok).toBe(true));
  } finally { release.resolve(); await stop(); }
});
