import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import { connect, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { isAllowedDarwinSystemSymlink } from './installSkill.js';
import { DEFAULT_MAX_FRAME_BYTES } from './mcp.js';
import type { ToolResult } from './tools.js';

export interface Endpoint {
  profile: string;
  socket: string;
  token: string;
  exportToken: string;
  inherited?: Buffer;
}

export class IpcError extends Error {}

function check(pathname: string, kind: 'directory' | 'file' | 'socket') {
  const stat = fs.lstatSync(pathname, { throwIfNoEntry: false });
  if (!stat) return undefined;
  const valid = kind === 'directory' ? stat.isDirectory()
    : kind === 'socket' ? stat.isSocket() : stat.isFile() && stat.nlink === 1;
  if (!valid || stat.uid !== process.getuid!() ||
      (stat.mode & 0o7777) !== (kind === 'directory' ? 0o700 : 0o600)) {
    throw new IpcError('UNSAFE_IPC_PATH');
  }
  return stat;
}

function checkAncestors(dir: string, root: string) {
  let current = path.parse(root).root;
  for (const part of dir.split(path.sep)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink() && stat.uid === 0 && isAllowedDarwinSystemSymlink(current, root)) {
      checkAncestors(path.resolve(path.dirname(current), fs.readlinkSync(current)), root);
      continue;
    }
    if (!stat.isDirectory() || (stat.uid !== 0 && stat.uid !== process.getuid!()) ||
        ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0)) {
      throw new IpcError('UNSAFE_IPC_PATH');
    }
  }
}

function privateDirectory(dir: string, create: boolean) {
  if (create && !check(dir, 'directory')) {
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  if (!check(dir, 'directory')) throw new IpcError('WATCH_DAEMON_UNAVAILABLE');
}

export function validateProfile(profile: string) {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(profile)) throw new IpcError('INVALID_PROFILE');
}

export function endpoint(profile: string, dir?: string, create = false, inherited?: Buffer): Endpoint {
  validateProfile(profile);
  const root = path.resolve(dir ?? path.join(process.env.XDG_RUNTIME_DIR || tmpdir(), 'ttlroom-mcp-' + process.getuid!()));
  const folder = path.join(root, profile);
  const socket = path.join(folder, 'ipc');
  if (Buffer.byteLength(socket) >= 100) throw new IpcError('SOCKET_PATH_TOO_LONG');
  checkAncestors(path.dirname(root), root);
  privateDirectory(root, create);
  privateDirectory(folder, create);
  return { profile, socket, token: path.join(folder, 'auth'), exportToken: path.join(folder, 'export'), inherited };
}

export function lockStartup(ep: Endpoint) {
  const lock = path.join(path.dirname(ep.socket), 'starting');
  try {
    fs.mkdirSync(lock, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new IpcError('PROFILE_ALREADY_RUNNING');
    throw error;
  }
  return () => fs.rmdirSync(lock);
}

export async function prepareSocket(ep: Endpoint) {
  const stat = check(ep.socket, 'socket');
  if (stat) {
    const probe = connect(ep.socket);
    try {
      await once(probe, 'connect');
      throw new IpcError('PROFILE_ALREADY_RUNNING');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ECONNREFUSED') throw error;
      if (check(ep.socket, 'socket')?.ino !== stat.ino) throw new IpcError('PROFILE_ALREADY_RUNNING');
      fs.unlinkSync(ep.socket);
    } finally {
      probe.destroy();
    }
  }
  check(ep.token, 'file');
  check(ep.exportToken, 'file');
}

// Replace stale capabilities only after winning bind. Never unlink a successor's file.
export function publish(pathname: string, key?: Buffer): () => void {
  const existing = check(pathname, 'file');
  if (!key) {
    if (existing) fs.unlinkSync(pathname);
    return () => {};
  }
  const tmp = pathname + '.tmp-' + randomBytes(12).toString('hex');
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, key);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, pathname);
  } catch (error) {
    fs.rmSync(tmp, { force: true });
    throw error;
  }
  const stat = check(pathname, 'file')!;
  return () => {
    if (check(pathname, 'file')?.ino === stat.ino) fs.unlinkSync(pathname);
  };
}

function readCapability(file: string) {
  try {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK ?? 0));
    try {
      const stat = fs.fstatSync(fd);
      if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== process.getuid!() ||
          (stat.mode & 0o7777) !== 0o600 || stat.size !== 32) throw new IpcError('IPC_AUTH_FAILED');
      const key = Buffer.alloc(32);
      if (fs.readSync(fd, key) !== key.length) {
        key.fill(0);
        throw new IpcError('IPC_AUTH_FAILED');
      }
      return key;
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    throw new IpcError('IPC_AUTH_FAILED');
  }
}

function proof(key: Buffer, role: string, challenge: string) {
  return createHmac('sha256', key).update(role + ':' + challenge).digest();
}

function verify(key: Buffer, role: string, challenge: string, value: unknown) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value) ||
      !timingSafeEqual(proof(key, role, challenge), Buffer.from(value, 'hex'))) {
    throw new IpcError('IPC_AUTH_FAILED');
  }
}

// Bind both payloads to this handshake. Even a forwarded socket cannot read or
// change arguments (including confirmations) or substitute an invite response.
function seal(key: Buffer, context: string, value: unknown) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(context));
  const body = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
  return { data: Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64') };
}

function openFrame(key: Buffer, context: string, data: unknown) {
  if (typeof data !== 'string') throw new IpcError('IPC_AUTH_FAILED');
  const bytes = Buffer.from(data, 'base64');
  if (bytes.length < 28) throw new IpcError('IPC_AUTH_FAILED');
  try {
    const cipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12), { authTagLength: 16 });
    cipher.setAAD(Buffer.from(context));
    cipher.setAuthTag(bytes.subarray(12, 28));
    const part = cipher.update(bytes.subarray(28));
    let tail: Buffer | undefined;
    let clear: Buffer | undefined;
    try {
      tail = cipher.final();
      clear = tail.length ? Buffer.concat([part, tail]) : part;
      return JSON.parse(clear.toString('utf8'));
    } finally {
      part.fill(0);
      tail?.fill(0);
      clear?.fill(0);
    }
  } catch {
    throw new IpcError('IPC_AUTH_FAILED');
  }
}

// Lockstep newline frames. A connection carries exactly one operation.
async function read(socket: Socket, limit = 1024) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) break;
    const newline = chunk.indexOf(10);
    if (newline < 0) {
      chunks.push(chunk);
      continue;
    }
    if (newline !== chunk.length - 1) throw new IpcError('INVALID_ARGUMENT');
    chunks.push(chunk.subarray(0, newline));
    const frame = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (frame && typeof frame === 'object' && !Array.isArray(frame)) return frame;
    break;
  }
  throw new IpcError('WATCH_DAEMON_UNAVAILABLE');
}

function write(socket: Socket, value: unknown) {
  socket.write(JSON.stringify(value) + '\n');
}

export type Request =
  | { method: 'status'; handle?: string; roomId?: string }
  | { method: 'drain'; handle?: string; roomId?: string; ackBatchId?: string }
  | { method: 'ack'; handle?: string; roomId?: string; batchId: string }
  | { method: 'resolveHandle' | 'export'; sessionHandle: string }
  | { method: 'call'; sessionHint?: string; bridgeId?: string; contacts?: boolean; name: string; args: Record<string, unknown> }
  | { method: 'import'; args: Record<string, unknown> };

export async function serve(socket: Socket, profile: string, key: Buffer, exportKey: Buffer | undefined,
  dispatch: (request: Request) => Promise<ToolResult>) {
  socket.on('error', () => socket.destroy());
  const handshake = setTimeout(() => socket.destroy(), 5000);
  let authenticatedContext: string | undefined;
  try {
    const hello = await read(socket);
    if (hello.profile !== profile) throw new IpcError('IPC_PROFILE_MISMATCH');
    if (typeof hello.nonce !== 'string' || !/^[0-9a-f]{64}$/.test(hello.nonce)) throw new IpcError('IPC_AUTH_FAILED');
    const nonce = randomBytes(32).toString('hex');
    const challenge = profile + ':' + hello.nonce + ':' + nonce;
    write(socket, { nonce, proof: proof(key, 'owner', challenge).toString('hex') });
    const envelope = await read(socket, 2 * DEFAULT_MAX_FRAME_BYTES);
    verify(key, 'client', challenge, envelope.proof);
    const frame = openFrame(key, 'request:' + challenge, envelope.data);
    authenticatedContext = 'response:' + challenge;
    clearTimeout(handshake);
    if (frame.request?.method === 'export') {
      if (!exportKey) throw new IpcError('IPC_AUTH_FAILED');
      verify(exportKey, 'export', challenge, frame.exportProof);
    }
    const result = await dispatch(frame.request);
    if (!socket.destroyed) write(socket, seal(key, authenticatedContext, result));
  } catch (error) {
    const payload = { ok: false, error: error instanceof IpcError ? error.message : 'IPC_REQUEST_FAILED' };
    if (!socket.destroyed) write(socket, authenticatedContext ? seal(key, authenticatedContext, payload) : payload);
  } finally {
    clearTimeout(handshake);
    socket.setTimeout(5000, () => socket.destroy());
    socket.end();
  }
}

export async function request(ep: Endpoint, request: Request): Promise<ToolResult> {
  let socket: Socket | undefined;
  let key: Buffer | undefined;
  let extra: Buffer | undefined;
  let deadline: NodeJS.Timeout | undefined;
  try {
    if (!check(ep.socket, 'socket')) throw new IpcError('WATCH_DAEMON_UNAVAILABLE');
    key = ep.inherited ?? readCapability(ep.token);
    if (request.method === 'export') extra = readCapability(ep.exportToken);
    socket = connect(ep.socket);
    socket.on('error', () => socket?.destroy());
    deadline = setTimeout(() => socket?.destroy(), 5000);
    const nonce = randomBytes(32).toString('hex');
    write(socket, { profile: ep.profile, nonce });
    const hello = await read(socket);
    if (hello.error === 'WATCH_BUSY') return { ok: false, error: 'WATCH_BUSY', retryable: true, nextAction: 'Wait for an operation to finish and retry.' };
    if (hello.error === 'IPC_PROFILE_MISMATCH') throw new IpcError(hello.error);
    const challenge = ep.profile + ':' + nonce + ':' + hello.nonce;
    verify(key, 'owner', challenge, hello.proof);
    clearTimeout(deadline);
    deadline = setTimeout(() => socket?.destroy(), 60_000);
    write(socket, {
      proof: proof(key, 'client', challenge).toString('hex'),
      ...seal(key, 'request:' + challenge, {
        exportProof: extra && proof(extra, 'export', challenge).toString('hex'),
        request: request.method === 'call' && request.args?.claimWake === true
          ? { ...request, sessionHint: process.env.ORCA_AGENT_SESSION_ID } : request,
      }),
    });
    const response = await read(socket, 4 * DEFAULT_MAX_FRAME_BYTES);
    if (typeof response.data !== 'string' && typeof response.error === 'string') {
      throw new IpcError(response.error);
    }
    return openFrame(key, 'response:' + challenge, response.data);
  } catch (error) {
    return { ok: false, error: error instanceof IpcError ? error.message : 'WATCH_DAEMON_UNAVAILABLE' };
  } finally {
    clearTimeout(deadline);
    if (!ep.inherited) key?.fill(0);
    extra?.fill(0);
    socket?.destroy();
  }
}
