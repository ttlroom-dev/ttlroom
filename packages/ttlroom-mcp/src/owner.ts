import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type Socket } from 'node:net';
import { IpcError, lockStartup, prepareSocket, publish, serve, type Endpoint, type Request } from './ipc.js';
import { TTLRoomToolExecutor, type ToolResult } from './tools.js';
import { RoomWatcher, type WatchOptions } from './watcher.js';
import type { RoomSession } from './types.js';

const missing = {
  ok: false, error: 'SESSION_NOT_FOUND',
  message: 'No matching session. Established PQ sessions cannot recover after owner restart. Create a fresh room.',
};

export async function watch(
  ep: Endpoint, strictCustody = false, executor = new TTLRoomToolExecutor(), options: WatchOptions = {},
) {
  const generation = randomUUID();
  const key = ep.inherited ?? randomBytes(32);
  const exportKey = strictCustody ? randomBytes(32) : undefined;
  const { sessionStore } = executor;
  const clients = new Set<Socket>();
  const active = new Set<Promise<void>>();
  const waits = new AbortController();
  let stopping = false;
  let drained = false;

  function metadata(session: RoomSession) {
    return {
      ok: true, generation, sessionHandle: session.owner!.sessionHandle,
      roomId: session.roomId, mode: session.encryptionMode, role: session.role,
      expiresAt: new Date(session.expiresAtMs).toISOString(),
    };
  }

  async function dispatch(req: Request): Promise<ToolResult> {
    if (stopping) throw new IpcError('WATCH_DAEMON_UNAVAILABLE');
    switch (req.method) {
      case 'status':
      case 'drain':
      case 'ack': {
        if (req.method === 'status' && req.handle === undefined && req.roomId === undefined) {
          const rooms = [...sessionStore.watchers()].map(watcher => watcher.status());
          return { ok: true, profile: ep.profile, generation, sessions: rooms.length, strictCustody, rooms };
        }
        if (req.handle !== undefined && typeof req.handle !== 'string') throw new IpcError('INVALID_ARGUMENT');
        const session = typeof req.handle === 'string' ? sessionStore.resolveHandle(req.handle)
          : typeof req.roomId === 'string' ? sessionStore.get(req.roomId) : undefined;
        const watcher = session?.owner?.watcher;
        if (!watcher && (req.method === 'drain' || req.method === 'status')) {
          const end = sessionStore.watcherResult(req.roomId, req.handle);
          if (req.method === 'drain' || end?.reason === 'RELAY_ACCESS_LOST') return end ?? missing;
        }
        if (!watcher || (req.roomId !== undefined && req.roomId !== session?.roomId)) return missing;
        if (req.method === 'status') return { ok: true, profile: ep.profile, generation, ...watcher.status() };
        if (req.method === 'ack') return watcher.ack(req.batchId);
        return watcher.drain(req.ackBatchId);
      }
      case 'resolveHandle':
      case 'export': {
        if (typeof req.sessionHandle !== 'string') return missing;
        const session = sessionStore.resolveHandle(req.sessionHandle);
        if (!session) return missing;
        if (req.method === 'resolveHandle') return metadata(session);
        const inviteUrl = session.owner?.guestInviteUrl;
        return inviteUrl ? { ok: true, inviteUrl } : missing;
      }
      case 'call':
      case 'import':
        break;
      default:
        throw new IpcError('INVALID_ARGUMENT');
    }

    const name = req.method === 'import' ? 'ttlroom_join' : req.name;
    if (!req.args || typeof req.args !== 'object' || Array.isArray(req.args)) throw new IpcError('INVALID_ARGUMENT');
    if (name === 'ttlroom_call') throw new IpcError('INVALID_ARGUMENT');
    const importing = req.method === 'import';
    const joining = name === 'ttlroom_join';
    const creating = name === 'ttlroom_create';
    let args = joining ? { ...req.args, fetchExisting: false } : req.args;
    if (name === 'ttlroom_wait' && args.sessionHandle !== undefined) {
      if (typeof args.sessionHandle !== 'string' || args.roomId !== undefined) throw new IpcError('INVALID_ARGUMENT');
      const session = sessionStore.resolveHandle(args.sessionHandle);
      if (!session) return sessionStore.watcherResult(undefined, args.sessionHandle) ?? missing;
      args = { ...args, roomId: session.roomId };
    }
    const result = await executor.execute(name, args, { importing, waitSignal: waits.signal });
    if (stopping) {
      // Until the drain ends, queued sends and burns still need their keys.
      if (drained) sessionStore.zeroAll();
      throw new IpcError('WATCH_DAEMON_UNAVAILABLE');
    }
    if (!result.ok) {
      if (!joining && !creating && result.error === 'ROOM_NOT_FOUND' && result.httpStatus === undefined) return missing;
      return importing ? { ok: false, error: result.error, httpStatus: result.httpStatus } : result;
    }
    if (!creating && !joining) return result;
    if (joining && result.keyZeroed === true) {
      if (importing) return missing;
      const expired = result.roomStatus === 'expired';
      return {
        ...result, terminal: true,
        ...(result.wiped === true && {
          roomStatus: expired ? 'expired' : 'closed', reason: expired ? 'ROOM_EXPIRED' : 'ROOM_WIPED',
        }),
      };
    }
    const session = typeof result.roomId === 'string' && sessionStore.get(result.roomId);
    if (!session) return req.method === 'import' || name === 'ttlroom_create' ? missing : result;

    // The handle lives on this exact session instance, never on a reusable room ID.
    session.owner ??= { sessionHandle: randomUUID() };
    const watcher = session.owner.watcher ??= new RoomWatcher(session, executor, {
      generation, profile: ep.profile, sessionHandle: session.owner.sessionHandle,
    }, options);
    const initialDrain = joining && !importing && req.args.fetchExisting !== false && session.encryptionMode === 'e2ee';
    watcher.start(initialDrain);
    if (importing) return metadata(session);
    if (initialDrain) {
      const info = metadata(session);
      const batch = await watcher.drain();
      // The join result has an empty message list. Let the drain insert its own
      // list after the receipt so clients see the ID before the large payload.
      const { untrustedMessages, ...joined } = result;
      return batch.ok ? { ...joined, ...info, ...batch } : batch;
    }
    if (strictCustody && creating) {
      if (typeof result.guestInviteUrl !== 'string') throw new IpcError('IPC_REQUEST_FAILED');
      const { guestInviteUrl, guestPrompt, watchUrl, handoffInstructions, ...safe } = result;
      session.owner.guestInviteUrl = guestInviteUrl;
      return { ...safe, ...metadata(session) };
    }
    return { ...result, ...metadata(session) };
  }

  const server = createServer(socket => {
    if (stopping || clients.size >= 32 || active.size >= 32) {
      socket.destroy();
      return;
    }
    clients.add(socket);
    socket.once('close', () => clients.delete(socket));
    const work = serve(socket, ep.profile, key, exportKey, dispatch);
    active.add(work);
    void work.finally(() => active.delete(work));
  });
  const cleanup: Array<() => void> = [];
  const unlock = lockStartup(ep);
  try {
    await prepareSocket(ep);
    const oldMask = process.umask(0o177);
    try {
      server.listen(ep.socket);
    } finally {
      process.umask(oldMask);
    }
    await once(server, 'listening');
    cleanup.push(publish(ep.token, ep.inherited ? undefined : key));
    cleanup.push(publish(ep.exportToken, exportKey));
  } catch (error) {
    for (const remove of cleanup) remove();
    if (server.listening) server.close();
    if ((error as NodeJS.ErrnoException).code === 'EADDRINUSE') throw new IpcError('PROFILE_ALREADY_RUNNING');
    throw error;
  } finally {
    unlock();
  }

  options.log?.({ event: 'watch_started', profile: ep.profile, generation });
  return async function stop() {
    if (stopping) return;
    stopping = true;
    // Node unlinks the Unix socket on close. Retire credentials before releasing the name.
    try {
      for (const remove of cleanup) remove();
    } finally {
      server.close();
      waits.abort();
      let timer: NodeJS.Timeout | undefined;
      await Promise.race([
        Promise.allSettled([...active, ...Array.from(sessionStore.watchers(), watcher => watcher.stop())]),
        new Promise(resolve => { timer = setTimeout(resolve, 5000); }),
      ]);
      clearTimeout(timer);
      drained = true;
      for (const socket of clients) socket.destroy();
      key.fill(0);
      exportKey?.fill(0);
      sessionStore.zeroAll();
      options.log?.({ event: 'watch_stopped', profile: ep.profile, generation });
    }
  };
}
