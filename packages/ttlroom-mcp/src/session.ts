import { zeroBuffer } from './crypto.js';
import { zeroPqSessionState } from './pqCrypto.js';
import { UNTRUSTED_PEER_SECURITY_NOTICE, type CreateRoomMode, type RoomSession } from './types.js';

/**
 * Maximum safe 32-bit signed delay for Node.js setTimeout (~24.8 days).
 * Longer TTLs re-arm safely when the capped timer wakes up.
 */
export const MAX_TIMER_DELAY_MS = 0x7fffffff;

const MAX_EXPIRED_TOMBSTONES = 256;
const MAX_CLOSED_GUESTS = 256;

export type ClosedRoomHandle = {
  roomId: string;
  closed: true;
} & ({ origin: string; mode: CreateRoomMode; hostToken: string } | { hostToken?: never });

interface ClosedEntry {
  handle: ClosedRoomHandle;
  expiresAtMs: number;
  expired: ExpiredSessionMetadata;
}

export interface RoomSessionStoreOptions {
  nowFn?: () => number;
}

export interface ExpiredSessionMetadata {
  roomId: string;
  lastSeq: number;
  expiresAt: string;
}

// Never retain the session, watcher, invite or message arrays in a terminal record.
interface WatchEnd {
  handle: string;
  roomId: string;
  cause: 'closed' | 'expired' | 'wiped';
  nextSeq: number;
  acknowledgedSeq: number;
  remainingTurns?: number;
  remainingSeconds?: number;
  until: number;
}

export type SessionLookupResult =
  | { status: 'active'; session: RoomSession }
  | { status: 'closed'; handle: ClosedRoomHandle }
  | { status: 'expired'; expired: ExpiredSessionMetadata }
  | { status: 'missing' };

/**
 * Strictly RAM-only store for active sessions and key-free closed handles.
 * Keys and tokens are NEVER persisted to disk or written to logs.
 * Enforces both passive unref'd TTL expiry timers and use-time expiry erasure.
 */
export class RoomSessionStore {
  private readonly sessions = new Map<string, RoomSession>();
  private readonly closedOwners = new Map<string, ClosedEntry>();
  private readonly closedGuests = new Map<string, ClosedEntry>();
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly expiredTombstones = new Map<string, ExpiredSessionMetadata>();
  private readonly watchEnds = new Map<string, WatchEnd>();
  private readonly roomOperations = new Map<string, Promise<void>>();
  private readonly nowFn: () => number;

  constructor(options: RoomSessionStoreOptions = {}) {
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  now(): number {
    return this.nowFn();
  }

  async runRoomOperation<T>(roomId: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.roomOperations.get(roomId);
    let release!: () => void;
    const tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.roomOperations.set(roomId, tail);
    try {
      if (previous) await previous;
      return await operation();
    } finally {
      if (this.roomOperations.get(roomId) === tail) {
        this.roomOperations.delete(roomId);
      }
      release();
    }
  }

  revokeIfSame(session: RoomSession, expired: boolean): void {
    if (!expired) this.rememberWatcherEnd(session, 'wiped');
    this.zeroAndDeleteIfSame(session, expired);
  }

  private rememberWatcherEnd(session: RoomSession, cause: WatchEnd['cause']): void {
    const owner = session.owner;
    if (!owner?.watcher || this.sessions.get(session.roomId) !== session) return;
    const { roomId, expiresAtMs, lastSeq } = session;
    this.watchEnds.set(roomId, {
      roomId, cause, handle: owner.sessionHandle, nextSeq: lastSeq,
      ...owner.watcher.receiptMetadata(),
      // Local expiry must still be visible to an immediately following IPC read.
      until: cause === 'expired' ? this.now() + 60_000 : expiresAtMs,
    });
    if (this.watchEnds.size > MAX_EXPIRED_TOMBSTONES) this.watchEnds.delete(this.watchEnds.keys().next().value!);
  }

  watcherResult(roomId?: string, handle?: string) {
    if (roomId === undefined && handle === undefined) return;
    for (const end of this.watchEnds.values()) {
      if (this.now() >= end.until) {
        this.watchEnds.delete(end.roomId);
        continue;
      }
      if ((roomId !== undefined && roomId !== end.roomId) || (handle !== undefined && handle !== end.handle)) continue;
      const { cause, nextSeq, acknowledgedSeq, remainingTurns, remainingSeconds } = end;
      const roomStatus = cause === 'expired' ? 'expired' : 'closed';
      return {
        ok: true, roomId: end.roomId, roomStatus, nextSeq, acknowledgedSeq,
        terminal: true, keyZeroed: true, wiped: cause !== 'closed',
        reason: cause === 'closed' ? 'ROOM_CLOSED' : roomStatus === 'expired' ? 'ROOM_EXPIRED' : 'ROOM_WIPED',
        remainingTurns: roomStatus === 'expired' ? 0 : remainingTurns,
        remainingSeconds: roomStatus === 'expired' ? 0 : remainingSeconds,
        securityNotice: UNTRUSTED_PEER_SECURITY_NOTICE, untrustedMessages: [],
      };
    }
  }

  set(session: RoomSession): void {
    this.watchEnds.delete(session.roomId);
    this.expiredTombstones.delete(session.roomId);
    this.clearTimer(session.roomId);
    this.removeClosedHandle(session.roomId);

    const existing = this.sessions.get(session.roomId);
    if (existing && existing !== session) {
      this.wipeSessionFields(existing);
    }

    const parsedIso = Date.parse(session.expiresAt);
    const resolvedExpiresAtMs = Number.isFinite(session.expiresAtMs)
      ? session.expiresAtMs
      : Number.isFinite(parsedIso)
        ? parsedIso
        : 0;
    session.expiresAtMs = resolvedExpiresAtMs;

    if (session.closed || this.nowFn() >= session.expiresAtMs) {
      if (!session.closed && this.nowFn() >= session.expiresAtMs) {
        this.recordExpiredTombstone(session);
      }
      this.wipeSessionFields(session);
      this.sessions.delete(session.roomId);
      return;
    }

    this.sessions.set(session.roomId, session);
    this.scheduleExpiry(session.roomId, session.expiresAtMs, () => this.zeroAndDeleteIfSame(session, true));
  }

  /** Replace the exact active instance with a key-free terminal handle until TTL. */
  retainClosedIfSame(session: RoomSession): void {
    const { roomId, expiresAtMs } = session;
    const expiredNow = this.nowFn() >= expiresAtMs;
    if (this.sessions.get(roomId) !== session || expiredNow) {
      this.zeroAndDeleteIfSame(session, expiredNow);
      return;
    }

    this.rememberWatcherEnd(session, 'closed');
    const handle: ClosedRoomHandle = session.role === 'host'
      ? { roomId, origin: session.origin, mode: session.encryptionMode ?? 'e2ee', hostToken: session.token, closed: true }
      : { roomId, closed: true };
    const expired = { roomId, lastSeq: session.lastSeq, expiresAt: session.expiresAt };
    this.zeroAndDeleteIfSame(session);
    const entries = session.role === 'host' ? this.closedOwners : this.closedGuests;
    entries.set(roomId, { handle, expiresAtMs, expired });
    this.scheduleExpiry(roomId, expiresAtMs, () => this.expireClosed(roomId, expired));
    if (entries === this.closedGuests && entries.size > MAX_CLOSED_GUESTS) {
      const oldest = entries.keys().next().value!;
      this.clearTimer(oldest);
      this.removeClosedHandle(oldest);
    }
  }

  /**
   * Returns the active session if present and unexpired.
   * If the stored session has reached or passed `expiresAtMs`, it is immediately
   * zeroed, deleted, and `undefined` is returned.
   */
  get(roomId: string): RoomSession | undefined {
    const lookup = this.getChecked(roomId);
    return lookup.status === 'active' ? lookup.session : undefined;
  }

  /** Read closure without making confirmation rejection mutate expiry state. */
  peekClosed(roomId: string): ClosedRoomHandle | undefined {
    const entry = this.closedOwners.get(roomId) ?? this.closedGuests.get(roomId);
    return entry && this.nowFn() < entry.expiresAtMs ? entry.handle : undefined;
  }

  /**
   * Use-time expiry-checked lookup distinguishing active, closed, expired
   * (just zeroed or previously reaped), and missing sessions.
   */
  getChecked(roomId: string): SessionLookupResult {
    const session = this.sessions.get(roomId);
    if (!session) {
      const closed = this.closedOwners.get(roomId) ?? this.closedGuests.get(roomId);
      if (closed) {
        if (this.nowFn() < closed.expiresAtMs) {
          return { status: 'closed', handle: closed.handle };
        }
        this.expireClosed(roomId, closed.expired);
      }
      const tombstone = this.expiredTombstones.get(roomId);
      if (tombstone) {
        return { status: 'expired', expired: { ...tombstone } };
      }
      return { status: 'missing' };
    }

    if (session.closed) {
      this.zeroAndDeleteIfSame(session, false);
      return { status: 'missing' };
    }

    if (this.nowFn() >= session.expiresAtMs) {
      const expired: ExpiredSessionMetadata = {
        roomId: session.roomId,
        lastSeq: session.lastSeq,
        expiresAt: session.expiresAt,
      };
      this.zeroAndDeleteIfSame(session, true);
      return { status: 'expired', expired };
    }

    return { status: 'active', session };
  }

  has(roomId: string): boolean {
    return this.get(roomId) !== undefined;
  }

  *watchers() {
    for (const session of this.sessions.values()) {
      const watcher = this.get(session.roomId)?.owner?.watcher;
      if (watcher) yield watcher;
    }
  }

  resolveHandle(handle: string): RoomSession | undefined {
    for (const session of this.sessions.values()) {
      if (session.owner?.sessionHandle === handle) return this.get(session.roomId);
    }
    return undefined;
  }

  get size(): number {
    return this.sessions.size + this.closedOwners.size + this.closedGuests.size;
  }

  /**
   * Zeros the in-RAM symmetric key bytes in place, clears token metadata,
   * cancels any expiry timer, and removes the session from the store.
   */
  zeroAndDelete(roomId: string): boolean {
    this.watchEnds.delete(roomId);
    this.expiredTombstones.delete(roomId);
    this.clearTimer(roomId);

    const session = this.sessions.get(roomId);
    if (!session) {
      return this.removeClosedHandle(roomId);
    }
    this.wipeSessionFields(session);
    this.sessions.delete(roomId);
    return true;
  }

  /**
   * Instance-safe variant: only deletes the store entry and cancels its timer
   * if `session` is still the exact active instance for `session.roomId`.
   * Always wipes `session`'s own key/token fields defensively.
   */
  zeroAndDeleteIfSame(session: RoomSession, recordExpired = false): boolean {
    const current = this.sessions.get(session.roomId);
    if (current !== session) {
      this.wipeSessionFields(session);
      return false;
    }

    this.clearTimer(session.roomId);
    if (recordExpired) {
      this.rememberWatcherEnd(session, 'expired');
      this.recordExpiredTombstone(session);
    } else {
      this.expiredTombstones.delete(session.roomId);
    }
    this.wipeSessionFields(session);
    this.sessions.delete(session.roomId);
    return true;
  }

  deleteClosedIfSame(handle: ClosedRoomHandle): void {
    const entry = this.closedOwners.get(handle.roomId) ?? this.closedGuests.get(handle.roomId);
    if (entry?.handle === handle) {
      this.zeroAndDelete(handle.roomId);
    }
  }

  /**
   * Zeros and deletes all sessions and burn handles, and cancels all expiry timers
   * (used on process exit/signals).
   */
  zeroAll(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();

    for (const session of this.sessions.values()) {
      this.wipeSessionFields(session);
    }
    this.sessions.clear();
    for (const roomId of this.closedOwners.keys()) {
      this.removeClosedHandle(roomId);
    }
    this.closedGuests.clear();
    this.expiredTombstones.clear();
    this.watchEnds.clear();
  }

  private scheduleExpiry(roomId: string, expiresAtMs: number, expire: () => void): void {
    this.clearTimer(roomId);
    const remainingMs = expiresAtMs - this.nowFn();
    if (remainingMs <= 0) {
      expire();
      return;
    }

    const delayMs = Math.min(remainingMs, MAX_TIMER_DELAY_MS);
    const timer = setTimeout(() => {
      // A timer from a replaced session must not clobber its replacement.
      if (this.timers.get(roomId) !== timer) return;
      if (this.nowFn() >= expiresAtMs) {
        expire();
      } else {
        this.scheduleExpiry(roomId, expiresAtMs, expire);
      }
    }, delayMs);

    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    this.timers.set(roomId, timer);
  }

  private removeClosedHandle(roomId: string): boolean {
    const owner = this.closedOwners.get(roomId)?.handle;
    if (owner?.hostToken !== undefined) {
      owner.hostToken = '';
      return this.closedOwners.delete(roomId);
    }
    return this.closedGuests.delete(roomId);
  }

  private expireClosed(roomId: string, expired: ExpiredSessionMetadata): void {
    this.clearTimer(roomId);
    this.removeClosedHandle(roomId);
    this.recordExpiredTombstone(expired);
  }

  private clearTimer(roomId: string): void {
    const timer = this.timers.get(roomId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(roomId);
    }
  }

  private recordExpiredTombstone(session: ExpiredSessionMetadata): void {
    // Store only non-secret metadata (roomId, lastSeq, expiresAt); never keys or tokens.
    this.expiredTombstones.delete(session.roomId);
    this.expiredTombstones.set(session.roomId, {
      roomId: session.roomId,
      lastSeq: session.lastSeq,
      expiresAt: session.expiresAt,
    });
    while (this.expiredTombstones.size > MAX_EXPIRED_TOMBSTONES) {
      const oldestKey = this.expiredTombstones.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.expiredTombstones.delete(oldestKey);
    }
  }

  private wipeSessionFields(session: RoomSession): void {
    zeroBuffer(session.keyBytes);
    if (session.pq) {
      zeroPqSessionState(session.pq);
    }
    void session.owner?.watcher?.stop();
    delete session.owner;
    session.token = '';
    delete session.pendingOutbound;
    session.closed = true;
    session.ownSeqs.clear();
  }
}
