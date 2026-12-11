import { zeroBuffer } from './crypto.js';
import { zeroPqSessionState } from './pqCrypto.js';
import type { RoomSession } from './types.js';

/**
 * Maximum safe 32-bit signed delay for Node.js setTimeout (~24.8 days).
 * Longer TTLs re-arm safely when the capped timer wakes up.
 */
export const MAX_TIMER_DELAY_MS = 0x7fffffff;

const MAX_EXPIRED_TOMBSTONES = 256;

export interface RoomSessionStoreOptions {
  nowFn?: () => number;
}

export interface ExpiredSessionMetadata {
  roomId: string;
  lastSeq: number;
  expiresAt: string;
}

export type SessionLookupResult =
  | { status: 'active'; session: RoomSession }
  | { status: 'expired'; expired: ExpiredSessionMetadata }
  | { status: 'missing' };

/**
 * Strictly RAM-only store for active TTLRoom E2EE sessions.
 * Keys and tokens are NEVER persisted to disk or written to logs.
 * Enforces both passive unref'd TTL expiry timers and use-time expiry erasure.
 */
export class RoomSessionStore {
  private readonly sessions = new Map<string, RoomSession>();
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly expiredTombstones = new Map<string, ExpiredSessionMetadata>();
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

  set(session: RoomSession): void {
    this.expiredTombstones.delete(session.roomId);
    this.clearTimer(session.roomId);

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
    this.scheduleExpiry(session);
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

  /**
   * Use-time expiry-checked lookup distinguishing active, expired (just zeroed or
   * previously reaped), and missing sessions.
   */
  getChecked(roomId: string): SessionLookupResult {
    const session = this.sessions.get(roomId);
    if (!session) {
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

  get size(): number {
    return this.sessions.size;
  }

  /**
   * Zeros the in-RAM symmetric key bytes in place, clears token metadata,
   * cancels any expiry timer, and removes the session from the store.
   */
  zeroAndDelete(roomId: string): boolean {
    this.expiredTombstones.delete(roomId);
    this.clearTimer(roomId);

    const session = this.sessions.get(roomId);
    if (!session) {
      return false;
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
      this.recordExpiredTombstone(session);
    } else {
      this.expiredTombstones.delete(session.roomId);
    }
    this.wipeSessionFields(session);
    this.sessions.delete(session.roomId);
    return true;
  }

  /**
   * Zeros and deletes every active session in RAM and cancels all expiry timers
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
    this.expiredTombstones.clear();
  }

  private scheduleExpiry(session: RoomSession): void {
    this.clearTimer(session.roomId);

    const remainingMs = session.expiresAtMs - this.nowFn();
    if (remainingMs <= 0) {
      this.zeroAndDeleteIfSame(session, true);
      return;
    }

    const delayMs = Math.min(remainingMs, MAX_TIMER_DELAY_MS);
    const timer = setTimeout(() => {
      // Session-instance identity guard prevents an old timer from clobbering a replacement session.
      if (this.sessions.get(session.roomId) !== session) {
        return;
      }
      if (this.timers.get(session.roomId) === timer) {
        this.timers.delete(session.roomId);
      }
      if (this.nowFn() >= session.expiresAtMs) {
        this.zeroAndDeleteIfSame(session, true);
      } else {
        this.scheduleExpiry(session);
      }
    }, delayMs);

    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    this.timers.set(session.roomId, timer);
  }

  private clearTimer(roomId: string): void {
    const timer = this.timers.get(roomId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(roomId);
    }
  }

  private recordExpiredTombstone(session: RoomSession): void {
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
    session.token = '';
    delete session.pendingOutbound;
    session.closed = true;
    session.ownSeqs.clear();
  }
}
