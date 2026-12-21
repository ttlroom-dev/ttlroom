import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { bytesToBase64Url, generateRoomKeyBytes } from '../src/crypto';
import {
  generatePqHostKeyMaterial,
  guestEncapsulateAndDerive,
  hostDecapsulateAndDerive,
  PQ_SUITE_ID,
} from '../src/pqCrypto';
import { MAX_TIMER_DELAY_MS, RoomSessionStore } from '../src/session';
import { TTLRoomToolExecutor } from '../src/tools';
import { terminalFields, type RoomSession } from '../src/types';

function makeSession(
  roomId: string,
  nowMs: number,
  ttlMs: number,
  role: 'host' | 'guest' = 'host',
): RoomSession {
  const expiresAtMs = nowMs + ttlMs;
  return {
    roomId,
    origin: 'https://ttlroom.dev',
    role,
    token: bytesToBase64Url(crypto.randomBytes(32)),
    keyBytes: generateRoomKeyBytes(),
    lastSeq: 3,
    ownSeqs: new Set<number>([1, 2]),
    createdAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    expiresAtMs,
    closed: false,
  };
}

describe('ttlroom-mcp passive TTL expiry & use-time key erasure', () => {
  it.each([true, false])('reports the relay-confirmed wipe flag on expiry (%s)', wiped => {
    expect(terminalFields('expired', wiped)).toMatchObject({
      reason: 'ROOM_EXPIRED', closeReason: 'expired', wiped, retryable: false,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('expires closed handles passively and never leaves a retained owner capability in old references', () => {
    vi.useFakeTimers();
    const now = Date.now();
    const store = new RoomSessionStore();
    const owner = makeSession('rm_ClosedOwnerExpiry12345', now, 1_000);
    const guest = makeSession('rm_ClosedGuestExpiry12345', now, 1_000, 'guest');
    store.set(owner);
    store.set(guest);
    store.retainClosedIfSame(owner);
    store.retainClosedIfSame(guest);
    const handle = store.peekClosed(owner.roomId)!;
    expect(handle.hostToken).not.toBe('');
    expect(store.getChecked(guest.roomId)).toEqual({ status: 'closed', handle: { roomId: guest.roomId, closed: true } });
    vi.advanceTimersByTime(1_000);
    expect(handle.hostToken).toBe('');
    expect(store.size).toBe(0);
    for (const session of [owner, guest]) {
      expect(store.getChecked(session.roomId)).toMatchObject({ status: 'expired' });
      expect(session.keyBytes).toEqual(Buffer.alloc(32));
      expect(session.token).toBe('');
    }
  });

  it('caps retained Guest closures without evicting any owner burn handle', () => {
    const now = Date.now();
    const store = new RoomSessionStore();
    const owner = makeSession('rm_OwnerNotEvicted123456', now, 60_000);
    store.set(owner);
    store.retainClosedIfSame(owner);
    for (let i = 0; i < 257; i++) {
      const guest = makeSession(`rm_ClosedGuest${i}`, now, 60_000, 'guest');
      store.set(guest);
      store.retainClosedIfSame(guest);
    }
    expect(store.size).toBe(257);
    expect(store.getChecked('rm_ClosedGuest0')).toEqual({ status: 'missing' });
    expect(store.getChecked('rm_ClosedGuest256')).toMatchObject({ status: 'closed' });
    const handle = store.peekClosed(owner.roomId)!;
    expect(handle.hostToken).not.toBe('');
    store.zeroAll();
    expect(store.size).toBe(0);
    expect(handle.hostToken).toBe('');
  });

  it('does not let stale active or closed instances clobber a replacement', () => {
    const now = Date.now();
    const store = new RoomSessionStore();
    const first = makeSession('rm_ClosedReplacement12345', now, 60_000);
    const replacement = makeSession(first.roomId, now, 60_000);
    store.set(first);
    store.retainClosedIfSame(first);
    const handle = store.peekClosed(first.roomId)!;
    store.set(replacement);
    store.retainClosedIfSame(first);
    store.deleteClosedIfSame(handle);
    expect(handle.hostToken).toBe('');
    expect(store.get(first.roomId)).toBe(replacement);
    expect(replacement.keyBytes.some((byte) => byte !== 0)).toBe(true);
    store.zeroAll();
  });

  it('automatically zeroes an idle session keyBytes buffer and deletes it on passive TTL expiry', () => {
    vi.useFakeTimers();
    const baseTime = Date.UTC(2026, 11, 9, 12, 0, 0);
    vi.setSystemTime(baseTime);

    const store = new RoomSessionStore();
    const roomId = 'rm_PassiveExpiryTest12345';
    const session = makeSession(roomId, baseTime, 300_000);
    const keyRef = session.keyBytes;

    expect(keyRef.some((b) => b !== 0)).toBe(true);
    store.set(session);
    expect(store.size).toBe(1);

    // Just before expiry: session is still active and key is intact
    vi.advanceTimersByTime(299_999);
    expect(store.size).toBe(1);
    expect(store.get(roomId)).toBe(session);
    expect(keyRef.some((b) => b !== 0)).toBe(true);

    // Advance 1 ms to reach TTL expiry -> passive timer fires automatically
    vi.advanceTimersByTime(1);
    expect(store.size).toBe(0);
    expect(keyRef.every((b) => b === 0)).toBe(true);
    expect(session.token).toBe('');
    expect(session.closed).toBe(true);
    expect(session.ownSeqs.size).toBe(0);
    expect(store.get(roomId)).toBeUndefined();
    expect(store.getChecked(roomId)).toMatchObject({
      status: 'expired',
      expired: { roomId, lastSeq: 3 },
    });
  });

  it('safely re-arms expiry timers longer than 32-bit MAX_TIMER_DELAY_MS', () => {
    vi.useFakeTimers();
    const baseTime = Date.UTC(2026, 11, 9, 12, 0, 0);
    vi.setSystemTime(baseTime);

    const store = new RoomSessionStore();
    const roomId = 'rm_LongTtlRearmTest123456';
    const extraMs = 60_000;
    const session = makeSession(roomId, baseTime, MAX_TIMER_DELAY_MS + extraMs);
    const keyRef = session.keyBytes;

    store.set(session);

    // First capped timer fires at MAX_TIMER_DELAY_MS: session must NOT expire early
    vi.advanceTimersByTime(MAX_TIMER_DELAY_MS);
    expect(store.get(roomId)).toBe(session);
    expect(keyRef.some((b) => b !== 0)).toBe(true);

    // Second re-armed timer fires after remaining 60_000 ms
    vi.advanceTimersByTime(extraMs);
    expect(store.size).toBe(0);
    expect(keyRef.every((b) => b === 0)).toBe(true);
    expect(session.closed).toBe(true);
  });

  it('uses session-instance identity so replacing a session cannot be clobbered by an old timer', () => {
    vi.useFakeTimers();
    const baseTime = Date.UTC(2026, 11, 9, 12, 0, 0);
    vi.setSystemTime(baseTime);

    const store = new RoomSessionStore();
    const roomId = 'rm_ReplaceSessionTest1234';
    const first = makeSession(roomId, baseTime, 10_000);
    const firstKey = first.keyBytes;
    store.set(first);

    // Replace with a fresh session having a longer TTL
    const second = makeSession(roomId, baseTime, 60_000);
    const secondKey = second.keyBytes;
    store.set(second);

    // Old session was wiped immediately on replacement
    expect(firstKey.every((b) => b === 0)).toBe(true);
    expect(first.closed).toBe(true);

    // Advance past first session's original 10s expiry -> second session remains untouched!
    vi.advanceTimersByTime(15_000);
    expect(store.get(roomId)).toBe(second);
    expect(secondKey.some((b) => b !== 0)).toBe(true);
    expect(second.closed).toBe(false);

    // Advance to second session's expiry -> second session is now zeroed and deleted
    vi.advanceTimersByTime(45_000);
    expect(store.get(roomId)).toBeUndefined();
    expect(secondKey.every((b) => b === 0)).toBe(true);
    expect(second.closed).toBe(true);
  });

  it('enforces use-time expiry erasure in get, ttlroom_send, ttlroom_wait, and ttlroom_close without firing timers', async () => {
    let nowMs = Date.UTC(2026, 11, 9, 12, 0, 0);
    const nowFn = () => nowMs;
    const fetchSpy = vi.fn();

    const store = new RoomSessionStore({ nowFn });
    const executor = new TTLRoomToolExecutor({
      sessionStore: store,
      nowFn,
      fetchFn: fetchSpy as unknown as typeof fetch,
    });

    const roomGet = 'rm_UseTimeGetExpiry123456';
    const roomSend = 'rm_UseTimeSendExpiry12345';
    const roomWait = 'rm_UseTimeWaitExpiry12345';
    const roomClose = 'rm_UseTimeCloseExpiry1234';

    const sGet = makeSession(roomGet, nowMs, 300_000);
    const sSend = makeSession(roomSend, nowMs, 300_000);
    const sWait = makeSession(roomWait, nowMs, 300_000);
    const sClose = makeSession(roomClose, nowMs, 300_000);

    store.set(sGet);
    store.set(sSend);
    store.set(sWait);
    store.set(sClose);

    // Jump injected clock past TTL without waiting for wall-clock timers
    nowMs += 300_000;

    // Direct lookup quarantines the key while the observe check fails closed.
    expect(store.get(roomGet)).toBeUndefined();
    await store.refreshIfDue(roomGet);
    expect(sGet.keyBytes.every((b) => b === 0)).toBe(true);
    expect(sGet.token).toBe('');
    expect(sGet.closed).toBe(true);

    // 2. ttlroom_send rejects with ROOM_EXPIRED and zeroes key after failed observation
    const sendRes = await executor.execute('ttlroom_send', {
      roomId: roomSend,
      text: 'should not be sent',
    });
    expect(sendRes).toMatchObject({
      ok: false,
      error: 'ROOM_EXPIRED',
      roomId: roomSend,
      keyZeroed: true,
    });
    expect(sSend.keyBytes.every((b) => b === 0)).toBe(true);
    expect(sSend.token).toBe('');
    expect(sSend.closed).toBe(true);

    // 3. ttlroom_wait returns clean expired result and zeroes key after failed observation
    const waitRes = await executor.execute('ttlroom_wait', {
      roomId: roomWait,
      timeoutSeconds: 5,
    });
    expect(waitRes).toMatchObject({
      ok: true,
      roomId: roomWait,
      roomStatus: 'expired',
      wiped: false, retryable: false,
      reason: 'ROOM_EXPIRED',
      keyZeroed: true,
      untrustedMessages: [],
    });
    expect(sWait.keyBytes.every((b) => b === 0)).toBe(true);
    expect(sWait.token).toBe('');
    expect(sWait.closed).toBe(true);

    // 4. ttlroom_close returns clean closed/expired result and zeroes key after failed observation
    const closeRes = await executor.execute('ttlroom_close', {
      roomId: roomClose,
      user_confirmed: true,
      wipe: true,
    });
    expect(closeRes).toMatchObject({
      ok: true,
      roomId: roomClose,
      closedLocally: true,
      localKeysErased: true,
      remoteClose: 'not_requested',
      serverBurned: false,
      roomStatus: 'expired',
      keyZeroed: true,
      reason: 'ROOM_EXPIRED',
    });
    expect(sClose.keyBytes.every((b) => b === 0)).toBe(true);
    expect(sClose.token).toBe('');
    expect(sClose.closed).toBe(true);

    expect(fetchSpy.mock.calls.length).toBe(4);
    for (const [url, init] of fetchSpy.mock.calls) {
      expect(String(url).endsWith('/status')).toBe(true);
      expect(new Headers(init.headers).get('X-TTLRoom-Observe')).toBe('1');
    }
    expect(store.size).toBe(0);
    store.zeroAll();
  });

  it('rejects post-expiry tool calls cleanly even after the passive timer has already reaped the session', async () => {
    vi.useFakeTimers();
    const baseTime = Date.UTC(2026, 11, 9, 12, 0, 0);
    vi.setSystemTime(baseTime);

    const fetchSpy = vi.fn();
    const store = new RoomSessionStore();
    const executor = new TTLRoomToolExecutor({
      sessionStore: store,
      fetchFn: fetchSpy as unknown as typeof fetch,
    });

    const roomId = 'rm_PostTimerReapTest12345';
    const session = makeSession(roomId, baseTime, 10_000);
    store.set(session);

    await vi.advanceTimersByTimeAsync(10_000);
    expect(session.keyBytes.every((b) => b === 0)).toBe(true);
    expect(store.size).toBe(0);

    const sendRes = await executor.execute('ttlroom_send', { roomId, text: 'hello' });
    expect(sendRes).toMatchObject({ ok: false, error: 'ROOM_EXPIRED', keyZeroed: true });

    const waitRes = await executor.execute('ttlroom_wait', { roomId });
    expect(waitRes).toMatchObject({
      ok: true,
      roomStatus: 'expired',
      reason: 'ROOM_EXPIRED',
      keyZeroed: true,
    });

    const closeRes = await executor.execute('ttlroom_close', { roomId, user_confirmed: true });
    expect(closeRes).toMatchObject({
      ok: true,
      closedLocally: true,
      roomStatus: 'expired',
      reason: 'ROOM_EXPIRED',
      keyZeroed: true,
    });

    expect(fetchSpy.mock.calls.length).toBe(1);
  });

  it('passively zeroes uncompleted pq_e2ee Host private key buffers and established ratchet chain keys on TTL expiry', () => {
    vi.useFakeTimers();
    const baseTime = Date.UTC(2026, 11, 9, 12, 0, 0);
    vi.setSystemTime(baseTime);

    const store = new RoomSessionStore();

    // 1. Uncompleted pq_e2ee Host session (awaiting_guest)
    const pendingRoomId = 'rm_PqPendingExpiry1234567';
    const hostMat = generatePqHostKeyMaterial();
    const kemPrivRef = hostMat.pendingHostKeys.kemPrivateKeyDer;
    const x25519PrivRef = hostMat.pendingHostKeys.x25519PrivateKeyDer;
    const hostKemPkRef = hostMat.pendingHostKeys.hostKemPk;
    const hostX25519PkRef = hostMat.pendingHostKeys.hostX25519Pk;

    const pendingSession: RoomSession = {
      roomId: pendingRoomId,
      origin: 'https://ttlroom.dev',
      role: 'host',
      token: bytesToBase64Url(crypto.randomBytes(32)),
      encryptionMode: 'pq_e2ee',
      keyBytes: Buffer.alloc(0),
      pq: {
        suite: PQ_SUITE_ID,
        handshakeState: 'awaiting_guest',
        pendingHostKeys: hostMat.pendingHostKeys,
        ratchet: null,
      },
      lastSeq: 0,
      ownSeqs: new Set<number>(),
      createdAt: new Date(baseTime).toISOString(),
      expiresAt: new Date(baseTime + 30_000).toISOString(),
      expiresAtMs: baseTime + 30_000,
      closed: false,
    };

    // 2. Established pq_e2ee session with directional ratchet chain keys
    const estRoomId = 'rm_PqEstExpiry12345678901';
    const hostMat2 = generatePqHostKeyMaterial();
    const guestOut = guestEncapsulateAndDerive({
      roomId: estRoomId,
      hostKemPk: hostMat2.pendingHostKeys.hostKemPk,
      hostX25519Pk: hostMat2.pendingHostKeys.hostX25519Pk,
    });
    const hostRatchet = hostDecapsulateAndDerive({
      roomId: estRoomId,
      pendingHostKeys: hostMat2.pendingHostKeys,
      guestBundle: guestOut.pqGuestBundle,
    });
    const hostCkRef = hostRatchet.hostChainKey;
    const guestCkRef = hostRatchet.guestChainKey;

    const estSession: RoomSession = {
      roomId: estRoomId,
      origin: 'https://ttlroom.dev',
      role: 'host',
      token: bytesToBase64Url(crypto.randomBytes(32)),
      encryptionMode: 'pq_e2ee',
      keyBytes: Buffer.alloc(0),
      pq: {
        suite: PQ_SUITE_ID,
        handshakeState: 'established',
        pendingHostKeys: null,
        ratchet: hostRatchet,
      },
      pendingOutbound: Object.freeze({
        kind: 'msg',
        iv: 'test-iv',
        ciphertext: 'test-ciphertext',
        pqSuite: PQ_SUITE_ID,
        ratchetTurnIdx: 0,
      }),
      lastSeq: 0,
      ownSeqs: new Set<number>(),
      createdAt: new Date(baseTime).toISOString(),
      expiresAt: new Date(baseTime + 30_000).toISOString(),
      expiresAtMs: baseTime + 30_000,
      closed: false,
    };

    expect(kemPrivRef.some((b) => b !== 0)).toBe(true);
    expect(x25519PrivRef.some((b) => b !== 0)).toBe(true);
    expect(hostCkRef.some((b) => b !== 0)).toBe(true);
    expect(guestCkRef.some((b) => b !== 0)).toBe(true);

    store.set(pendingSession);
    store.set(estSession);
    expect(store.size).toBe(2);

    // Advance clock to TTL expiry -> passive timers fire and zero ALL PQ buffers!
    vi.advanceTimersByTime(30_000);

    expect(store.size).toBe(0);
    expect(kemPrivRef.every((b) => b === 0)).toBe(true);
    expect(x25519PrivRef.every((b) => b === 0)).toBe(true);
    expect(hostKemPkRef.every((b) => b === 0)).toBe(true);
    expect(hostX25519PkRef.every((b) => b === 0)).toBe(true);
    expect(pendingSession.pq?.pendingHostKeys).toBeNull();
    expect(pendingSession.closed).toBe(true);

    expect(hostCkRef.every((b) => b === 0)).toBe(true);
    expect(guestCkRef.every((b) => b === 0)).toBe(true);
    expect(estSession.pq?.ratchet).toBeNull();
    expect(estSession.pendingOutbound).toBeUndefined();
    expect(estSession.closed).toBe(true);
  });
});

it.each(['passive', 'lookup', 'expired', 'closed', 'timeout', 'network', 'cap', '401', '404', '410'])(
  'checks standalone deadlines with one bounded observe request (%s)', async scenario => {
    vi.useFakeTimers();
    const now = Date.now();
    const session = makeSession('rm_ExpiryProbe1234567', now, 1000);
    const next = now + 301_000;
    let reads = 0;
    let observing = false;
    const executor = new TTLRoomToolExecutor({ fetchFn: async (url, init) => {
      reads++;
      observing = String(url).endsWith('/status') && new Headers(init?.headers).get('X-TTLRoom-Observe') === '1';
      if (scenario === 'timeout') return new Promise<Response>(() => {});
      if (scenario === 'network') throw new Error('offline');
      if (scenario.startsWith('4')) return Response.json({}, { status: Number(scenario) });
      return Response.json({
        roomId: session.roomId, role: session.role, status: scenario === 'closed' ? 'closed' : 'open', wiped: false,
        expiresAt: new Date(scenario === 'expired' ? now : scenario === 'cap' ? now + 86_400_001 : next).toISOString(),
      });
    } });
    const store = executor.sessionStore;
    try {
      store.set(session);
      if (scenario === 'lookup') {
        vi.setSystemTime(now + 1000);
        expect(store.get(session.roomId) === undefined).toBe(true);
        await store.refreshIfDue(session.roomId);
      } else {
        await vi.advanceTimersByTimeAsync(1000);
      }
      expect(reads).toBe(1);
      expect(observing).toBe(true);
      if (scenario === 'passive' || scenario === 'lookup') {
        expect(store.get(session.roomId) === session).toBe(true);
        expect(session.expiresAtMs).toBe(next);
        expect(session.keyBytes.some(Boolean)).toBe(true);
      } else {
        if (scenario === 'timeout') await vi.advanceTimersByTimeAsync(3000);
        expect(session.closed).toBe(true);
        expect(session.keyBytes.some(Boolean)).toBe(false);
        expect(session.token.length).toBe(0);
      }
    } finally { store.zeroAll(); vi.useRealTimers(); }
  },
);

it.each([401, 404, 410])('erases standalone session secrets after extension returns %i', async status => {
  const store = new RoomSessionStore();
  const executor = new TTLRoomToolExecutor({ sessionStore: store, fetchFn: async () => Response.json({}, { status }) });
  const session = makeSession('rm_ExtendErrors123456', Date.now(), 60000);
  store.set(session);
  const result = await executor.execute('ttlroom_extend', { roomId: session.roomId });
  expect(result.httpStatus).toBe(status);
  expect(session.closed).toBe(true);
  expect(session.keyBytes.some(Boolean)).toBe(false);
  expect(session.token.length).toBe(0);
  store.zeroAll();
});

it.each(['ROOM_CHANGED', 'EXTENSION_LIMIT_REACHED', 'TTL_CAP_REACHED'])(
  'keeps keys on extension conflict %s without classifying it as closure', async code => {
    const store = new RoomSessionStore();
    const executor = new TTLRoomToolExecutor({ sessionStore: store,
      fetchFn: async () => Response.json({ error: { code } }, { status: 409 }) });
    const session = makeSession('rm_ExtendErrors123456', Date.now(), 60000);
    store.set(session);
    const result = await executor.execute('ttlroom_extend', { roomId: session.roomId });
    expect(result.error).toBe(code);
    expect(session.closed).toBe(false);
    store.zeroAll();
  },
);
