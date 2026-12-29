import { it, expect, vi, afterEach } from 'vitest';
import { randomUUID, randomBytes } from 'node:crypto';
import { ContactWake } from '../src/contactWake';
import { policy } from '../src/contactVault';
import { RoomWatcher } from '../src/watcher';
import { TTLRoomToolExecutor } from '../src/tools';
import { generatePqHostKeyMaterial, guestEncapsulateAndDerive, hostDecapsulateAndDerive } from '../src/pqCrypto';
import { PQ_SUITE_ID, type RoomSession } from '../src/types';
const identity = { sessionHandle: randomUUID(), profile: 'a', generation: randomUUID() };
const p = policy('external', { wakeMode: 'fresh', wakeTarget: '/bin/false' });
afterEach(() => {
  vi.useRealTimers();
});
it.each([true, false])('one attempt per receipt interval, delivery success %s', async (success) => {
  vi.useFakeTimers();
  const deliver = vi.fn(async () => {
    if (!success) throw Error();
  });
  const wake = new ContactWake(p, [], identity, deliver);
  for (let n = 1; n <= 4; n++) {
    const batchId = String(n),
      result = { ok: true, batchId, untrustedMessages: [{ text: 'private', kind: 'msg' }] };
    const watcher = { ack: vi.fn(), drain: vi.fn(async () => result) };
    wake.activity(watcher);
    wake.activity(watcher);
    await vi.advanceTimersByTimeAsync(121000);
    wake.activity(watcher);
    await vi.advanceTimersByTimeAsync(121000);
    expect(deliver).toHaveBeenCalledTimes(success ? Math.min(n, 3) : 1);
    expect(await watcher.drain()).toEqual(result);
    wake.receipt(batchId);
  }
  wake.stop();
});
it.each(['gap', 'tamper'])('does not wake on %s', async (scenario) => {
  const roomId = 'rm_0123456789abcdef',
    origin = 'https://ttlroom.dev';
  const s: RoomSession = {
    role: 'host',
    roomId,
    origin,
    token: 'token',
    contact: 'peer',
    keyBytes: randomBytes(32),
    lastSeq: 0,
    ownSeqs: new Set(),
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60000).toISOString(),
    expiresAtMs: Date.now() + 60000,
    closed: false,
  };
  const { pendingHostKeys } = generatePqHostKeyMaterial();
  const { pqGuestBundle } = guestEncapsulateAndDerive({ roomId, ...pendingHostKeys });
  const ratchet = hostDecapsulateAndDerive({ roomId, pendingHostKeys, guestBundle: pqGuestBundle });
  s.encryptionMode = 'pq_e2ee';
  s.pq = { suite: PQ_SUITE_ID, handshakeState: 'established', pendingHostKeys: null, ratchet };
  let polls = 0;
  const executor = new TTLRoomToolExecutor({
    fetchFn: async () => {
      polls++;
      const seq = scenario === 'gap' ? (polls === 1 ? 2 : 0) : 1;
      return Response.json({
        roomId,
        role: 'host',
        status: 'open',
        wiped: false,
        lastSeq: seq,
        messages: seq
          ? [
              {
                seq,
                role: 'guest',
                kind: 'msg',
                pqSuite: PQ_SUITE_ID,
                ratchetTurnIdx: 0,
                iv: randomBytes(12).toString('base64url'),
                ciphertext: randomBytes(32).toString('base64url'),
                createdAt: s.createdAt,
              },
            ]
          : [],
      });
    },
  });
  executor.sessionStore.set(s);
  const deliver = vi.fn(),
    wake = new ContactWake(p, [], identity, deliver);
  const watcher = new RoomWatcher(s, executor, identity, { pollOnly: true });
  wake.activity(watcher);
  await vi.waitFor(() =>
    expect(scenario === 'gap' ? polls : watcher.failure).toBe(scenario === 'gap' ? 2 : 'PQ_DECRYPT_FAILED'),
  );
  expect(deliver).not.toHaveBeenCalled();
  if (scenario === 'gap') expect(watcher.failure).toBeUndefined();
  wake.stop();
  await watcher.stop();
  executor.sessionStore.zeroAll();
});

it('acks whitespace, leaves corrupt batches untouched and wakes on the next message', async () => {
  const deliver = vi.fn(), ack = vi.fn(async () => ({ ok: true }));
  const wake = new ContactWake(p, [], identity, deliver);
  for (const [batchId, text, decryptError] of [['1', '   ', false], ['2', '', true], ['3', 'hello', false]] as const) {
    wake.activity({ drain: async () => ({ ok: true, batchId, untrustedMessages: [{ kind: 'msg', text, decryptError }] }), ack });
    await new Promise(resolve => setImmediate(resolve));
  }
  await vi.waitFor(() => expect(deliver).toHaveBeenCalledTimes(1));
  expect(ack.mock.calls).toEqual([['1']]);
  wake.stop();
});
