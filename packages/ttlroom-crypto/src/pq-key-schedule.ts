import { concatBytes, isAllZeroBytes, zeroBytes } from './bytes.js';
import {
  PQ_CHAIN_KEY_BYTES,
  PQ_MSG_KEY_BYTES,
  PQ_ROOT_KEY_BYTES,
  PQ_SHARED_SECRET_BYTES,
  PQ_TRANSCRIPT_HASH_BYTES,
  isPqTurn,
  type PqRole,
} from './pq.js';
import type { CryptoProvider } from './provider.js';

const utf8 = new TextEncoder();

type HkdfInput = [ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number];
type Bytes = Uint8Array<ArrayBuffer>;
type Schedule<T> = Generator<HkdfInput, T, Bytes>;

export interface PqInitialKeyInput {
  ssKem: Uint8Array;
  ssX25519: Uint8Array;
  transcriptHashBytes: Uint8Array;
}

export class PqKeyScheduleError extends Error {
  constructor(readonly reason: 'kem-length' | 'x25519-length' | 'transcript-length' |
    'x25519-zero' | 'chain-length' | 'turn') {
    super(`Invalid PQ key schedule input: ${reason}`);
    this.name = 'PqKeyScheduleError';
  }
}

// Yield primitive requests so sync Node and async WebCrypto execute the same
// schedule. Closing a failed schedule runs its finally blocks in either runtime.
export function* initialChainSchedule(input: PqInitialKeyInput): Schedule<{
  hostChainKey: Bytes;
  guestChainKey: Bytes;
}> {
  const { ssKem, ssX25519, transcriptHashBytes } = input;
  if (ssKem.byteLength !== PQ_SHARED_SECRET_BYTES) throw new PqKeyScheduleError('kem-length');
  if (ssX25519.byteLength !== PQ_SHARED_SECRET_BYTES) throw new PqKeyScheduleError('x25519-length');
  if (isAllZeroBytes(ssX25519)) throw new PqKeyScheduleError('x25519-zero');
  if (transcriptHashBytes.byteLength !== PQ_TRANSCRIPT_HASH_BYTES) {
    throw new PqKeyScheduleError('transcript-length');
  }

  const ikm = concatBytes(ssKem, ssX25519);
  let rootKey: Bytes | undefined;
  let hostChainKey: Bytes | undefined;
  let guestChainKey: Bytes | undefined;
  let complete = false;
  try {
    rootKey = yield [ikm, transcriptHashBytes, utf8.encode('ttlroom-pq-v1:root'), PQ_ROOT_KEY_BYTES] satisfies HkdfInput;
    hostChainKey = yield [
      transcriptHashBytes, rootKey, utf8.encode('ttlroom-pq-v1:chain:host'), PQ_CHAIN_KEY_BYTES,
    ] satisfies HkdfInput;
    guestChainKey = yield [
      transcriptHashBytes, rootKey, utf8.encode('ttlroom-pq-v1:chain:guest'), PQ_CHAIN_KEY_BYTES,
    ] satisfies HkdfInput;
    complete = true;
    return { hostChainKey, guestChainKey };
  } finally {
    zeroBytes(ikm, rootKey);
    if (!complete) zeroBytes(hostChainKey, guestChainKey);
  }
}

export function* ratchetStepSchedule(chainKey: Uint8Array, senderRole: PqRole, turnIdx: number): Schedule<{
  msgKey: Bytes;
  nextChainKey: Bytes;
}> {
  if (chainKey.byteLength !== PQ_CHAIN_KEY_BYTES) throw new PqKeyScheduleError('chain-length');
  if (!isPqTurn(turnIdx)) throw new PqKeyScheduleError('turn');
  const index = new Uint8Array(4);
  new DataView(index.buffer).setUint32(0, turnIdx, false);

  let msgKey: Bytes | undefined;
  let nextChainKey: Bytes | undefined;
  let complete = false;
  try {
    msgKey = yield [index, chainKey, utf8.encode(`ttlroom-pq-v1:msg:${senderRole}`), PQ_MSG_KEY_BYTES] satisfies HkdfInput;
    nextChainKey = yield [
      index, chainKey, utf8.encode(`ttlroom-pq-v1:next:${senderRole}`), PQ_CHAIN_KEY_BYTES,
    ] satisfies HkdfInput;
    complete = true;
    return { msgKey, nextChainKey };
  } finally {
    if (!complete) zeroBytes(msgKey, nextChainKey);
  }
}

export function runKeySchedule<T>(schedule: Schedule<T>, crypto: Pick<CryptoProvider<Bytes>, 'hkdfSha256'>): T {
  let step = schedule.next();
  try {
    while (!step.done) step = schedule.next(crypto.hkdfSha256(...step.value));
    return step.value;
  } catch (error) {
    schedule.throw(error);
    throw error;
  }
}

export async function runKeyScheduleAsync<T>(schedule: Schedule<T>,
  crypto: Pick<CryptoProvider<Promise<Bytes>>, 'hkdfSha256'>, assertActive?: () => void): Promise<T> {
  let step = schedule.next();
  try {
    while (!step.done) {
      const key = await crypto.hkdfSha256(...step.value, assertActive);
      try {
        assertActive?.();
      } catch (error) {
        zeroBytes(key);
        throw error;
      }
      step = schedule.next(key);
    }
    return step.value;
  } catch (error) {
    schedule.throw(error);
    throw error;
  }
}
