import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  decodeBase64UrlStrict,
  isValidCapabilityToken,
  isValidRoomId,
  constantTimeEqual,
  PQ_SUITE_ID,
  PQ_IV_BYTES,
  PQ_GCM_TAG_BYTES,
  runKeyScheduleAsync,
  zeroBytes,
  type PqInitialKeyInput,
  type PqInnerPayload,
  type PqTranscript,
  PQ_ML_KEM_768_EK_BYTES,
  PQ_ML_KEM_768_CT_BYTES,
  PQ_X25519_PUBLIC_KEY_BYTES,
  PQ_HOST_PIN_BYTES,
  PQ_TRANSCRIPT_HASH_BYTES,
  PQ_SHARED_SECRET_BYTES,
  PQ_MAX_RATCHET_TURN_IDX,
  buildPqAad as pqAad,
  formatSasFingerprint as formatSas,
  hostPinPreimage,
  initialChainSchedule,
  isPqTurn,
  parsePqPayload,
  PqKeyScheduleError,
  PqPayloadError,
  ratchetStepSchedule,
  serializePqPayload,
  transcriptPreimage,
} from '@ttlroom/crypto';
import {
  createWebPqProvider,
  PqCryptoError,
} from '@ttlroom/crypto/web';
import {
  type AgentRole,
  type MessageKind,
  type PqGuestBundle,
  type PqHostBundle,
  type PqSuiteId,
} from './types';

export { PQ_SUITE_ID };

export {
  PQ_ML_KEM_768_EK_BYTES,
  PQ_ML_KEM_768_CT_BYTES,
  PQ_X25519_PUBLIC_KEY_BYTES,
  PQ_HOST_PIN_BYTES,
  PQ_TRANSCRIPT_HASH_BYTES,
  PQ_SHARED_SECRET_BYTES,
  PQ_ROOT_KEY_BYTES,
  PQ_CHAIN_KEY_BYTES,
  PQ_MSG_KEY_BYTES,
  PQ_MAX_RATCHET_TURN_IDX,
  PQ_IV_BYTES,
  PQ_GCM_TAG_BYTES,
  constantTimeEqual,
  isAllZeroBytes,
  zeroBytes,
} from '@ttlroom/crypto';
export {
  hkdfSha256,
  PqCryptoError,
  type PqCryptoErrorCode,
} from '@ttlroom/crypto/web';

const pqCrypto = createWebPqProvider(ml_kem768);
const textEncoder = new TextEncoder();

/**
 * Strictly decodes canonical unpadded base64url and verifies exact byte length.
 * Rejects whitespace, padding, non-base64url chars, non-canonical trailing bits, and wrong lengths.
 */
export function decodePqBase64UrlExact(
  input: string,
  expectedBytes: number,
  label: string,
): Uint8Array<ArrayBuffer> {
  if (typeof input !== 'string' || input.length === 0) {
    throw new PqCryptoError('PQ_INVALID_ENCODING', `${label} must be a non-empty base64url string`);
  }
  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = base64UrlToBytes(input);
  } catch (err) {
    throw new PqCryptoError(
      'PQ_INVALID_ENCODING',
      `${label} is not valid canonical base64url: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (decoded.byteLength !== expectedBytes) {
    throw new PqCryptoError(
      'PQ_INVALID_ENCODING',
      `${label} must decode to exact ${expectedBytes} bytes, got ${decoded.byteLength}`,
    );
  }
  return decoded;
}

export function isValidPqHostPin(pinB64Url: string): boolean {
  const decoded = decodeBase64UrlStrict(pinB64Url);
  return decoded !== null && decoded.byteLength === PQ_HOST_PIN_BYTES;
}

/**
 * Formats a keyless PQ guest invite URL:
 * `<origin>/r/<roomId>#g=<guestToken>&p=<hostPin>`
 * Never embeds any decryption key or query parameters.
 */
export function formatPqGuestInviteUrl(params: {
  origin: string;
  roomId: string;
  guestToken: string;
  hostPinB64Url: string;
  direction?: 'ask' | 'answer' | 'discuss';
  topic?: string;
}): string {
  const cleanOrigin = params.origin.trim().replace(/\/+$/, '');
  const parsed = new URL(cleanOrigin);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('origin must use http:// or https://');
  }
  if (!isValidRoomId(params.roomId)) {
    throw new Error('Invalid roomId for PQ guest invite URL');
  }
  if (!isValidCapabilityToken(params.guestToken)) {
    throw new Error('Invalid guestToken for PQ guest invite URL');
  }
  if (!isValidPqHostPin(params.hostPinB64Url)) {
    throw new Error('Invalid hostPinB64Url for PQ guest invite URL');
  }

  const fragmentParts = [
    `g=${encodeURIComponent(params.guestToken)}`,
    `p=${encodeURIComponent(params.hostPinB64Url)}`,
  ];
  if (params.direction) {
    fragmentParts.push(`d=${encodeURIComponent(params.direction)}`);
  }
  const cleanTopic = (params.topic ?? '').replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim();
  if (cleanTopic.length > 0) {
    fragmentParts.push(`t=${encodeURIComponent(cleanTopic)}`);
  }

  return `${parsed.origin}/r/${encodeURIComponent(params.roomId)}#${fragmentParts.join('&')}`;
}

export interface ParsedPqGuestFragment {
  roomId: string;
  guestToken: string;
  hostPin: string;
  direction?: 'ask' | 'answer' | 'discuss';
  topic: string;
}

/**
 * Strictly parses a keyless PQ guest invite fragment:
 * `/r/<roomId>#g=<guestToken>&p=<hostPin>[&m=pq_e2ee][&d=<direction>][&t=<topic>]`
 * Rejects combined `#k=` + `#p=`, `#h=`, duplicate params, wrong lengths, and non-canonical base64url.
 */
export function parsePqGuestFragment(pathname: string, hash: string): ParsedPqGuestFragment | null {
  const match = pathname.match(/^\/r\/([^/?#]+)\/?$/);
  if (!match || !match[1]) {
    return null;
  }
  let roomId: string;
  try {
    roomId = decodeURIComponent(match[1]);
  } catch {
    return null;
  }
  if (!isValidRoomId(roomId)) {
    return null;
  }

  const rawHash = hash.startsWith('#') ? hash.slice(1) : hash;
  if (!rawHash) {
    return null;
  }

  const params = new URLSearchParams(rawHash);
  if (params.has('h') || params.has('k')) {
    return null;
  }
  const gValues = params.getAll('g');
  const pValues = params.getAll('p');
  if (gValues.length !== 1 || pValues.length !== 1) {
    return null;
  }
  const guestToken = gValues[0] ?? '';
  const hostPin = pValues[0] ?? '';
  if (!isValidCapabilityToken(guestToken) || !isValidPqHostPin(hostPin)) {
    return null;
  }

  const mValues = params.getAll('m');
  if (mValues.length > 1) {
    return null;
  }
  if (mValues.length === 1 && mValues[0] !== 'pq_e2ee') {
    return null;
  }

  const dValues = params.getAll('d');
  if (dValues.length > 1) {
    return null;
  }
  let direction: 'ask' | 'answer' | 'discuss' | undefined;
  if (dValues.length === 1) {
    const rawDir = dValues[0] ?? '';
    if (rawDir !== 'ask' && rawDir !== 'answer' && rawDir !== 'discuss') {
      return null;
    }
    direction = rawDir;
  }

  const topic = (params.get('t') ?? '').replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim();
  return { roomId, guestToken, hostPin, direction, topic };
}

/**
 * Computes `hostPinBytes = SHA-256(utf8("ttlroom-pq-v1:host-pk:") || hostKemPk || hostX25519Pk)`.
 */
export async function computePqHostPinBytes(hostBundle: PqHostBundle): Promise<Uint8Array<ArrayBuffer>> {
  if (!hostBundle || hostBundle.suite !== PQ_SUITE_ID) {
    throw new PqCryptoError('PQ_INVALID_SUITE', `Unsupported PQ suite: ${String(hostBundle?.suite)}`);
  }
  const hostKemPk = decodePqBase64UrlExact(
    hostBundle.kemPublicKeyB64Url,
    PQ_ML_KEM_768_EK_BYTES,
    'kemPublicKeyB64Url',
  );
  const hostX25519Pk = decodePqBase64UrlExact(
    hostBundle.x25519PublicKeyB64Url,
    PQ_X25519_PUBLIC_KEY_BYTES,
    'x25519PublicKeyB64Url',
  );
  return pqCrypto.sha256(hostPinPreimage(hostKemPk, hostX25519Pk));
}

export async function computePqHostPinB64Url(hostBundle: PqHostBundle): Promise<string> {
  const bytes = await computePqHostPinBytes(hostBundle);
  return bytesToBase64Url(bytes);
}

/**
 * Computes `transcriptHashBytes = SHA-256(utf8("ttlroom-pq-v1:transcript:") || utf8(roomId) || 0x00 || hostKemPk || hostX25519Pk || guestKemCt || guestX25519Pk)`.
 */
export async function computePqTranscriptHashBytes(params: PqTranscript): Promise<Uint8Array<ArrayBuffer>> {
  return pqCrypto.sha256(transcriptPreimage(params));
}

/**
 * Formats the first 8 bytes of `transcriptHashBytes` as 16 uppercase hex digits
 * grouped in 4s (`XXXX XXXX XXXX XXXX`).
 */
export function formatPqSasFingerprint(transcriptHashBytes: Uint8Array): string {
  if (transcriptHashBytes.byteLength < 8) {
    throw new PqCryptoError('PQ_INVALID_ENCODING', 'transcriptHashBytes must be at least 8 bytes');
  }
  return formatSas(transcriptHashBytes);
}

export function formatPqSasFingerprintFromB64Url(transcriptHashB64Url: string): string {
  const bytes = decodePqBase64UrlExact(
    transcriptHashB64Url,
    PQ_TRANSCRIPT_HASH_BYTES,
    'transcriptHashB64Url',
  );
  return formatPqSasFingerprint(bytes);
}

export async function derivePqInitialChainKeys(params: PqInitialKeyInput & { assertActive?: () => void }) {
  const { ssKem, ssX25519, transcriptHashBytes, assertActive } = params;
  try {
    return await runKeyScheduleAsync(initialChainSchedule(params), pqCrypto, assertActive);
  } catch (error) {
    if (!(error instanceof PqKeyScheduleError)) throw error;
    switch (error.reason) {
      case 'x25519-zero':
        throw new PqCryptoError('PQ_X25519_LOW_ORDER',
          'X25519 shared secret is all-zero (RFC 7748 contributory check failed)');
      case 'kem-length':
        throw new PqCryptoError('PQ_INVALID_ENCODING',
          `ss_kem must be ${PQ_SHARED_SECRET_BYTES} bytes, got ${ssKem.byteLength}`);
      case 'x25519-length':
        throw new PqCryptoError('PQ_INVALID_ENCODING',
          `ss_x25519 must be ${PQ_SHARED_SECRET_BYTES} bytes, got ${ssX25519.byteLength}`);
      case 'transcript-length':
        throw new PqCryptoError('PQ_INVALID_ENCODING',
          `transcriptHashBytes must be ${PQ_TRANSCRIPT_HASH_BYTES} bytes, got ${transcriptHashBytes.byteLength}`);
      default:
        throw error;
    }
  }
}

export interface PqEncryptedEnvelope {
  iv: string;
  ciphertext: string;
  pqSuite: PqSuiteId;
  ratchetTurnIdx: number;
}

interface RatchetChainState {
  chainKey: Uint8Array<ArrayBuffer> | null;
  nextTurnIdx: number;
  queue: Promise<void>;
}

async function deriveRatchetStep(
  chainKey: Uint8Array,
  senderRole: AgentRole,
  turnIdx: number,
  assertActive: () => void,
) {
  try {
    return await runKeyScheduleAsync(ratchetStepSchedule(chainKey, senderRole, turnIdx), pqCrypto, assertActive);
  } catch (error) {
    if (!(error instanceof PqKeyScheduleError)) throw error;
    throw new PqCryptoError('PQ_INVALID_ENCODING', error.message);
  }
}

/**
 * RAM-only forward-secret per-sender monotonic HKDF ratchet session (`ttlroom-pq-v1`).
 * Never serialized to Web Storage. Calling `wipe()` zeroes all chain keys in place.
 */
export class PqRatchetSession {
  readonly roomId: string;
  readonly role: AgentRole;
  readonly suite: PqSuiteId = PQ_SUITE_ID;
  readonly transcriptHashB64Url: string;
  readonly sasFingerprint: string;

  private readonly chains: Record<AgentRole, RatchetChainState>;
  private wiped = false;
  private generation = 0;

  constructor(params: {
    roomId: string;
    role: AgentRole;
    transcriptHashB64Url: string;
    sasFingerprint: string;
    hostChainKey: Uint8Array<ArrayBuffer>;
    guestChainKey: Uint8Array<ArrayBuffer>;
  }) {
    this.roomId = params.roomId;
    this.role = params.role;
    this.transcriptHashB64Url = params.transcriptHashB64Url;
    this.sasFingerprint = params.sasFingerprint;
    this.chains = {
      host: {
        chainKey: params.hostChainKey,
        nextTurnIdx: 0,
        queue: Promise.resolve(),
      },
      guest: {
        chainKey: params.guestChainKey,
        nextTurnIdx: 0,
        queue: Promise.resolve(),
      },
    };
  }

  isWiped(): boolean {
    return this.wiped;
  }

  getNextTurnIdx(senderRole: AgentRole): number {
    return this.chains[senderRole].nextTurnIdx;
  }

  /**
   * @internal Exposes the live chain key reference strictly for zeroization assertions in tests.
   */
  getChainKeySnapshotForTesting(senderRole: AgentRole): Uint8Array | null {
    return this.chains[senderRole].chainKey;
  }

  wipe(): void {
    this.generation += 1;
    this.wiped = true;
    zeroBytes(this.chains.host.chainKey);
    zeroBytes(this.chains.guest.chainKey);
    this.chains.host.chainKey = null;
    this.chains.guest.chainKey = null;
  }

  private assertActive(expectedGeneration: number): void {
    if (this.wiped || this.generation !== expectedGeneration) {
      throw new PqCryptoError('PQ_SESSION_WIPED', 'PQ session has been wiped');
    }
  }

  private runSerialized<T>(senderRole: AgentRole, fn: () => Promise<T>): Promise<T> {
    const chain = this.chains[senderRole];
    const next = chain.queue.then(fn, fn);
    chain.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async encryptMessage(params: {
    senderRole?: AgentRole;
    kind: MessageKind;
    payload: Pick<PqInnerPayload, 'text' | 'agentLabel'>;
  }): Promise<PqEncryptedEnvelope> {
    const expectedGeneration = this.generation;
    const assertActive = () => this.assertActive(expectedGeneration);
    const senderRole = params.senderRole ?? this.role;
    const envelope = await this.runSerialized(senderRole, async () => {
      assertActive();
      const chain = this.chains[senderRole];
      const currentCk = chain.chainKey;
      if (!currentCk) {
        throw new PqCryptoError('PQ_SESSION_WIPED', 'PQ chain key has been wiped');
      }
      const turnIdx = chain.nextTurnIdx;
      if (!isPqTurn(turnIdx)) {
        throw new PqCryptoError(
          'PQ_RATCHET_OUT_OF_RANGE',
          `PQ ratchet turn index ${turnIdx} exceeds maximum (${PQ_MAX_RATCHET_TURN_IDX - 1})`,
        );
      }

      const { msgKey, nextChainKey } = await deriveRatchetStep(currentCk, senderRole, turnIdx, assertActive);
      let plaintext: Uint8Array<ArrayBuffer> | null = null;
      let iv: Uint8Array<ArrayBuffer> | null = null;
      let ciphertext: Uint8Array<ArrayBuffer> | null = null;
      let aad: Uint8Array<ArrayBuffer> | null = null;
      try {
        assertActive();
        try {
          const { text, agentLabel } = params.payload;
          plaintext = textEncoder.encode(serializePqPayload({ text, agentLabel, kind: params.kind }));
        } catch (error) {
          if (!(error instanceof PqPayloadError)) throw error;
          throw new PqCryptoError('PQ_INVALID_ENCODING', 'Invalid PQ inner payload');
        }
        iv = pqCrypto.randomBytes(PQ_IV_BYTES);
        aad = pqAad(this.roomId, senderRole, turnIdx, this.transcriptHashB64Url);
        ciphertext = await pqCrypto.encryptAesGcm(msgKey, iv, aad, plaintext, assertActive);
        assertActive();
        const envelope = {
          iv: bytesToBase64Url(iv),
          ciphertext: bytesToBase64Url(ciphertext),
          pqSuite: this.suite,
          ratchetTurnIdx: turnIdx,
        };
        chain.chainKey = nextChainKey;
        chain.nextTurnIdx = turnIdx + 1;
        zeroBytes(currentCk);
        return envelope;
      } finally {
        zeroBytes(msgKey);
        zeroBytes(plaintext);
        zeroBytes(aad);
        zeroBytes(iv);
        zeroBytes(ciphertext);
        if (chain.chainKey !== nextChainKey) zeroBytes(nextChainKey);
      }
    });
    assertActive();
    return envelope;
  }

  async decryptMessage(params: {
    senderRole: AgentRole;
    kind: MessageKind;
    iv: string;
    ciphertext: string;
    pqSuite: string;
    ratchetTurnIdx: number;
    isRevoked?: () => boolean;
  }): Promise<PqInnerPayload> {
    const expectedGeneration = this.generation;
    const assertActive = () => {
      if (params.isRevoked?.() && !this.wiped) this.wipe();
      this.assertActive(expectedGeneration);
    };
    const { senderRole, kind, iv, ciphertext, pqSuite, ratchetTurnIdx } = params;
    const payload = await this.runSerialized<PqInnerPayload>(senderRole, async () => {
      assertActive();
      if (pqSuite !== PQ_SUITE_ID) {
        throw new PqCryptoError('PQ_INVALID_SUITE', `Unsupported PQ suite: ${pqSuite}`);
      }
      if (!isPqTurn(ratchetTurnIdx)) {
        throw new PqCryptoError(
          'PQ_RATCHET_OUT_OF_RANGE',
          `Invalid ratchetTurnIdx: ${String(ratchetTurnIdx)}`,
        );
      }

      const chain = this.chains[senderRole];
      const currentCk = chain.chainKey;
      if (!currentCk) {
        throw new PqCryptoError('PQ_SESSION_WIPED', 'PQ chain key has been wiped');
      }
      if (ratchetTurnIdx < chain.nextTurnIdx) {
        throw new PqCryptoError(
          'PQ_RATCHET_REPLAY',
          `Ratchet turn ${ratchetTurnIdx} for ${senderRole} was already consumed (key erased for forward secrecy)`,
        );
      }
      if (ratchetTurnIdx > chain.nextTurnIdx) {
        throw new PqCryptoError(
          'PQ_RATCHET_OUT_OF_RANGE',
          `Out-of-order ratchet turn ${ratchetTurnIdx} for ${senderRole}; expected ${chain.nextTurnIdx}`,
        );
      }

      const ivBytes = decodePqBase64UrlExact(iv, PQ_IV_BYTES, 'iv');
      let ctBytes: Uint8Array<ArrayBuffer> | null = null;
      let plaintextBytes: Uint8Array<ArrayBuffer> | null = null;
      let step: Awaited<ReturnType<typeof deriveRatchetStep>> | undefined;
      let aad: Uint8Array<ArrayBuffer> | null = null;
      try {
        ctBytes = decodeBase64UrlStrict(ciphertext);
        if (!ctBytes || ctBytes.byteLength < PQ_GCM_TAG_BYTES) {
          throw new PqCryptoError('PQ_INVALID_ENCODING', 'Invalid PQ ciphertext encoding or length');
        }
        step = await deriveRatchetStep(currentCk, senderRole, ratchetTurnIdx, assertActive);
        assertActive();
        aad = pqAad(this.roomId, senderRole, ratchetTurnIdx, this.transcriptHashB64Url);
        try {
          plaintextBytes = await pqCrypto.decryptAesGcm(step.msgKey, ivBytes, aad, ctBytes, assertActive);
        } catch {
          assertActive();
          throw new PqCryptoError('PQ_DECRYPT_FAILED', 'PQ AES-256-GCM authentication failed');
        }
        assertActive();

        let innerPayload: PqInnerPayload;
        try {
          innerPayload = parsePqPayload(plaintextBytes, kind);
        } catch (error) {
          if (!(error instanceof PqPayloadError)) throw error;
          throw new PqCryptoError('PQ_DECRYPT_FAILED', error.reason === 'json' || error.reason === 'shape'
            ? error.message : 'Invalid PQ inner payload or mismatched message kind');
        }

        chain.chainKey = step.nextChainKey;
        chain.nextTurnIdx = ratchetTurnIdx + 1;
        zeroBytes(currentCk);
        return innerPayload;
      } finally {
        zeroBytes(ivBytes);
        zeroBytes(ctBytes);
        zeroBytes(plaintextBytes);
        zeroBytes(aad);
        if (step) {
          zeroBytes(step.msgKey);
          if (chain.chainKey !== step.nextChainKey) zeroBytes(step.nextChainKey);
        }
      }
    });
    assertActive();
    return payload;
  }
}

/**
 * Ephemeral Host PQ handshake handle held strictly in RAM until Guest handshake completes
 * or room closes/expires/burns.
 */
export class PqHostPendingHandshake {
  readonly hostBundle: PqHostBundle;
  readonly hostPinB64Url: string;
  readonly hostKemPk: Uint8Array<ArrayBuffer>;
  readonly hostX25519Pk: Uint8Array<ArrayBuffer>;

  /** @internal Raw ML-KEM-768 decapsulation key bytes (zeroed immediately on complete or wipe). */
  readonly skKem: Uint8Array;
  private skX25519: CryptoKey | null;
  private consumed = false;
  private generation = 0;

  constructor(params: {
    hostBundle: PqHostBundle;
    hostPinB64Url: string;
    hostKemPk: Uint8Array<ArrayBuffer>;
    hostX25519Pk: Uint8Array<ArrayBuffer>;
    skKem: Uint8Array;
    skX25519: CryptoKey;
  }) {
    this.hostBundle = params.hostBundle;
    this.hostPinB64Url = params.hostPinB64Url;
    this.hostKemPk = params.hostKemPk;
    this.hostX25519Pk = params.hostX25519Pk;
    this.skKem = params.skKem;
    this.skX25519 = params.skX25519;
  }

  isConsumed(): boolean {
    return this.consumed;
  }

  hasX25519PrivateKey(): boolean {
    return this.skX25519 !== null;
  }

  wipe(): void {
    this.generation += 1;
    this.consumed = true;
    zeroBytes(this.skKem);
    this.skX25519 = null;
  }

  async decapsulateAndDeriveSession(
    roomId: string,
    guestBundle: PqGuestBundle,
    isRevoked?: () => boolean,
  ): Promise<PqRatchetSession> {
    const expectedGeneration = this.generation;
    const assertActive = () => {
      if (isRevoked?.() && !this.consumed) this.wipe();
      if (this.consumed || this.generation !== expectedGeneration) {
        throw new PqCryptoError('PQ_HANDSHAKE_CONSUMED', 'Host PQ handshake has been consumed or wiped');
      }
    };
    assertActive();
    const privateKey = this.skX25519;
    if (!privateKey) {
      throw new PqCryptoError('PQ_HANDSHAKE_CONSUMED', 'Host PQ private key has been wiped');
    }
    if (!guestBundle || guestBundle.suite !== PQ_SUITE_ID) {
      throw new PqCryptoError(
        'PQ_INVALID_SUITE',
        `Unsupported PQ guest bundle suite: ${String(guestBundle?.suite)}`,
      );
    }

    const guestKemCt = decodePqBase64UrlExact(
      guestBundle.kemCiphertextB64Url,
      PQ_ML_KEM_768_CT_BYTES,
      'kemCiphertextB64Url',
    );
    const guestX25519Pk = decodePqBase64UrlExact(
      guestBundle.guestX25519PublicKeyB64Url,
      PQ_X25519_PUBLIC_KEY_BYTES,
      'guestX25519PublicKeyB64Url',
    );
    const receivedTranscriptHash = decodePqBase64UrlExact(
      guestBundle.transcriptHashB64Url,
      PQ_TRANSCRIPT_HASH_BYTES,
      'transcriptHashB64Url',
    );

    const computedTranscriptHash = await computePqTranscriptHashBytes({
      roomId,
      hostKemPk: this.hostKemPk,
      hostX25519Pk: this.hostX25519Pk,
      guestKemCt,
      guestX25519Pk,
    });
    assertActive();
    if (!constantTimeEqual(computedTranscriptHash, receivedTranscriptHash)) {
      throw new PqCryptoError(
        'PQ_TRANSCRIPT_MISMATCH',
        'Guest PQ transcriptHash does not match room handshake transcript',
      );
    }

    let ssKem: Uint8Array | null = null;
    let ssX25519: Uint8Array<ArrayBuffer> | null = null;
    let keys: Awaited<ReturnType<typeof derivePqInitialChainKeys>> | undefined;
    try {
      ssX25519 = await pqCrypto.deriveX25519SharedSecret(privateKey, guestX25519Pk, assertActive);
      assertActive();
      ssKem = pqCrypto.kem.decapsulate(guestKemCt, this.skKem);
      keys = await derivePqInitialChainKeys({
        ssKem, ssX25519, transcriptHashBytes: computedTranscriptHash, assertActive,
      });
      assertActive();

      const session = new PqRatchetSession({
        roomId,
        role: 'host',
        transcriptHashB64Url: bytesToBase64Url(computedTranscriptHash),
        sasFingerprint: formatPqSasFingerprint(computedTranscriptHash),
        ...keys,
      });
      keys = undefined; // Session owns both chain keys now.
      this.wipe();
      return session;
    } finally {
      zeroBytes(ssKem);
      zeroBytes(ssX25519);
      zeroBytes(keys?.hostChainKey);
      zeroBytes(keys?.guestChainKey);
    }
  }
}

/**
 * Host step 1: Generates ephemeral ML-KEM-768 + X25519 keypairs in RAM and computes `hostPinB64Url`.
 */
export async function generatePqHostHandshake(isRevoked?: () => boolean): Promise<PqHostPendingHandshake> {
  const assertActive = () => {
    if (isRevoked?.()) {
      throw new PqCryptoError('PQ_HANDSHAKE_CONSUMED', 'Host PQ handshake generation has been revoked');
    }
  };
  assertActive();
  const kemKeys = pqCrypto.kem.keygen();
  try {
    const hostKemPk = Uint8Array.from(kemKeys.publicKey);
    if (hostKemPk.byteLength !== PQ_ML_KEM_768_EK_BYTES) {
      throw new PqCryptoError('PQ_INVALID_ENCODING', 'Generated ML-KEM-768 ek must be 1184 bytes');
    }
    const { privateKey: skX25519, publicKeyRaw: hostX25519Pk } = await pqCrypto.generateX25519KeyPair(assertActive);
    assertActive();

    const hostBundle: PqHostBundle = {
      suite: PQ_SUITE_ID,
      kemPublicKeyB64Url: bytesToBase64Url(hostKemPk),
      x25519PublicKeyB64Url: bytesToBase64Url(hostX25519Pk),
    };
    const hostPinB64Url = await computePqHostPinB64Url(hostBundle);
    assertActive();

    return new PqHostPendingHandshake({
      hostBundle,
      hostPinB64Url,
      hostKemPk,
      hostX25519Pk,
      skKem: kemKeys.secretKey,
      skX25519,
    });
  } catch (err) {
    zeroBytes(kemKeys.secretKey);
    throw err;
  }
}

/**
 * Host step 2: Decapsulates `pqGuestBundle`, verifies `transcriptHash`, derives chain keys,
 * and immediately zeroes Host ephemeral private keys (`sk_kem`, `sk_x25519`), `ss_kem`, `ss_x25519`,
 * `ikm`, and `rootKey`.
 */
export async function completePqHostHandshake(
  pending: PqHostPendingHandshake,
  roomId: string,
  guestBundle: PqGuestBundle,
  isRevoked?: () => boolean,
): Promise<PqRatchetSession> {
  return pending.decapsulateAndDeriveSession(roomId, guestBundle, isRevoked);
}

/**
 * Verifies the server-delivered `pqHostBundle` against the out-of-band `#p=<hostPin>`
 * in constant time. Throws `PqCryptoError('PQ_HOST_PIN_MISMATCH')` on mismatch.
 */
export async function verifyPqHostPinOrThrow(
  hostBundle: PqHostBundle,
  expectedHostPinB64Url: string,
): Promise<{
  hostKemPk: Uint8Array<ArrayBuffer>;
  hostX25519Pk: Uint8Array<ArrayBuffer>;
  hostPinBytes: Uint8Array<ArrayBuffer>;
}> {
  if (!hostBundle || hostBundle.suite !== PQ_SUITE_ID) {
    throw new PqCryptoError('PQ_INVALID_SUITE', `Unsupported PQ suite: ${String(hostBundle?.suite)}`);
  }
  const expectedPinBytes = decodePqBase64UrlExact(
    expectedHostPinB64Url,
    PQ_HOST_PIN_BYTES,
    'expectedHostPinB64Url',
  );
  const hostKemPk = decodePqBase64UrlExact(
    hostBundle.kemPublicKeyB64Url,
    PQ_ML_KEM_768_EK_BYTES,
    'kemPublicKeyB64Url',
  );
  const hostX25519Pk = decodePqBase64UrlExact(
    hostBundle.x25519PublicKeyB64Url,
    PQ_X25519_PUBLIC_KEY_BYTES,
    'x25519PublicKeyB64Url',
  );

  const computedPinBytes = await pqCrypto.sha256(hostPinPreimage(hostKemPk, hostX25519Pk));
  if (!constantTimeEqual(computedPinBytes, expectedPinBytes)) {
    throw new PqCryptoError(
      'PQ_HOST_PIN_MISMATCH',
      'PQ_HOST_PIN_MISMATCH: Server-delivered host public key bundle does not match invite #p= pin',
    );
  }

  return { hostKemPk, hostX25519Pk, hostPinBytes: computedPinBytes };
}

/**
 * Guest handshake:
 * 1. Verifies `hostBundle` against `expectedHostPinB64Url` in constant time BEFORE encapsulating.
 * 2. Encapsulates ML-KEM-768 + generates ephemeral X25519 keypair and computes `ss_x25519`.
 * 3. Computes `transcriptHashBytes`, SAS fingerprint, and directional chain keys.
 * 4. Immediately zeroes all ephemeral secrets (`ss_kem`, `ss_x25519`, `ikm`, `rootKey`).
 */
export async function completePqGuestHandshake(params: {
  roomId: string;
  hostBundle: PqHostBundle;
  expectedHostPinB64Url: string;
  isRevoked?: () => boolean;
}): Promise<{
  guestBundle: PqGuestBundle;
  session: PqRatchetSession;
}> {
  const { roomId, hostBundle, expectedHostPinB64Url } = params;
  const assertActive = () => {
    if (params.isRevoked?.()) {
      throw new PqCryptoError('PQ_HANDSHAKE_CONSUMED', 'Guest PQ handshake has been revoked');
    }
  };
  assertActive();
  // Mandatory pin verification BEFORE running ML-KEM encapsulate or X25519 key agreement!
  const { hostKemPk, hostX25519Pk } = await verifyPqHostPinOrThrow(
    hostBundle,
    expectedHostPinB64Url,
  );

  let ssKem: Uint8Array | null = null;
  let ssX25519: Uint8Array<ArrayBuffer> | null = null;
  assertActive();
  let keys: Awaited<ReturnType<typeof derivePqInitialChainKeys>> | undefined;
  try {
    const { privateKey, publicKeyRaw: guestX25519Pk } = await pqCrypto.generateX25519KeyPair(assertActive);
    assertActive();

    ssX25519 = await pqCrypto.deriveX25519SharedSecret(privateKey, hostX25519Pk, assertActive);
    assertActive();
    const encap = pqCrypto.kem.encapsulate(hostKemPk);
    ssKem = encap.sharedSecret;
    const guestKemCt = Uint8Array.from(encap.cipherText);
    if (guestKemCt.byteLength !== PQ_ML_KEM_768_CT_BYTES) {
      throw new PqCryptoError('PQ_INVALID_ENCODING', 'ML-KEM-768 ciphertext must be 1088 bytes');
    }

    const transcriptHashBytes = await computePqTranscriptHashBytes({
      roomId,
      hostKemPk,
      hostX25519Pk,
      guestKemCt,
      guestX25519Pk,
    });

    assertActive();
    keys = await derivePqInitialChainKeys({
      ssKem,
      ssX25519,
      transcriptHashBytes,
      assertActive,
    });
    assertActive();

    const transcriptHashB64Url = bytesToBase64Url(transcriptHashBytes);
    const sasFingerprint = formatPqSasFingerprint(transcriptHashBytes);

    const guestBundle: PqGuestBundle = {
      suite: PQ_SUITE_ID,
      kemCiphertextB64Url: bytesToBase64Url(guestKemCt),
      guestX25519PublicKeyB64Url: bytesToBase64Url(guestX25519Pk),
      transcriptHashB64Url,
    };

    const session = new PqRatchetSession({
      roomId,
      role: 'guest',
      transcriptHashB64Url,
      sasFingerprint,
      ...keys,
    });

    keys = undefined; // Session owns both chain keys now.
    return { guestBundle, session };
  } finally {
    zeroBytes(keys?.hostChainKey);
    zeroBytes(keys?.guestChainKey);
    zeroBytes(ssKem);
    zeroBytes(ssX25519);
  }
}
