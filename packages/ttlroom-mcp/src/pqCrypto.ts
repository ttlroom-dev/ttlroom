import crypto from 'node:crypto';
import {
  bytesToBase64Url,
  GCM_TAG_BYTE_LENGTH,
  IV_BYTE_LENGTH,
  PQ_SUITE_ID,
  isAllZeroBytes,
  zeroBytes,
  type PqInitialKeyInput,
  type PqTranscript,
  runKeySchedule,
  PQ_ML_KEM_768_EK_BYTES,
  PQ_ML_KEM_768_CT_BYTES,
  PQ_X25519_PUBLIC_KEY_BYTES,
  PQ_HOST_PIN_BYTES,
  PQ_TRANSCRIPT_HASH_BYTES,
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
  nodeCrypto,
  PqCryptoError,
  extractRawMlKem768PublicKey,
  extractRawX25519PublicKey,
  importRawMlKem768PublicKey,
  importRawX25519PublicKey,
} from '@ttlroom/crypto/node';
import { base64UrlToBytes, zeroBuffer } from './crypto.js';
import {
  type MessageKind,
  type ParticipantRole,
  type PqEstablishedRatchetState,
  type PqGuestBundle,
  type PqHostBundle,
  type PqOutboundEnvelope,
  type PqPendingHostKeys,
  type PqPlaintext,
  type PqSessionState,
} from './types.js';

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
} from '@ttlroom/crypto';
export {
  extractRawMlKem768PublicKey,
  extractRawX25519PublicKey,
  importRawMlKem768PublicKey,
  importRawX25519PublicKey,
  ML_KEM_768_SPKI_PREFIX,
  X25519_SPKI_PREFIX,
  PqCryptoError,
  type PqCryptoErrorCode,
} from '@ttlroom/crypto/node';
export { isAllZeroBytes, zeroBytes as zeroBuffers } from '@ttlroom/crypto';
const zeroBuffers = zeroBytes;

// Relay limits on decoded ciphertext (including tag) and raw HTTP JSON.
export const PQ_MAX_MESSAGE_BYTES = 16_384;
const MAX_BODY_BYTES = 32_768;

export function zeroPendingHostKeys(keys: PqPendingHostKeys | null | undefined): void {
  if (!keys) {
    return;
  }
  zeroBuffers(
    keys.kemPrivateKeyDer,
    keys.x25519PrivateKeyDer,
    keys.hostKemPk,
    keys.hostX25519Pk,
  );
}

export function zeroEstablishedRatchet(ratchet: PqEstablishedRatchetState | null | undefined): void {
  if (!ratchet) {
    return;
  }
  zeroBuffers(ratchet.hostChainKey, ratchet.guestChainKey);
  ratchet.transcriptHashB64Url = '';
  ratchet.sasFingerprint = '';
}

export function zeroPqSessionState(pq: PqSessionState | null | undefined): void {
  if (!pq) {
    return;
  }
  zeroPendingHostKeys(pq.pendingHostKeys);
  pq.pendingHostKeys = null;
  zeroEstablishedRatchet(pq.ratchet);
  pq.ratchet = null;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * `hostPinBytes = SHA-256(utf8("ttlroom-pq-v1:host-pk:") || hostKemPk || hostX25519Pk)`
 */
export function computeHostPin(hostKemPk: Uint8Array, hostX25519Pk: Uint8Array): Buffer {
  if (hostKemPk.byteLength !== PQ_ML_KEM_768_EK_BYTES) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `hostKemPk must be exact ${PQ_ML_KEM_768_EK_BYTES} bytes`,
    );
  }
  if (hostX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `hostX25519Pk must be exact ${PQ_X25519_PUBLIC_KEY_BYTES} bytes`,
    );
  }
  return nodeCrypto.sha256(hostPinPreimage(hostKemPk, hostX25519Pk));
}

export type VerifyHostPinResult =
  | { ok: true; hostKemPk: Buffer; hostX25519Pk: Buffer }
  | { ok: false; code: 'PQ_HOST_PIN_MISMATCH' | 'PQ_INVALID_BUNDLE'; message: string };

/**
 * Strictly decodes a server-delivered `pqHostBundle` and verifies `hostPin` in
 * constant time BEFORE the guest encapsulates or submits `/pq-handshake`.
 */
export function verifyHostBundlePin(
  bundle: PqHostBundle | null | undefined,
  expectedHostPin: Uint8Array,
): VerifyHostPinResult {
  if (
    !bundle ||
    bundle.suite !== PQ_SUITE_ID ||
    typeof bundle.kemPublicKeyB64Url !== 'string' ||
    typeof bundle.x25519PublicKeyB64Url !== 'string'
  ) {
    return {
      ok: false,
      code: 'PQ_INVALID_BUNDLE',
      message: 'Server returned an invalid or missing pqHostBundle.',
    };
  }
  if (expectedHostPin.byteLength !== PQ_HOST_PIN_BYTES) {
    return {
      ok: false,
      code: 'PQ_HOST_PIN_MISMATCH',
      message: 'Expected host public-key pin must be 32 bytes.',
    };
  }

  let hostKemPk: Buffer;
  let hostX25519Pk: Buffer;
  try {
    hostKemPk = base64UrlToBytes(bundle.kemPublicKeyB64Url);
    hostX25519Pk = base64UrlToBytes(bundle.x25519PublicKeyB64Url);
  } catch {
    return {
      ok: false,
      code: 'PQ_INVALID_BUNDLE',
      message: 'pqHostBundle contains non-canonical base64url public keys.',
    };
  }

  if (
    hostKemPk.byteLength !== PQ_ML_KEM_768_EK_BYTES ||
    hostX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES
  ) {
    zeroBuffers(hostKemPk, hostX25519Pk);
    return {
      ok: false,
      code: 'PQ_INVALID_BUNDLE',
      message: 'pqHostBundle public key lengths do not match ml-kem-768-x25519-hkdf-sha256.',
    };
  }

  const computedPin = computeHostPin(hostKemPk, hostX25519Pk);
  try {
    if (!constantTimeEqual(computedPin, expectedHostPin)) {
      zeroBuffers(hostKemPk, hostX25519Pk);
      return {
        ok: false,
        code: 'PQ_HOST_PIN_MISMATCH',
        message:
          'Host public-key bundle does not match the #p= host pin in the invite URL. Aborting before encapsulation.',
      };
    }
    return { ok: true, hostKemPk, hostX25519Pk };
  } finally {
    zeroBuffer(computedPin);
  }
}

/**
 * `transcriptHashBytes = SHA-256(utf8("ttlroom-pq-v1:transcript:") || utf8(roomId) || 0x00 || hostKemPk || hostX25519Pk || guestKemCt || guestX25519Pk)`
 */
export function computeTranscriptHash(params: PqTranscript): Buffer {
  const { roomId, hostKemPk, hostX25519Pk, guestKemCt, guestX25519Pk } = params;
  if (typeof roomId !== 'string' || roomId.length === 0) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'roomId must be a non-empty string');
  }
  if (hostKemPk.byteLength !== PQ_ML_KEM_768_EK_BYTES) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid hostKemPk length');
  }
  if (hostX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid hostX25519Pk length');
  }
  if (guestKemCt.byteLength !== PQ_ML_KEM_768_CT_BYTES) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid guestKemCt length');
  }
  if (guestX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid guestX25519Pk length');
  }

  return nodeCrypto.sha256(transcriptPreimage(params));
}

/**
 * Formats the first 8 bytes of `transcriptHashBytes` as 16 uppercase hex digits
 * grouped in 4s (`XXXX XXXX XXXX XXXX`).
 */
export function formatSasFingerprint(transcriptHashBytes: Uint8Array): string {
  if (transcriptHashBytes.byteLength !== PQ_TRANSCRIPT_HASH_BYTES) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `transcriptHashBytes must be exact ${PQ_TRANSCRIPT_HASH_BYTES} bytes`,
    );
  }
  return formatSas(transcriptHashBytes);
}

/**
 * Hybrid combiner + directional initial chain key derivation (`ttlroom-pq-v1` spec §5).
 * Enforces RFC 7748 all-zero `ss_x25519` rejection and zeroes `ikm` and `rootKey` immediately.
 */
export function derivePqInitialChainKeys(params: PqInitialKeyInput): PqEstablishedRatchetState {
  const { transcriptHashBytes } = params;
  try {
    const { hostChainKey, guestChainKey } = runKeySchedule(initialChainSchedule(params), nodeCrypto);
    return {
      transcriptHashB64Url: bytesToBase64Url(transcriptHashBytes),
      sasFingerprint: formatSasFingerprint(transcriptHashBytes),
      hostChainKey: bufferView(hostChainKey),
      guestChainKey: bufferView(guestChainKey),
      nextHostTurnIdx: 0,
      nextGuestTurnIdx: 0,
    };
  } catch (error) {
    if (!(error instanceof PqKeyScheduleError)) throw error;
    switch (error.reason) {
      case 'x25519-zero':
        throw new PqCryptoError('PQ_LOW_ORDER_X25519',
          'RFC 7748 contributory check failed: X25519 shared secret is all-zero');
      case 'kem-length':
        throw new PqCryptoError('PQ_INVALID_BUNDLE', 'ss_kem must be exact 32 bytes');
      case 'x25519-length':
        throw new PqCryptoError('PQ_INVALID_BUNDLE', 'ss_x25519 must be exact 32 bytes');
      case 'transcript-length':
        throw new PqCryptoError('PQ_INVALID_BUNDLE', 'transcriptHashBytes must be exact 32 bytes');
      default:
        throw error;
    }
  }
}

function bufferView(bytes: Uint8Array): Buffer {
  return Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

export interface GeneratedPqHostMaterial {
  pendingHostKeys: PqPendingHostKeys;
  pqHostBundle: PqHostBundle;
  hostPinB64Url: string;
}

/**
 * Generates ephemeral Host ML-KEM-768 and X25519 keypairs in RAM, exports private
 * keys into explicitly zeroable PKCS#8 DER Buffers, builds `pqHostBundle`, and
 * computes the keyless `#p=` host pin.
 */
export function generatePqHostKeyMaterial(): GeneratedPqHostMaterial {
  const kemPair = nodeCrypto.generateKemKeyPair();
  const x25519Pair = nodeCrypto.generateX25519KeyPair();

  const hostKemPk = extractRawMlKem768PublicKey(kemPair.publicKey);
  const hostX25519Pk = extractRawX25519PublicKey(x25519Pair.publicKey);
  const kemPrivateKeyDer = kemPair.privateKey.export({ type: 'pkcs8', format: 'der' });
  const x25519PrivateKeyDer = x25519Pair.privateKey.export({ type: 'pkcs8', format: 'der' });

  const hostPinBytes = computeHostPin(hostKemPk, hostX25519Pk);
  try {
    const hostPinB64Url = bytesToBase64Url(hostPinBytes);
    const pqHostBundle: PqHostBundle = {
      suite: PQ_SUITE_ID,
      kemPublicKeyB64Url: bytesToBase64Url(hostKemPk),
      x25519PublicKeyB64Url: bytesToBase64Url(hostX25519Pk),
    };
    return {
      pendingHostKeys: {
        hostKemPk,
        hostX25519Pk,
        kemPrivateKeyDer,
        x25519PrivateKeyDer,
      },
      pqHostBundle,
      hostPinB64Url,
    };
  } finally {
    zeroBuffer(hostPinBytes);
  }
}

export interface GuestHandshakeOutcome {
  pqGuestBundle: PqGuestBundle;
  ratchet: PqEstablishedRatchetState;
}

/**
 * Guest-side hybrid ML-KEM-768 encapsulation + X25519 key exchange + directional
 * initial chain key derivation. Immediately zeroes ephemeral X25519 private material,
 * `ss_kem`, `ss_x25519`, `ikm`, and `rootKey`.
 */
export function guestEncapsulateAndDerive(params: {
  roomId: string;
  hostKemPk: Uint8Array;
  hostX25519Pk: Uint8Array;
}): GuestHandshakeOutcome {
  const { roomId, hostKemPk, hostX25519Pk } = params;
  const hostKemPub = importRawMlKem768PublicKey(hostKemPk);
  const hostX25519Pub = importRawX25519PublicKey(hostX25519Pk);
  const guestX25519Pair = nodeCrypto.generateX25519KeyPair();
  const guestX25519Pk = extractRawX25519PublicKey(guestX25519Pair.publicKey);

  let guestKemCt: Buffer | null = null;
  let ssKem: Buffer | null = null;
  let ssX25519: Buffer | null = null;
  let transcriptHashBytes: Buffer | null = null;

  try {
    const encap = nodeCrypto.encapsulate(hostKemPub);
    guestKemCt = encap.ciphertext;
    ssKem = encap.sharedKey;

    try {
      ssX25519 = nodeCrypto.diffieHellman({
        privateKey: guestX25519Pair.privateKey,
        publicKey: hostX25519Pub,
      });
    } catch {
      throw new PqCryptoError(
        'PQ_LOW_ORDER_X25519',
        'X25519 key agreement failed (invalid or low-order host public key)',
      );
    }

    transcriptHashBytes = computeTranscriptHash({
      roomId,
      hostKemPk,
      hostX25519Pk,
      guestKemCt,
      guestX25519Pk,
    });

    const ratchet = derivePqInitialChainKeys({
      ssKem,
      ssX25519,
      transcriptHashBytes,
    });

    const pqGuestBundle: PqGuestBundle = {
      suite: PQ_SUITE_ID,
      kemCiphertextB64Url: bytesToBase64Url(guestKemCt),
      guestX25519PublicKeyB64Url: bytesToBase64Url(guestX25519Pk),
      transcriptHashB64Url: ratchet.transcriptHashB64Url,
    };

    return { pqGuestBundle, ratchet };
  } finally {
    zeroBuffers(ssKem, ssX25519, guestKemCt, guestX25519Pk, transcriptHashBytes);
  }
}

/**
 * Host-side transcript verification + ML-KEM-768 decapsulation + X25519 key agreement
 * + directional initial chain key derivation.
 * Immediately zeroes `pendingHostKeys` (including `kemPrivateKeyDer`, `x25519PrivateKeyDer`,
 * public keys), `ss_kem`, `ss_x25519`, `ikm`, and `rootKey` in `finally`.
 */
export function hostDecapsulateAndDerive(params: {
  roomId: string;
  pendingHostKeys: PqPendingHostKeys;
  guestBundle: PqGuestBundle;
}): PqEstablishedRatchetState {
  const { roomId, pendingHostKeys, guestBundle } = params;

  let guestKemCt: Buffer | null = null;
  let guestX25519Pk: Buffer | null = null;
  let providedTranscriptHash: Buffer | null = null;
  let computedTranscriptHash: Buffer | null = null;
  let ssKem: Buffer | null = null;
  let ssX25519: Buffer | null = null;

  try {
    if (
      !guestBundle ||
      guestBundle.suite !== PQ_SUITE_ID ||
      typeof guestBundle.kemCiphertextB64Url !== 'string' ||
      typeof guestBundle.guestX25519PublicKeyB64Url !== 'string' ||
      typeof guestBundle.transcriptHashB64Url !== 'string'
    ) {
      throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid pqGuestBundle fields or suite');
    }

    try {
      guestKemCt = base64UrlToBytes(guestBundle.kemCiphertextB64Url);
      guestX25519Pk = base64UrlToBytes(guestBundle.guestX25519PublicKeyB64Url);
      providedTranscriptHash = base64UrlToBytes(guestBundle.transcriptHashB64Url);
    } catch {
      throw new PqCryptoError(
        'PQ_INVALID_BUNDLE',
        'pqGuestBundle contains non-canonical base64url encoding',
      );
    }

    if (
      guestKemCt.byteLength !== PQ_ML_KEM_768_CT_BYTES ||
      guestX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES ||
      providedTranscriptHash.byteLength !== PQ_TRANSCRIPT_HASH_BYTES
    ) {
      throw new PqCryptoError('PQ_INVALID_BUNDLE', 'pqGuestBundle decoded byte lengths are invalid');
    }

    computedTranscriptHash = computeTranscriptHash({
      roomId,
      hostKemPk: pendingHostKeys.hostKemPk,
      hostX25519Pk: pendingHostKeys.hostX25519Pk,
      guestKemCt,
      guestX25519Pk,
    });

    if (!constantTimeEqual(computedTranscriptHash, providedTranscriptHash)) {
      throw new PqCryptoError(
        'PQ_TRANSCRIPT_MISMATCH',
        'Guest pqGuestBundle transcriptHashB64Url does not match computed transcript hash',
      );
    }

    const kemPrivateKey = crypto.createPrivateKey({
      key: pendingHostKeys.kemPrivateKeyDer,
      format: 'der',
      type: 'pkcs8',
    });
    const x25519PrivateKey = crypto.createPrivateKey({
      key: pendingHostKeys.x25519PrivateKeyDer,
      format: 'der',
      type: 'pkcs8',
    });
    const guestX25519Pub = importRawX25519PublicKey(guestX25519Pk);

    ssKem = nodeCrypto.decapsulate(kemPrivateKey, guestKemCt);
    try {
      ssX25519 = nodeCrypto.diffieHellman({
        privateKey: x25519PrivateKey,
        publicKey: guestX25519Pub,
      });
    } catch {
      throw new PqCryptoError(
        'PQ_LOW_ORDER_X25519',
        'X25519 key agreement failed (invalid or low-order guest public key)',
      );
    }

    return derivePqInitialChainKeys({
      ssKem,
      ssX25519,
      transcriptHashBytes: computedTranscriptHash,
    });
  } finally {
    zeroPendingHostKeys(pendingHostKeys);
    zeroBuffers(
      guestKemCt,
      guestX25519Pk,
      providedTranscriptHash,
      computedTranscriptHash,
      ssKem,
      ssX25519,
    );
  }
}

export function buildPqAad(params: {
  roomId: string;
  senderRole: ParticipantRole;
  turnIdx: number;
  transcriptHashB64Url: string;
}): Buffer {
  const { roomId, senderRole, turnIdx, transcriptHashB64Url } = params;
  return bufferView(pqAad(roomId, senderRole, turnIdx, transcriptHashB64Url));
}

function deriveRatchetStep(chainKey: Uint8Array, senderRole: ParticipantRole, turnIdx: number) {
  try {
    const { msgKey, nextChainKey } = runKeySchedule(ratchetStepSchedule(chainKey, senderRole, turnIdx), nodeCrypto);
    return { msgKey, nextChainKey: bufferView(nextChainKey) };
  } catch (error) {
    if (!(error instanceof PqKeyScheduleError)) throw error;
    if (error.reason === 'chain-length') {
      throw new PqCryptoError('PQ_DECRYPT_FAILED', 'Invalid ratchet chain key length');
    }
    throw new PqCryptoError(
      'PQ_RATCHET_LIMIT_EXCEEDED',
      `Ratchet turnIdx must be an integer in 0..${PQ_MAX_RATCHET_TURN_IDX - 1}`,
    );
  }
}

/** Preflight can run before a host completes the handshake and owns a ratchet. */
export function preparePqPlaintext(payload: PqPlaintext, turnIdx: number) {
  const { text, agentLabel, kind } = payload;
  if (kind !== 'msg' && kind !== 'done') {
    throw new PqCryptoError('PQ_DECRYPT_FAILED', 'PQ payload kind must be "msg" or "done"');
  }
  let innerJson: string;
  try {
    innerJson = serializePqPayload({ text, agentLabel, kind });
  } catch (error) {
    if (!(error instanceof PqPayloadError)) throw error;
    throw new PqCryptoError('PQ_DECRYPT_FAILED', 'Invalid PQ inner payload');
  }
  const ciphertextBytes = Buffer.byteLength(innerJson, 'utf8') + GCM_TAG_BYTE_LENGTH;
  if (ciphertextBytes > PQ_MAX_MESSAGE_BYTES) {
    throw new PqCryptoError(
      'MESSAGE_BYTES_EXCEEDED', 'Encrypted PQ message exceeds the relay per-message byte limit.',
    );
  }
  const header = {
    kind,
    iv: 'A'.repeat(Math.ceil(IV_BYTE_LENGTH * 4 / 3)),
    ciphertext: '',
    pqSuite: PQ_SUITE_ID,
    ratchetTurnIdx: turnIdx,
  } as const;
  // Unpadded base64url is ASCII and never needs JSON escaping. Use exactly
  // the same fields as the object serialized by the relay client.
  const projectedBodyBytes = Buffer.byteLength(JSON.stringify(header), 'utf8') +
    Math.ceil(ciphertextBytes * 4 / 3);
  if (projectedBodyBytes > MAX_BODY_BYTES) {
    throw new PqCryptoError(
      'PAYLOAD_TOO_LARGE', 'Encrypted PQ envelope exceeds the relay request body limit.',
    );
  }
  return { innerJson, header, ciphertextBytes };
}

/**
 * Encrypts a JSON payload using the sender's monotonic HKDF ratchet (`ttlroom-pq-v1` §6).
 * Immediately zeroes consumed `CK_n`, `msgKey_n`, and plaintext buffer.
 */
export function encryptPqRatchetPayload(
  ratchet: PqEstablishedRatchetState,
  params: {
    roomId: string;
    senderRole: ParticipantRole;
    payload: PqPlaintext;
  },
): PqOutboundEnvelope {
  const { roomId, senderRole, payload } = params;
  const turnIdx = senderRole === 'host' ? ratchet.nextHostTurnIdx : ratchet.nextGuestTurnIdx;
  if (!isPqTurn(turnIdx)) {
    throw new PqCryptoError(
      'PQ_RATCHET_LIMIT_EXCEEDED',
      `PQ ratchet limit reached for ${senderRole} (max ${PQ_MAX_RATCHET_TURN_IDX} turns per sender)`,
    );
  }
  const { innerJson, header } = preparePqPlaintext(payload, turnIdx);
  const iv = nodeCrypto.randomBytes(IV_BYTE_LENGTH);
  const aad = buildPqAad({
    roomId,
    senderRole,
    turnIdx,
    transcriptHashB64Url: ratchet.transcriptHashB64Url,
  });
  const currentChainKey = senderRole === 'host' ? ratchet.hostChainKey : ratchet.guestChainKey;
  const { msgKey, nextChainKey } = deriveRatchetStep(currentChainKey, senderRole, turnIdx);

  let plaintext: Buffer | undefined;
  let encryptedOk = false;
  try {
    plaintext = Buffer.from(innerJson, 'utf8');
    const combined = nodeCrypto.encryptAesGcm(msgKey, iv, aad, plaintext);
    const envelope = Object.freeze({
      ...header,
      iv: iv.toString('base64url'),
      ciphertext: combined.toString('base64url'),
    });

    // Commit ratchet advance and immediately zero consumed CK_n!
    if (senderRole === 'host') {
      ratchet.hostChainKey = nextChainKey;
      ratchet.nextHostTurnIdx = turnIdx + 1;
    } else {
      ratchet.guestChainKey = nextChainKey;
      ratchet.nextGuestTurnIdx = turnIdx + 1;
    }
    zeroBuffer(currentChainKey);
    encryptedOk = true;

    return envelope;
  } finally {
    zeroBuffers(msgKey, plaintext);
    if (!encryptedOk) {
      zeroBuffer(nextChainKey);
    }
  }
}

/**
 * Decrypts a ratcheted `pq_e2ee` message, enforcing exact monotonic `ratchetTurnIdx`
 * and exact AAD verification. Zeroes `msgKey_n` and plaintext buffer in `finally`,
 * and zeroes consumed `CK_n` immediately upon authentication success (leaving `CK_n`
 * untouched if authentication fails).
 */
export function decryptPqRatchetPayload(
  ratchet: PqEstablishedRatchetState,
  params: {
    roomId: string;
    senderRole: ParticipantRole;
    kind: MessageKind;
    pqSuite: string | undefined;
    ratchetTurnIdx: number | undefined;
    iv: string;
    ciphertext: string;
  },
): PqPlaintext {
  const { roomId, senderRole, kind, pqSuite, ratchetTurnIdx, iv, ciphertext } = params;

  if (pqSuite !== PQ_SUITE_ID) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', `Unsupported or missing pqSuite: ${String(pqSuite)}`);
  }
  if (
    ratchetTurnIdx === undefined || !isPqTurn(ratchetTurnIdx)
  ) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `Invalid ratchetTurnIdx: expected integer in 0..${PQ_MAX_RATCHET_TURN_IDX - 1}`,
    );
  }

  const expectedTurnIdx =
    senderRole === 'host' ? ratchet.nextHostTurnIdx : ratchet.nextGuestTurnIdx;
  if (ratchetTurnIdx < expectedTurnIdx) {
    throw new PqCryptoError(
      'PQ_RATCHET_REPLAY',
      `Ratchet replay detected for ${senderRole}: received turnIdx ${ratchetTurnIdx}, expected ${expectedTurnIdx}`,
    );
  }
  if (ratchetTurnIdx > expectedTurnIdx) {
    throw new PqCryptoError(
      'PQ_RATCHET_OUT_OF_ORDER',
      `Out-of-order ratchet turnIdx for ${senderRole}: received ${ratchetTurnIdx}, expected ${expectedTurnIdx}`,
    );
  }

  let ivBytes: Buffer;
  let combinedBytes: Buffer;
  try {
    ivBytes = base64UrlToBytes(iv);
    combinedBytes = base64UrlToBytes(ciphertext);
  } catch (err) {
    throw new PqCryptoError(
      'PQ_DECRYPT_FAILED',
      `Failed to decode PQ encrypted envelope: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new PqCryptoError(
      'PQ_DECRYPT_FAILED',
      `Invalid IV length: expected ${IV_BYTE_LENGTH} bytes, got ${ivBytes.byteLength}`,
    );
  }
  if (combinedBytes.byteLength < GCM_TAG_BYTE_LENGTH) {
    throw new PqCryptoError(
      'PQ_DECRYPT_FAILED',
      'Invalid ciphertext: shorter than 16-byte GCM auth tag',
    );
  }

  const aad = buildPqAad({
    roomId,
    senderRole,
    turnIdx: ratchetTurnIdx,
    transcriptHashB64Url: ratchet.transcriptHashB64Url,
  });

  const currentChainKey = senderRole === 'host' ? ratchet.hostChainKey : ratchet.guestChainKey;
  const { msgKey, nextChainKey } = deriveRatchetStep(currentChainKey, senderRole, ratchetTurnIdx);

  let decrypted: Buffer | null = null;
  let committed = false;

  try {
    try {
      decrypted = nodeCrypto.decryptAesGcm(msgKey, ivBytes, aad, combinedBytes);
    } catch {
      throw new PqCryptoError(
        'PQ_DECRYPT_FAILED',
        'PQ AES-256-GCM decryption failed: wrong ratchet key or tampered AAD/IV/ciphertext',
      );
    }

    let payload: PqPlaintext;
    try {
      payload = parsePqPayload(decrypted, kind);
    } catch (error) {
      if (!(error instanceof PqPayloadError)) throw error;
      throw new PqCryptoError('PQ_DECRYPT_FAILED', error.reason === 'shape'
        ? 'Decrypted PQ payload must contain exactly text, agentLabel, and kind ("msg" or "done")'
        : error.message);
    }

    // Advance ratchet and immediately zero consumed CK_n only after full authentication & parse!
    if (senderRole === 'host') {
      ratchet.hostChainKey = nextChainKey;
      ratchet.nextHostTurnIdx = expectedTurnIdx + 1;
    } else {
      ratchet.guestChainKey = nextChainKey;
      ratchet.nextGuestTurnIdx = expectedTurnIdx + 1;
    }
    zeroBuffer(currentChainKey);
    committed = true;

    return payload;
  } finally {
    zeroBuffers(msgKey, decrypted);
    if (!committed) {
      zeroBuffer(nextChainKey);
    }
  }
}
