import {
  base64UrlToBytes,
  decodeBase64UrlStrict,
  buildE2eeAad,
  bytesToBase64Url,
  decodeE2eeEnvelope,
  encodeE2eePayload,
  IV_BYTE_LENGTH,
  KEY_BYTE_LENGTH,
  parseE2eePayload,
  zeroBytes,
} from '@ttlroom/crypto';
import { webCrypto } from '@ttlroom/crypto/web';
import type { DecryptedPayload } from './types';

export { base64UrlToBytes, decodeBase64UrlStrict } from '@ttlroom/crypto';
export {
  bytesToBase64Url,
  CAPABILITY_TOKEN_BYTE_LENGTH,
  GCM_TAG_BYTE_LENGTH,
  IV_BYTE_LENGTH,
  isValidCapabilityToken,
  isValidRoomId,
  isValidRoomKey,
  KEY_BYTE_LENGTH,
  ROOM_ID_RE,
} from '@ttlroom/crypto';

export interface EncryptPayloadParams {
  roomId: string;
  role: string;
  kind: string;
  payload: DecryptedPayload;
}

export interface EncryptedPayload {
  iv: string;
  ciphertext: string;
}

export interface DecryptPayloadParams {
  roomId: string;
  role: string;
  kind: string;
  iv: string;
  ciphertext: string;
}

/**
 * Computes a short, non-reversible SHA-256 fingerprint of a 256-bit room key strictly in RAM.
 * Formats the first 8 digest bytes as 4 uppercase hex groups (`XXXX · XXXX · XXXX · XXXX`).
 * Never exposes or returns raw `#k=` key material.
 */
export async function computeKeyFingerprint(keyB64u: string): Promise<string | null> {
  const rawKeyBytes = decodeBase64UrlStrict(keyB64u);
  if (!rawKeyBytes || rawKeyBytes.byteLength !== KEY_BYTE_LENGTH) {
    zeroBytes(rawKeyBytes);
    return null;
  }
  try {
    const first8 = (await webCrypto.sha256(rawKeyBytes)).subarray(0, 8);
    const groups: string[] = [];
    for (let i = 0; i < 8; i += 2) {
      const hi = first8[i]!.toString(16).padStart(2, '0');
      const lo = first8[i + 1]!.toString(16).padStart(2, '0');
      groups.push(`${hi}${lo}`.toUpperCase());
    }
    return groups.join(' · ');
  } finally {
    zeroBytes(rawKeyBytes);
  }
}

function decodeRoomKey(keyB64u: string): Uint8Array<ArrayBuffer> {
  const key = base64UrlToBytes(keyB64u);
  if (key.byteLength !== KEY_BYTE_LENGTH) {
    zeroBytes(key);
    throw new Error(`Invalid room key length: expected ${KEY_BYTE_LENGTH} bytes, got ${key.byteLength}`);
  }
  return key;
}

export function generateRoomKey(): string {
  const raw = webCrypto.randomBytes(KEY_BYTE_LENGTH);
  try {
    return bytesToBase64Url(raw);
  } finally {
    zeroBytes(raw);
  }
}

export async function encryptPayload(keyB64u: string, params: EncryptPayloadParams): Promise<EncryptedPayload> {
  const { roomId, role, kind, payload } = params;
  const key = decodeRoomKey(keyB64u);
  let plaintext: Uint8Array | undefined;
  try {
    const iv = webCrypto.randomBytes(IV_BYTE_LENGTH);
    plaintext = encodeE2eePayload(payload);
    const combined = await webCrypto.encryptAesGcm(key, iv, buildE2eeAad(roomId, role, kind), plaintext);
    return { iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(combined) };
  } finally {
    zeroBytes(key, plaintext);
  }
}

export async function decryptPayload(keyB64u: string, params: DecryptPayloadParams): Promise<DecryptedPayload> {
  const { roomId, role, kind, iv, ciphertext } = params;
  const { ivBytes, ciphertextBytes } = decodeE2eeEnvelope(iv, ciphertext);
  const key = decodeRoomKey(keyB64u);
  let plaintext: Uint8Array | undefined;
  try {
    try {
      plaintext = await webCrypto.decryptAesGcm(key, ivBytes, buildE2eeAad(roomId, role, kind), ciphertextBytes);
    } catch {
      throw new Error('AES-256-GCM decryption failed: wrong room key or tampered AAD/IV/ciphertext');
    }
    return parseE2eePayload(plaintext);
  } finally {
    zeroBytes(key, plaintext);
  }
}
