import {
  base64UrlToBytes as decode,
  buildE2eeAad,
  bytesToBase64Url,
  decodeE2eeEnvelope,
  encodeE2eePayload,
  IV_BYTE_LENGTH,
  KEY_BYTE_LENGTH,
  parseE2eePayload,
  zeroBytes,
} from '@ttlroom/crypto';
import { nodeCrypto } from '@ttlroom/crypto/node';
import type { DecryptedPayload, MessageKind, ParticipantRole } from './types.js';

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

export interface EncryptMessageParams {
  roomId: string;
  role: ParticipantRole;
  kind: MessageKind;
  payload: DecryptedPayload;
}

export interface EncryptedEnvelope {
  iv: string;
  ciphertext: string;
}

export interface DecryptMessageParams {
  roomId: string;
  role: ParticipantRole;
  kind: MessageKind;
  iv: string;
  ciphertext: string;
}

export function base64UrlToBytes(input: string): Buffer {
  const bytes = decode(input);
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

export function decodeBase64UrlStrict(input: string): Buffer | null {
  if (typeof input !== 'string' || input.length === 0) return null;
  try {
    return base64UrlToBytes(input);
  } catch {
    return null;
  }
}

export function generateRoomKeyBytes(): Buffer {
  return nodeCrypto.randomBytes(KEY_BYTE_LENGTH);
}

export function zeroBuffer(buf: Uint8Array): void {
  zeroBytes(buf);
}

function assertRoomKey(keyBytes: Uint8Array): void {
  if (keyBytes.byteLength !== KEY_BYTE_LENGTH) {
    throw new Error(`Invalid room key length: expected ${KEY_BYTE_LENGTH} bytes`);
  }
}

export function encryptE2eePayload(keyBytes: Uint8Array, params: EncryptMessageParams): EncryptedEnvelope {
  assertRoomKey(keyBytes);
  const { roomId, role, kind, payload } = params;
  const iv = nodeCrypto.randomBytes(IV_BYTE_LENGTH);
  const plaintext = encodeE2eePayload(payload);
  try {
    const combined = nodeCrypto.encryptAesGcm(keyBytes, iv, buildE2eeAad(roomId, role, kind), plaintext);
    return { iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(combined) };
  } finally {
    zeroBytes(plaintext);
  }
}

export function decryptE2eePayload(keyBytes: Uint8Array, params: DecryptMessageParams): DecryptedPayload {
  assertRoomKey(keyBytes);
  const { roomId, role, kind, iv, ciphertext } = params;
  const { ivBytes, ciphertextBytes } = decodeE2eeEnvelope(iv, ciphertext);
  let plaintext: Uint8Array;
  try {
    plaintext = nodeCrypto.decryptAesGcm(keyBytes, ivBytes, buildE2eeAad(roomId, role, kind), ciphertextBytes);
  } catch {
    throw new Error('AES-256-GCM decryption failed: wrong room key or tampered AAD/IV/ciphertext');
  }
  try {
    return parseE2eePayload(plaintext);
  } finally {
    zeroBytes(plaintext);
  }
}
