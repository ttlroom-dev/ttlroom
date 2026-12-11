import { base64UrlToBytes, zeroBytes } from './bytes.js';

export const ROOM_ID_RE = /^rm_[A-Za-z0-9_-]{16,64}$/;
export const KEY_BYTE_LENGTH = 32;
export const CAPABILITY_TOKEN_BYTE_LENGTH = 32;
export const IV_BYTE_LENGTH = 12;
export const GCM_TAG_BYTE_LENGTH = 16;

const textEncoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function parseUtf8Json(bytes: Uint8Array): unknown {
  return JSON.parse(utf8Decoder.decode(bytes));
}

export interface E2eePayload {
  text: string;
  agent?: string;
  ts?: string | number;
}

export function isValidRoomId(roomId: string): boolean {
  return typeof roomId === 'string' && ROOM_ID_RE.test(roomId);
}

function hasDecodedLength(input: string, length: number): boolean {
  try {
    const bytes = base64UrlToBytes(input);
    try {
      return bytes.byteLength === length;
    } finally {
      zeroBytes(bytes);
    }
  } catch {
    return false;
  }
}

export function isValidCapabilityToken(token: string): boolean {
  return hasDecodedLength(token, CAPABILITY_TOKEN_BYTE_LENGTH);
}

export function isValidRoomKey(key: string): boolean {
  return hasDecodedLength(key, KEY_BYTE_LENGTH);
}

/** CRC-16/IBM-3740 of the canonical base64url key, for detecting Classic invite typos. */
export function e2eeKeyChecksum(keyB64u: string): string {
  let crc = 0xffff;
  for (let i = 0; i < keyB64u.length; i += 1) {
    crc ^= keyB64u.charCodeAt(i) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = ((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0)) & 0xffff;
    }
  }
  return crc.toString(16).padStart(4, '0');
}

export function buildE2eeAad(roomId: string, role: string, kind: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(`${roomId}:${role}:${kind}`);
}

export function encodeE2eePayload(payload: E2eePayload): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(JSON.stringify(payload));
}

export function decodeE2eeEnvelope(iv: string, ciphertext: string) {
  let ivBytes: Uint8Array<ArrayBuffer>;
  let ciphertextBytes: Uint8Array<ArrayBuffer>;
  try {
    ivBytes = base64UrlToBytes(iv);
    ciphertextBytes = base64UrlToBytes(ciphertext);
  } catch (err) {
    throw new Error(
      `Failed to decode encrypted envelope: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (ivBytes.byteLength !== IV_BYTE_LENGTH) {
    throw new Error(`Invalid IV length: expected ${IV_BYTE_LENGTH} bytes, got ${ivBytes.byteLength}`);
  }
  if (ciphertextBytes.byteLength < GCM_TAG_BYTE_LENGTH) {
    throw new Error('Invalid ciphertext: shorter than 16-byte GCM auth tag');
  }
  return { ivBytes, ciphertextBytes };
}

export function parseE2eePayload(plaintext: Uint8Array): E2eePayload {
  let parsed: unknown;
  try {
    parsed = parseUtf8Json(plaintext);
  } catch {
    throw new Error('Decrypted payload is not valid UTF-8 JSON');
  }
  if (!parsed || typeof parsed !== 'object' || typeof (parsed as { text?: unknown }).text !== 'string') {
    throw new Error('Decrypted payload JSON must contain a string "text" field');
  }
  const record = parsed as Record<string, unknown>;
  const result: E2eePayload = { text: record.text as string };
  if (typeof record.agent === 'string') result.agent = record.agent;
  if (typeof record.ts === 'string' || typeof record.ts === 'number') result.ts = record.ts;
  return result;
}
