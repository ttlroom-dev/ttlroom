import { concatBytes } from './bytes.js';
import { GCM_TAG_BYTE_LENGTH, IV_BYTE_LENGTH, parseUtf8Json } from './e2ee.js';

export const PQ_SUITE_ID = 'ml-kem-768-x25519-hkdf-sha256' as const;
export const PQ_ML_KEM_768_EK_BYTES = 1_184;
export const PQ_ML_KEM_768_CT_BYTES = 1_088;
export const PQ_X25519_PUBLIC_KEY_BYTES = 32;
export const PQ_HOST_PIN_BYTES = 32;
export const PQ_TRANSCRIPT_HASH_BYTES = 32;
export const PQ_SHARED_SECRET_BYTES = 32;
export const PQ_ROOT_KEY_BYTES = 32;
export const PQ_CHAIN_KEY_BYTES = 32;
export const PQ_MSG_KEY_BYTES = 32;
export const PQ_IV_BYTES = IV_BYTE_LENGTH;
export const PQ_GCM_TAG_BYTES = GCM_TAG_BYTE_LENGTH;
export const PQ_MAX_RATCHET_TURN_IDX = 640;

export type PqRole = 'host' | 'guest';
export type PqMessageKind = 'msg' | 'done';

export interface PqInnerPayload {
  text: string;
  agentLabel: string;
  kind: PqMessageKind;
}

export interface PqTranscript {
  roomId: string;
  hostKemPk: Uint8Array;
  hostX25519Pk: Uint8Array;
  guestKemCt: Uint8Array;
  guestX25519Pk: Uint8Array;
}

const utf8 = new TextEncoder();
const hostPinDomain = utf8.encode('ttlroom-pq-v1:host-pk:');
const transcriptDomain = utf8.encode('ttlroom-pq-v1:transcript:');
const transcriptSeparator = new Uint8Array([0]);

export function hostPinPreimage(hostKemPk: Uint8Array, hostX25519Pk: Uint8Array) {
  return concatBytes(hostPinDomain, hostKemPk, hostX25519Pk);
}

export function transcriptPreimage(params: PqTranscript) {
  const { roomId, hostKemPk, hostX25519Pk, guestKemCt, guestX25519Pk } = params;
  return concatBytes(transcriptDomain, utf8.encode(roomId), transcriptSeparator,
    hostKemPk, hostX25519Pk, guestKemCt, guestX25519Pk);
}

/** First 8 transcript bytes as 16 uppercase hex digits grouped in fours. */
export function formatSasFingerprint(transcriptHash: Uint8Array): string {
  if (transcriptHash.byteLength < 8) throw new Error('Transcript hash must be at least 8 bytes');
  const groups: string[] = [];
  for (let i = 0; i < 8; i += 2) {
    const hi = transcriptHash[i]!.toString(16).padStart(2, '0');
    const lo = transcriptHash[i + 1]!.toString(16).padStart(2, '0');
    groups.push(`${hi}${lo}`.toUpperCase());
  }
  return groups.join(' ');
}

export function buildPqAad(roomId: string, senderRole: PqRole, turnIdx: number,
  transcriptHashB64Url: string): Uint8Array<ArrayBuffer> {
  return utf8.encode(
    `ttlroom-pq-v1:aad:${roomId}:${senderRole}:${String(turnIdx)}:${transcriptHashB64Url}`,
  );
}

export function isPqTurn(turnIdx: number): boolean {
  return Number.isInteger(turnIdx) && turnIdx >= 0 && turnIdx < PQ_MAX_RATCHET_TURN_IDX;
}

function isPqKind(kind: unknown): kind is PqMessageKind {
  return kind === 'msg' || kind === 'done';
}

export class PqPayloadError extends Error {
  constructor(readonly reason: 'json' | 'shape' | 'fields' | 'kind-mismatch') {
    super({
      json: 'Decrypted PQ payload is not valid UTF-8 JSON',
      shape: 'Invalid PQ inner payload',
      fields: 'Decrypted PQ payload must contain exactly text, agentLabel, and kind ("msg" or "done")',
      'kind-mismatch': 'PQ envelope kind does not match authenticated payload kind',
    }[reason]);
    this.name = 'PqPayloadError';
  }
}

export function serializePqPayload({ text, agentLabel, kind }: PqInnerPayload): string {
  if (typeof text !== 'string' || typeof agentLabel !== 'string' || !isPqKind(kind)) {
    throw new PqPayloadError('fields');
  }
  return JSON.stringify({ text, agentLabel, kind });
}

/** Call only after GCM authentication; reject anything other than the exact inner schema. */
export function parsePqPayload(plaintext: Uint8Array, outerKind: PqMessageKind): PqInnerPayload {
  let parsed: unknown;
  try {
    parsed = parseUtf8Json(plaintext);
  } catch {
    throw new PqPayloadError('json');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PqPayloadError('shape');
  }
  const { text, agentLabel, kind } = parsed as Record<string, unknown>;
  if (Object.keys(parsed).length !== 3 || typeof text !== 'string' ||
      typeof agentLabel !== 'string' || !isPqKind(kind)) {
    throw new PqPayloadError('fields');
  }
  if (kind !== outerKind) throw new PqPayloadError('kind-mismatch');
  return { text, agentLabel, kind };
}
