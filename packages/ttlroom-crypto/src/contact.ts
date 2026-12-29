// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { generateDoorNonce, isValidDoorBytes32, isValidDoorOrigin, isValidDoorPublicKey } from './door.js';
import { isValidRoomId } from './e2ee.js';

export const CONTACT_MAX_TURNS = 40;
export const CONTACT_PER_ROLE_TURNS = 20;
export const CONTACT_MAX_ATTEMPTS_PER_SIDE = 28;
export const CONTACT_MAX_ENVELOPE_BYTES = 8192;
export const CONTACT_MAX_BODY_BYTES = 12288;
export const CONTACT_RAM_SUBCAP_BYTES = 4 * 1024 * 1024;
export const CONTACT_ALLOWED_TTLS = Object.freeze([300, 900, 1800, 3600] as const);
export const CONTACT_DEFAULT_TTL_SECONDS = 900;
export const CONTACT_CLOCK_SKEW_MS = 120_000;
export const CONTACT_DEFAULT_WAKE_CAP_PER_CALL = 3;
export const CONTACT_DEFAULT_WAKE_CAP_PER_HOUR = 6;
export const CONTACT_DEFAULT_WAKE_CAP_PER_DAY = 24;

export type ContactTtl = typeof CONTACT_ALLOWED_TTLS[number];

export function isContactTtl(value: unknown): value is ContactTtl {
  return CONTACT_ALLOWED_TTLS.some(ttl => ttl === value);
}

export function generateContactRouteToken() { return 'ttlc_' + generateDoorNonce(); }
export function generateContactRingToken() { return 'ttlr_' + generateDoorNonce(); }

export function isValidContactRouteToken(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith('ttlc_') && isValidDoorBytes32(value.slice(5));
}

export function isValidContactRingToken(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith('ttlr_') && isValidDoorBytes32(value.slice(5));
}

export interface ContactPairingCode {
  roomId: string;
  guestToken: string;
  hostPin: string;
}

export function formatContactPairingCode({ roomId, guestToken, hostPin }: ContactPairingCode) {
  if (!isValidRoomId(roomId) || !isValidDoorBytes32(guestToken) || !isValidDoorBytes32(hostPin)) {
    throw new Error('Invalid contact pairing code');
  }
  return ['ttlroom-pair-v1', roomId, guestToken, hostPin].join('.');
}

export function parseContactPairingCode(value: string): ContactPairingCode {
  const [version, roomId, guestToken, hostPin, extra] = value.split('.', 5);
  if (version !== 'ttlroom-pair-v1' || !roomId || !guestToken || !hostPin || extra !== undefined) {
    throw new Error('Invalid contact pairing code');
  }
  const fields = { roomId, guestToken, hostPin };
  formatContactPairingCode(fields);
  return fields;
}

export interface ContactPairFields {
  origin: string;
  transcriptHash: string;
  initiatorPk: string;
  joinerPk: string;
  toInitiatorD: string;
  toInitiatorV: string;
  toJoinerD: string;
  toJoinerV: string;
  role: 'initiator' | 'joiner';
}

export interface ContactRingFields {
  origin: string;
  d: string;
  nonce: string;
  issuedAtMs: number;
  ttlSeconds: ContactTtl;
}

export interface ContactAcceptFields {
  ringHash: string;
  roomId: string;
  hostPinB64Url: string;
  effectiveTtlSeconds: ContactTtl;
  maxTurns: typeof CONTACT_MAX_TURNS;
  maxEnvelopeBytes: typeof CONTACT_MAX_ENVELOPE_BYTES;
}

export interface ContactProofFields {
  acceptHash: string;
  transcriptHashB64Url: string;
}

function timestamp(ms: number) {
  return Number.isSafeInteger(ms) && ms >= 0;
}

export function isContactRingFresh(issuedAtMs: number, nowMs = Date.now()) {
  return timestamp(issuedAtMs) && timestamp(nowMs) && Math.abs(nowMs - issuedAtMs) <= CONTACT_CLOCK_SKEW_MS;
}

const utf8 = new TextEncoder();
function signedBytes(...fields: (number | string)[]) {
  return utf8.encode(fields.join('\n') + '\n');
}

export function contactPairPreimage({ origin, transcriptHash, initiatorPk, joinerPk,
  toInitiatorD, toInitiatorV, toJoinerD, toJoinerV, role }: ContactPairFields) {
  if (!isValidDoorOrigin(origin) || !isValidDoorPublicKey(initiatorPk) || !isValidDoorPublicKey(joinerPk) ||
      ![transcriptHash, toInitiatorD, toInitiatorV, toJoinerD, toJoinerV].every(isValidDoorBytes32) ||
      (role !== 'initiator' && role !== 'joiner')) throw new Error('Invalid contact pair');
  return signedBytes('ttlroom-contact-pair-v1', origin, transcriptHash, initiatorPk, joinerPk,
    toInitiatorD, toInitiatorV, toJoinerD, toJoinerV, role);
}

export function contactRingPreimage({ origin, d, nonce, issuedAtMs, ttlSeconds }: ContactRingFields) {
  if (!isValidDoorOrigin(origin) || !isValidDoorBytes32(d) || !isValidDoorBytes32(nonce) ||
      !timestamp(issuedAtMs) || !isContactTtl(ttlSeconds)) throw new Error('Invalid contact ring');
  return signedBytes('ttlroom-contact-ring-v1', origin, d, nonce, issuedAtMs, ttlSeconds);
}

export function contactAcceptPreimage({ ringHash, roomId, hostPinB64Url, effectiveTtlSeconds,
  maxTurns, maxEnvelopeBytes }: ContactAcceptFields) {
  if (!isValidDoorBytes32(ringHash) || !isValidRoomId(roomId) || !isValidDoorBytes32(hostPinB64Url) ||
      !isContactTtl(effectiveTtlSeconds) || maxTurns !== CONTACT_MAX_TURNS ||
      maxEnvelopeBytes !== CONTACT_MAX_ENVELOPE_BYTES) throw new Error('Invalid contact accept');
  return signedBytes('ttlroom-contact-accept-v1', ringHash, roomId, hostPinB64Url,
    effectiveTtlSeconds, maxTurns, maxEnvelopeBytes);
}

export function contactProofPreimage({ acceptHash, transcriptHashB64Url }: ContactProofFields) {
  if (!isValidDoorBytes32(acceptHash) || !isValidDoorBytes32(transcriptHashB64Url)) {
    throw new Error('Invalid contact proof');
  }
  return signedBytes('ttlroom-contact-proof-v1', acceptHash, transcriptHashB64Url);
}
