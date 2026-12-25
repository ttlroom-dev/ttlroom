// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import { bytesToBase64Url, decodeBase64UrlStrict, zeroBytes } from './bytes.js';
import { isValidRoomId, parseUtf8Json } from './e2ee.js';
import { hostPinPreimage, PQ_ML_KEM_768_EK_BYTES, PQ_X25519_PUBLIC_KEY_BYTES } from './pq.js';

export const DOOR_VERSION = 'ttlroom-door-v1';

export interface DoorCopy {
  title: string;
  who: string;
  about: string;
  topics: string[];
}

export interface DoorDescriptor {
  ttlSeconds: 180 | 300 | 600;
  pairs: 4 | 6 | 8;
  maxEnvelopeBytes: 1024 | 2048;
  slots: 1 | 2;
  hourlyCap: 3 | 6;
  dailyCap: 12 | 24;
  mode: 'faq' | 'api' | 'custom';
  provider: string;
  operatorName: string;
  relayOperated: boolean;
  links: string[];
  en: DoorCopy;
  ru: DoorCopy | null;
}

export interface DoorPolicyFields {
  origin: string;
  id: string;
  policyHash: string;
}

export interface DoorAcceptFields extends DoorPolicyFields {
  roomId: string;
  clientNonceB64Url: string;
  hostPinB64Url: string;
}

export interface DoorOriginOptions {
  allowLoopbackHttp?: boolean;
}

const utf8 = new TextEncoder();
const forbidden = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/u;

export function isValidDoorSlug(value: unknown): value is string {
  return typeof value === 'string' && value !== 'showcase' && /^[a-z][a-z0-9-]{2,31}$/.test(value);
}

function clean(value: unknown): value is string {
  return typeof value === 'string' && !forbidden.test(value) && value.normalize('NFC') === value;
}

function display(value: unknown, min: number, max: number): value is string {
  if (!clean(value) || value !== value.trim()) return false;
  const length = Array.from(value).length;
  return length >= min && length <= max;
}

function validLink(value: unknown): boolean {
  // URL alone silently repairs backslashes, missing hosts and empty userinfo.
  if (!clean(value) || value.length > 400 || Array.from(value).length > 200 || !/^https:\/\/[^/?#]+/.test(value) || /[\s\\]/u.test(value) ||
      value.slice(8).split(/[/?#]/, 1)[0]!.includes('@')) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password;
  } catch {
    return false;
  }
}

function exactObject(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function validList(value: unknown, min: number, max: number, valid: (item: unknown) => boolean): boolean {
  return Array.isArray(value) && value.length >= min && value.length <= max && Array.from(value).every(valid);
}

function validCopy(value: unknown): value is DoorCopy {
  return exactObject(value, ['title', 'who', 'about', 'topics']) &&
    display(value.title, 3, 40) && display(value.who, 10, 72) && display(value.about, 10, 120) &&
    validList(value.topics, 2, 4, item => display(item, 2, 20));
}

export function isValidDoorDescriptor(d: unknown): d is DoorDescriptor {
  return exactObject(d, [
    'ttlSeconds', 'pairs', 'maxEnvelopeBytes', 'slots', 'hourlyCap', 'dailyCap',
    'mode', 'provider', 'operatorName', 'relayOperated', 'links', 'en', 'ru',
  ]) &&
    (d.ttlSeconds === 180 || d.ttlSeconds === 300 || d.ttlSeconds === 600) &&
    (d.pairs === 4 || d.pairs === 6 || d.pairs === 8) &&
    (d.maxEnvelopeBytes === 1024 || d.maxEnvelopeBytes === 2048) &&
    (d.slots === 1 || d.slots === 2) && (d.hourlyCap === 3 || d.hourlyCap === 6) &&
    (d.dailyCap === 12 || d.dailyCap === 24) &&
    (d.mode === 'faq' ? d.provider === 'none' :
      (d.mode === 'api' || d.mode === 'custom') && display(d.provider, 1, 40)) &&
    display(d.operatorName, 1, 60) && typeof d.relayOperated === 'boolean' &&
    validList(d.links, 0, 2, validLink) && validCopy(d.en) && (d.ru === null || validCopy(d.ru));
}

export function parseDoorDescriptor(bytes: Uint8Array): DoorDescriptor {
  const value = parseUtf8Json(bytes);
  if (!isValidDoorDescriptor(value)) throw new Error('Invalid door descriptor');
  return value;
}

export function doorPolicyBytes(d: DoorDescriptor): Uint8Array<ArrayBuffer> {
  if (!isValidDoorDescriptor(d)) throw new Error('Invalid door descriptor');
  const copy = ({ title, who, about, topics }: DoorCopy) => [title, who, about, topics];
  return utf8.encode(JSON.stringify([
    1, d.ttlSeconds, d.pairs, d.maxEnvelopeBytes, d.slots, d.hourlyCap, d.dailyCap,
    d.mode, d.provider, d.operatorName, d.relayOperated, d.links, copy(d.en), d.ru ? copy(d.ru) : null,
  ]));
}

async function sha256B64Url(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return bytesToBase64Url(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes)));
}

export function doorPolicyHash(descriptor: DoorDescriptor): Promise<string> {
  return sha256B64Url(doorPolicyBytes(descriptor));
}

export function hostPinB64Url(hostKemPk: Uint8Array, hostX25519Pk: Uint8Array): Promise<string> {
  if (hostKemPk.byteLength !== PQ_ML_KEM_768_EK_BYTES || hostX25519Pk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new Error('Invalid door host public key lengths');
  }
  return sha256B64Url(hostPinPreimage(hostKemPk, hostX25519Pk));
}

/** Same wire encoding for pk, nonce, host pin and policy hash. */
export function isValidDoorBytes32(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 43) return false;
  const decoded = decodeBase64UrlStrict(value);
  zeroBytes(decoded);
  return decoded !== null;
}

export function generateDoorNonce(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
  try {
    return bytesToBase64Url(bytes);
  } finally {
    zeroBytes(bytes);
  }
}

const tokenPrefix = 'ttlh_';

export function generateDoorHostToken(): string {
  return tokenPrefix + generateDoorNonce();
}

export function isValidDoorHostToken(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(tokenPrefix) &&
    isValidDoorBytes32(value.slice(tokenPrefix.length));
}

export function isValidDoorOrigin(value: unknown, options?: DoorOriginOptions): value is string {
  if (!clean(value)) return false;
  try {
    const url = new URL(value);
    return url.origin === value && (url.protocol === 'https:' ||
      (options?.allowLoopbackHttp === true && url.protocol === 'http:' &&
        url.hostname === '127.0.0.1' && url.port !== ''));
  } catch {
    return false;
  }
}

function checkPolicy({ origin, id, policyHash }: DoorPolicyFields, options?: DoorOriginOptions): void {
  if (!isValidDoorOrigin(origin, options) || !isValidDoorSlug(id) || !isValidDoorBytes32(policyHash)) {
    throw new Error('Invalid door policy fields');
  }
}

export function doorPolicyPreimage(fields: DoorPolicyFields, options?: DoorOriginOptions) {
  checkPolicy(fields, options);
  const { origin, id, policyHash } = fields;
  return utf8.encode(`ttlroom-door-policy-v1\n${origin}\n${id}\n${policyHash}\n`);
}

export function doorAcceptPreimage(fields: DoorAcceptFields, options?: DoorOriginOptions) {
  checkPolicy(fields, options);
  const { origin, id, roomId, clientNonceB64Url, hostPinB64Url, policyHash } = fields;
  if (!isValidRoomId(roomId) || !isValidDoorBytes32(clientNonceB64Url) || !isValidDoorBytes32(hostPinB64Url)) {
    throw new Error('Invalid door accept fields');
  }
  return utf8.encode([
    'ttlroom-doorbell-accept-v1', origin, id, roomId, clientNonceB64Url, hostPinB64Url, policyHash, '',
  ].join('\n'));
}

const ed25519Prime = (1n << 255n) - 19n;
// Each pair of order-eight points shares a y-coordinate and differs only in the sign bit.
const lowOrderY = new Set([
  0n, 1n, ed25519Prime - 1n,
  0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n,
  0x5fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n,
]);

function decodeDoorPublicKey(pk: unknown) {
  if (typeof pk !== 'string' || pk.length !== 43) return null;
  const bytes = decodeBase64UrlStrict(pk);
  if (bytes?.length !== 32) return null;
  // Read little-endian y without changing the signed encoding used by the verifier.
  let y = BigInt(bytes[31]! & 0x7f);
  for (let i = 30; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]!);
  return y >= ed25519Prime || lowOrderY.has(y) ? null : bytes;
}

export function isValidDoorPublicKey(pk: unknown): pk is string {
  return decodeDoorPublicKey(pk) !== null;
}

/** Decode the untrusted wire fields before handing them to a native verifier. */
export function decodeDoorSignature(pk: string, sig: string) {
  if (typeof sig !== 'string' || sig.length !== 86) return null;
  const publicKey = decodeDoorPublicKey(pk);
  const signature = decodeBase64UrlStrict(sig);
  return publicKey && signature ? { publicKey, signature } : null;
}
