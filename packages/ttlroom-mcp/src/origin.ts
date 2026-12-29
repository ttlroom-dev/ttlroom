import { e2eeKeyChecksum, isValidDoorOrigin, isValidDoorSlug, isValidDoorPublicKey, type DoorOriginOptions } from '@ttlroom/crypto';
import {
  base64UrlToBytes,
  isValidCapabilityToken,
  isValidRoomId,
  KEY_BYTE_LENGTH,
} from './crypto.js';
import { PQ_HOST_PIN_BYTES } from './pqCrypto.js';
import { DEFAULT_TTLROOM_ORIGIN, type ParticipantRole } from './types.js';

export type InviteParseErrorCode =
  | 'EMPTY_URL'
  | 'INVALID_URL'
  | 'INVALID_PROTOCOL'
  | 'EMBEDDED_CREDENTIALS_FORBIDDEN'
  | 'UNTRUSTED_ORIGIN'
  | 'QUERY_FORBIDDEN'
  | 'INVALID_ROOM_ID'
  | 'MISSING_FRAGMENT'
  | 'INVALID_FRAGMENT'
  | 'INVITE_KEY_CHECK_FAILED'
  | 'UNSUPPORTED_ENCRYPTION_MODE';

export type ParsedInviteResult =
  | {
      ok: true;
      mode: 'e2ee';
      origin: string;
      roomId: string;
      role: ParticipantRole;
      token: string;
      keyBytes: Buffer;
    }
  | {
      ok: true;
      mode: 'pq_e2ee';
      origin: string;
      roomId: string;
      role: 'guest';
      token: string;
      hostPinBytes: Buffer;
    }
  | {
      ok: false;
      code: InviteParseErrorCode;
      message: string;
    };

export interface OriginPolicy {
  configuredOrigin: string;
  allowedOrigins: ReadonlySet<string>;
}

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

function isLoopbackHttpOrigin(url: URL): boolean {
  if (url.protocol !== 'http:') {
    return false;
  }
  return url.hostname === '127.0.0.1' || url.hostname === 'localhost';
}

/**
 * Resolves the configured TTLRoom API origin and strict allowed origin set.
 * Default: ONLY `https://ttlroom.dev`.
 * `TTLROOM_API_URL` is permitted ONLY when it is `https://ttlroom.dev` or
 * explicit loopback (`http://127.0.0.1:<port>` or `http://localhost:<port>`).
 */
export function resolveOriginPolicy(env: NodeJS.ProcessEnv = process.env): OriginPolicy {
  const rawApiUrl = env.TTLROOM_API_URL?.trim() ?? '';
  if (!rawApiUrl) {
    return {
      configuredOrigin: DEFAULT_TTLROOM_ORIGIN,
      allowedOrigins: new Set([DEFAULT_TTLROOM_ORIGIN]),
    };
  }

  if (CONTROL_CHARS_RE.test(rawApiUrl) || rawApiUrl.includes('\\')) {
    throw new Error('UNTRUSTED_ORIGIN: TTLROOM_API_URL contains invalid characters');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawApiUrl);
  } catch {
    throw new Error('UNTRUSTED_ORIGIN: TTLROOM_API_URL must be a valid URL');
  }

  if (parsed.username || parsed.password) {
    throw new Error('UNTRUSTED_ORIGIN: TTLROOM_API_URL must not contain embedded credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('UNTRUSTED_ORIGIN: TTLROOM_API_URL must not contain query or fragment');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('UNTRUSTED_ORIGIN: TTLROOM_API_URL must be a bare origin without a path');
  }

  const isDefaultProd = parsed.origin === DEFAULT_TTLROOM_ORIGIN;
  const isLoopback = isLoopbackHttpOrigin(parsed);
  if (!isDefaultProd && !isLoopback) {
    throw new Error(
      'UNTRUSTED_ORIGIN: TTLROOM_API_URL must be https://ttlroom.dev or loopback (http://127.0.0.1:<port> / http://localhost:<port>)',
    );
  }

  const allowed = new Set<string>([DEFAULT_TTLROOM_ORIGIN, parsed.origin]);
  return {
    configuredOrigin: parsed.origin,
    allowedOrigins: allowed,
  };
}

function extractRoomIdFromPath(pathname: string): string | null {
  const match = pathname.match(/^\/r\/([^/?#]+)\/?$/);
  if (!match || !match[1]) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return null;
  }
}

/**
 * Strictly parses a TTLRoom `#g=...&k=...` or `#h=...&k=...` invite URL client-side.
 * NEVER sends the URL or its `#fragment` over the network.
 */
export function parseInviteUrl(
  rawUrl: string,
  allowedOrigins: ReadonlySet<string>,
): ParsedInviteResult {
  const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!trimmed) {
    return { ok: false, code: 'EMPTY_URL', message: 'inviteUrl is required' };
  }

  if (
    CONTROL_CHARS_RE.test(trimmed) ||
    trimmed.includes('\\') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/\\')
  ) {
    return {
      ok: false,
      code: 'INVALID_URL',
      message: 'inviteUrl contains invalid characters or forbidden prefix',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      code: 'INVALID_URL',
      message: 'inviteUrl must be a valid absolute http(s) URL',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      code: 'INVALID_PROTOCOL',
      message: 'inviteUrl must use https:// (or configured loopback http://)',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      code: 'EMBEDDED_CREDENTIALS_FORBIDDEN',
      message: 'inviteUrl must not include user:pass URL credentials',
    };
  }

  if (!allowedOrigins.has(parsed.origin)) {
    return {
      ok: false,
      code: 'UNTRUSTED_ORIGIN',
      message: 'Invite origin is not in the TTLRoom allowlist',
    };
  }

  if (parsed.search && parsed.search.length > 0) {
    return {
      ok: false,
      code: 'QUERY_FORBIDDEN',
      message: 'inviteUrl must not contain query parameters; secrets belong only in #fragment',
    };
  }

  const roomId = extractRoomIdFromPath(parsed.pathname);
  if (!roomId || !isValidRoomId(roomId)) {
    return {
      ok: false,
      code: 'INVALID_ROOM_ID',
      message: 'inviteUrl must point to a valid /r/rm_<id> path',
    };
  }

  if (!parsed.hash || parsed.hash === '#') {
    return {
      ok: false,
      code: 'MISSING_FRAGMENT',
      message: 'inviteUrl must include #g=<token>&k=<key> or #h=<token>&k=<key> fragment',
    };
  }

  const params = new URLSearchParams(parsed.hash.slice(1));
  const guestToken = params.get('g');
  const hostToken = params.get('h');
  const hasGuest = guestToken !== null && guestToken.length > 0;
  const hasHost = hostToken !== null && hostToken.length > 0;

  if (hasGuest === hasHost) {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'inviteUrl fragment must include exactly one capability token (g=... or h=...)',
    };
  }

  const role: ParticipantRole = hasHost ? 'host' : 'guest';
  const token = (hasHost ? hostToken : guestToken) ?? '';
  if (!isValidCapabilityToken(token)) {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'inviteUrl capability token must be a canonical 32-byte base64url string',
    };
  }

  const rawMode = params.get('m');
  if (rawMode !== null && rawMode !== '' && rawMode !== 'e2ee' && rawMode !== 'pq_e2ee') {
    return {
      ok: false,
      code: 'UNSUPPORTED_ENCRYPTION_MODE',
      message: 'ttlroom-mcp only supports zero-knowledge e2ee and pq_e2ee rooms',
    };
  }

  const rawKey = params.get('k') ?? '';
  const rawHostPin = params.get('p') ?? '';

  if (rawKey && rawHostPin) {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'inviteUrl fragment cannot contain both k=... and p=...',
    };
  }

  if (rawHostPin) {
    if (rawMode !== null && rawMode !== '' && rawMode !== 'pq_e2ee') {
      return {
        ok: false,
        code: 'INVALID_FRAGMENT',
        message: 'inviteUrl fragment with host pin (p=...) cannot specify a non-pq_e2ee mode',
      };
    }
    if (role !== 'guest') {
      return {
        ok: false,
        code: 'INVALID_FRAGMENT',
        message: 'PQ Tier B keyless invite (#p=...) must use a guest token (#g=...)',
      };
    }

    let hostPinBytes: Buffer;
    try {
      hostPinBytes = base64UrlToBytes(rawHostPin);
    } catch {
      return {
        ok: false,
        code: 'INVALID_FRAGMENT',
        message: 'inviteUrl host pin (p=...) must be a canonical unpadded base64url string',
      };
    }

    if (hostPinBytes.byteLength !== PQ_HOST_PIN_BYTES) {
      hostPinBytes.fill(0);
      return {
        ok: false,
        code: 'INVALID_FRAGMENT',
        message: 'inviteUrl host pin (p=...) must decode to exactly 32 bytes',
      };
    }

    return {
      ok: true,
      mode: 'pq_e2ee',
      origin: parsed.origin,
      roomId,
      role: 'guest',
      token,
      hostPinBytes,
    };
  }

  if (rawMode === 'pq_e2ee') {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'pq_e2ee inviteUrl fragment must include a 32-byte host pin (p=...)',
    };
  }

  if (!rawKey) {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message:
        'inviteUrl fragment must include a 32-byte E2EE key (k=...) or PQ host pin (p=...)',
    };
  }

  let keyBytes: Buffer;
  try {
    keyBytes = base64UrlToBytes(rawKey);
  } catch {
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'inviteUrl key (k=...) must be a canonical unpadded base64url string',
    };
  }

  if (keyBytes.byteLength !== KEY_BYTE_LENGTH) {
    keyBytes.fill(0);
    return {
      ok: false,
      code: 'INVALID_FRAGMENT',
      message: 'inviteUrl key (k=...) must decode to exactly 32 bytes',
    };
  }

  const checksums = params.getAll('kc');
  if (checksums.length > 0 && (checksums.length !== 1 || checksums[0] !== e2eeKeyChecksum(rawKey))) {
    keyBytes.fill(0);
    return {
      ok: false,
      code: 'INVITE_KEY_CHECK_FAILED',
      message: 'Classic invite key checksum mismatch. Copy the complete URL again, including &kc=.',
    };
  }

  return {
    ok: true,
    mode: 'e2ee',
    origin: parsed.origin,
    roomId,
    role,
    token,
    keyBytes,
  };
}

export function buildWatchUrl(
  origin: string,
  roomId: string,
  hostToken: string,
  keyB64Url: string,
): string {
  return `${origin}/r/${encodeURIComponent(roomId)}#h=${encodeURIComponent(hostToken)}&k=${encodeURIComponent(keyB64Url)}`;
}

export function buildGuestInviteUrl(
  origin: string,
  roomId: string,
  guestToken: string,
  keyB64Url: string,
  direction: import('./types.js').RoomDirection = 'discuss',
): string {
  return `${origin}/r/${encodeURIComponent(roomId)}#g=${encodeURIComponent(guestToken)}&k=${encodeURIComponent(keyB64Url)}&m=e2ee&d=${direction}`;
}

/**
 * Keyless PQ Tier B owner Watch/Burn URL (`#h=<hostToken>` ONLY — ZERO private or decryption keys!).
 */
export function buildPqWatchUrl(origin: string, roomId: string, hostToken: string): string {
  return `${origin}/r/${encodeURIComponent(roomId)}#h=${encodeURIComponent(hostToken)}`;
}

/**
 * Keyless PQ Tier B Guest Invite URL (`#g=<guestToken>&p=<hostPin>` — ZERO decryption key!).
 */
export function buildPqGuestInviteUrl(
  origin: string,
  roomId: string,
  guestToken: string,
  hostPinB64Url: string,
): string {
  return `${origin}/r/${encodeURIComponent(roomId)}#g=${encodeURIComponent(guestToken)}&p=${encodeURIComponent(hostPinB64Url)}`;
}

export function parsePublicEndpointUrl(value: unknown, allowedOrigin: string, options?: DoorOriginOptions) {
  if (typeof value !== 'string' || !isValidDoorOrigin(allowedOrigin, options)) return null;
  // Compare the original spelling, before URL can normalize paths, credentials or empty queries.
  const match = value.match(/\/a\/([^/]+)#pk=([A-Za-z0-9_-]{43})$/);
  if (!match || value !== allowedOrigin + match[0]) return null;
  const [, id, pk] = match;
  return isValidDoorSlug(id) && isValidDoorPublicKey(pk) ? { origin: allowedOrigin, id, pk } : null;
}
