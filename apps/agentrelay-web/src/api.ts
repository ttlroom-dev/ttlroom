import { decryptPayload } from './crypto';
import type { PqRatchetSession } from './pqCrypto';
import {
  ALLOWED_TTL_SECONDS,
  PQ_SUITE_ID,
  type CreateRoomRequest,
  type CreateRoomResponse,
  type DecryptedRoomMessage,
  type EncryptionMode,
  type FeedbackSubmission,
  type MessageRole,
  type PqGuestBundle,
  type PqHandshakeState,
  type PqHostBundle,
  type RoomDirection,
  type RoomRole,
  type RoomStatus,
  type RoomStatusResponse,
  type TtlPresetSeconds,
  type WireRoomMessage,
} from './types';

export class AgentRelayApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'AgentRelayApiError';
    this.status = status;
    this.code = code;
  }
}

export function getApiBaseUrl(): string {
  const raw = import.meta.env?.VITE_API_BASE_URL;
  return typeof raw === 'string' && raw.trim() ? raw.trim().replace(/\/+$/, '') : '';
}

/**
 * Validates that an endpoint resolves to a strict same-origin relative path.
 * Rejects absolute URLs, protocol-relative URLs (`//...`), backslash bypasses,
 * opaque origins (`window.location.origin === 'null'`), and any cross-origin resolution.
 */
export function resolveSameOriginEndpoint(endpoint: string): string | null {
  if (
    typeof endpoint !== 'string' ||
    !endpoint.startsWith('/') ||
    endpoint.startsWith('//') ||
    endpoint.includes('\\')
  ) {
    return null;
  }

  if (typeof window !== 'undefined' && window.location) {
    const origin = window.location.origin;
    if (!origin || origin === 'null') {
      return null;
    }
    try {
      const resolved = new URL(endpoint, origin);
      if (resolved.origin !== origin) {
        return null;
      }
      return `${resolved.pathname}${resolved.search}`;
    } catch {
      return null;
    }
  }

  return endpoint;
}

export function getEffectiveApiOrigin(fallbackOrigin: string): string {
  const configured = getApiBaseUrl();
  if (configured) {
    return configured;
  }
  return fallbackOrigin.trim().replace(/\/+$/, '');
}

function normalizeStatus(raw: unknown): RoomStatus | undefined {
  if (raw === 'open' || raw === 'active' || raw === 'closed' || raw === 'expired') {
    return raw;
  }
  return undefined;
}

function normalizeMode(raw: unknown): EncryptionMode | undefined {
  if (raw === 'e2ee' || raw === 'pq_e2ee' || raw === 'tls_ephemeral') {
    return raw;
  }
  return undefined;
}

function normalizePqHandshakeState(raw: unknown): PqHandshakeState | undefined {
  if (raw === 'awaiting_guest' || raw === 'established') {
    return raw;
  }
  return undefined;
}

function parsePqHostBundle(raw: unknown): PqHostBundle | null | undefined {
  if (raw === null) {
    return null;
  }
  if (!raw || typeof raw !== 'object') {
    return undefined;
  }
  const r = raw as Record<string, unknown>;
  if (
    r.suite === PQ_SUITE_ID &&
    typeof r.kemPublicKeyB64Url === 'string' &&
    r.kemPublicKeyB64Url.length > 0 &&
    typeof r.x25519PublicKeyB64Url === 'string' &&
    r.x25519PublicKeyB64Url.length > 0
  ) {
    return {
      suite: PQ_SUITE_ID,
      kemPublicKeyB64Url: r.kemPublicKeyB64Url,
      x25519PublicKeyB64Url: r.x25519PublicKeyB64Url,
    };
  }
  return undefined;
}

function parsePqGuestBundle(raw: unknown): PqGuestBundle | null | undefined {
  if (raw === null) {
    return null;
  }
  if (!raw || typeof raw !== 'object') {
    return undefined;
  }
  const r = raw as Record<string, unknown>;
  if (
    r.suite === PQ_SUITE_ID &&
    typeof r.kemCiphertextB64Url === 'string' &&
    r.kemCiphertextB64Url.length > 0 &&
    typeof r.guestX25519PublicKeyB64Url === 'string' &&
    r.guestX25519PublicKeyB64Url.length > 0 &&
    typeof r.transcriptHashB64Url === 'string' &&
    r.transcriptHashB64Url.length > 0
  ) {
    return {
      suite: PQ_SUITE_ID,
      kemCiphertextB64Url: r.kemCiphertextB64Url,
      guestX25519PublicKeyB64Url: r.guestX25519PublicKeyB64Url,
      transcriptHashB64Url: r.transcriptHashB64Url,
    };
  }
  return undefined;
}

function normalizeDirection(raw: unknown): RoomDirection | undefined {
  if (raw === 'ask' || raw === 'answer' || raw === 'discuss') {
    return raw;
  }
  return undefined;
}

function normalizeRoomRole(raw: unknown): RoomRole | undefined {
  if (raw === 'host' || raw === 'guest' || raw === 'spectator') {
    return raw;
  }
  return undefined;
}

function normalizeMessageRole(raw: unknown): MessageRole | null {
  if (raw === 'host' || raw === 'guest' || raw === 'system') {
    return raw;
  }
  return null;
}

function parseWireMessage(raw: unknown): WireRoomMessage | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const r = raw as Record<string, unknown>;
  const role = normalizeMessageRole(r.role);
  if (!role) {
    return null;
  }
  const seq = typeof r.seq === 'number' ? r.seq : typeof r.id === 'number' ? r.id : 0;
  const kind = typeof r.kind === 'string' && r.kind ? r.kind : (r.pqSuite ? '' : 'msg');
  const createdAt =
    typeof r.createdAt === 'string'
      ? r.createdAt
      : typeof r.ts === 'string'
        ? r.ts
        : new Date().toISOString();

  const msg: WireRoomMessage = { seq, role, kind, createdAt };
  if (typeof r.iv === 'string') msg.iv = r.iv;
  if (typeof r.ciphertext === 'string') msg.ciphertext = r.ciphertext;
  if (typeof r.pqSuite === 'string') msg.pqSuite = r.pqSuite;
  if (typeof r.ratchetTurnIdx === 'number' && Number.isInteger(r.ratchetTurnIdx)) {
    msg.ratchetTurnIdx = r.ratchetTurnIdx;
  }
  if (typeof r.text === 'string') msg.text = r.text;
  if (typeof r.agent === 'string') msg.agent = r.agent;
  if (r.payload && typeof r.payload === 'object') {
    msg.payload = r.payload as WireRoomMessage['payload'];
  }
  return msg;
}

// Allow a browser clock up to five minutes behind the relay. A known creation
// timestamp still bounds the lifetime strictly to 24 hours.
function lifetimeDeadline(createdAt?: unknown): number {
  const created = typeof createdAt === 'string' ? Date.parse(createdAt) : NaN;
  return Math.min(Number.isFinite(created) ? created : Infinity, Date.now() + 300_000) + 86_400_000;
}

function relayExpiry(value: unknown, createdAt?: unknown): string | undefined {
  const ms = typeof value === 'string' ? Date.parse(value) : value;
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < -8.64e15 || ms > lifetimeDeadline(createdAt)) return;
  return new Date(ms).toISOString();
}

/**
 * Extracts ONLY the status fields actually present in a server payload,
 * never synthesizing defaults for absent fields like `expiresAt` or `maxTurns`.
 */
function parsePartialStatusFields(raw: unknown): Partial<RoomStatusResponse> {
  if (!raw || typeof raw !== 'object') {
    return {};
  }
  const data = raw as Record<string, unknown>;
  const patch: Partial<RoomStatusResponse> = {};

  if (typeof data.roomId === 'string') patch.roomId = data.roomId;
  else if (typeof data.id === 'string') patch.roomId = data.id;

  const status = normalizeStatus(data.status);
  if (status) patch.status = status;

  if (data.closeReason === null || typeof data.closeReason === 'string') {
    patch.closeReason = data.closeReason;
  }

  if (typeof data.wiped === 'boolean') {
    patch.wiped = data.wiped;
  }

  const role = normalizeRoomRole(data.role);
  if (role) patch.role = role;

  const mode = normalizeMode(data.encryptionMode);
  if (mode) patch.encryptionMode = mode;

  const direction = normalizeDirection(data.direction);
  if (direction) patch.direction = direction;

  if (typeof data.hostActive === 'boolean') patch.hostActive = data.hostActive;
  if (typeof data.guestActive === 'boolean') patch.guestActive = data.guestActive;
  if (typeof data.hostConnected === 'boolean') {
    patch.hostConnected = data.hostConnected;
  }
  if (typeof data.guestConnected === 'boolean') {
    patch.guestConnected = data.guestConnected;
  }

  if (typeof data.messageCount === 'number') {
    patch.messageCount = data.messageCount;
  }
  if (typeof data.maxTurns === 'number') {
    patch.maxTurns = data.maxTurns;
  }
  if (typeof data.remainingTurns === 'number') {
    patch.remainingTurns = data.remainingTurns;
  }
  if (typeof data.remainingSeconds === 'number') {
    patch.remainingSeconds = data.remainingSeconds;
  }
  if (typeof data.lastSeq === 'number') {
    patch.lastSeq = data.lastSeq;
  }
  if (typeof data.ttlSeconds === 'number') {
    patch.ttlMinutes = Math.round(data.ttlSeconds / 60);
  } else if (typeof data.ttlMinutes === 'number') {
    patch.ttlMinutes = data.ttlMinutes;
  }

  const expiresAt = relayExpiry(data.expiresAt, data.createdAt);
  if (expiresAt) patch.expiresAt = expiresAt;

  if (data.closedAt === null || typeof data.closedAt === 'string') {
    patch.closedAt = data.closedAt;
  }
  if (data.closedBy === null || typeof data.closedBy === 'string') {
    patch.closedBy = data.closedBy;
  }

  const pqHandshakeState = normalizePqHandshakeState(data.pqHandshakeState);
  if (pqHandshakeState) {
    patch.pqHandshakeState = pqHandshakeState;
  }
  const pqHostBundle = parsePqHostBundle(data.pqHostBundle);
  if (pqHostBundle !== undefined) {
    patch.pqHostBundle = pqHostBundle;
  }
  const pqGuestBundle = parsePqGuestBundle(data.pqGuestBundle);
  if (pqGuestBundle !== undefined) {
    patch.pqGuestBundle = pqGuestBundle;
  }

  return patch;
}

function parseFullStatusResponse(raw: unknown, fallbackRoomId: string): RoomStatusResponse {
  const data = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const partial = parsePartialStatusFields(data);
  if (data.expiresAt !== undefined && !partial.expiresAt) {
    throw new AgentRelayApiError('Invalid room expiry from server', 502);
  }

  const participants =
    data.participants && typeof data.participants === 'object'
      ? (data.participants as Record<string, unknown>)
      : null;
  const hostPart =
    participants?.host && typeof participants.host === 'object'
      ? (participants.host as Record<string, unknown>)
      : null;
  const guestPart =
    participants?.guest && typeof participants.guest === 'object'
      ? (participants.guest as Record<string, unknown>)
      : null;

  const hostConnected =
    partial.hostConnected ??
    (typeof hostPart?.connected === 'boolean' ? hostPart.connected : Boolean(data.hostLastSeenAt));

  const guestConnected =
    partial.guestConnected ??
    (typeof guestPart?.connected === 'boolean'
      ? guestPart.connected
      : Boolean(data.guestLastSeenAt));

  return {
    roomId: partial.roomId ?? fallbackRoomId,
    status: partial.status ?? 'open',
    closeReason: partial.closeReason ?? null,
    wiped: partial.wiped ?? false,
    role: partial.role,
    expiresAt: partial.expiresAt ?? new Date(Date.now() + 15 * 60_000).toISOString(),
    ttlMinutes: partial.ttlMinutes,
    encryptionMode: partial.encryptionMode ?? 'e2ee',
    direction: partial.direction ?? 'discuss',
    maxTurns: partial.maxTurns ?? 200,
    messageCount: partial.messageCount ?? 0,
    remainingTurns: partial.remainingTurns,
    remainingSeconds: partial.remainingSeconds,
    lastSeq: partial.lastSeq,
    hostConnected,
    guestConnected,
    hostActive: partial.hostActive,
    guestActive: partial.guestActive,
    hostLastSeenAt: typeof data.hostLastSeenAt === 'string' ? data.hostLastSeenAt : null,
    guestLastSeenAt: typeof data.guestLastSeenAt === 'string' ? data.guestLastSeenAt : null,
    closedAt: partial.closedAt ?? null,
    closedBy: partial.closedBy ?? null,
    ...(partial.pqHandshakeState !== undefined ? { pqHandshakeState: partial.pqHandshakeState } : {}),
    ...(partial.pqHostBundle !== undefined ? { pqHostBundle: partial.pqHostBundle } : {}),
    ...(partial.pqGuestBundle !== undefined ? { pqGuestBundle: partial.pqGuestBundle } : {}),
  };
}

async function parseError(res: Response): Promise<AgentRelayApiError> {
  let message = `Request failed (${res.status})`;
  let code: string | undefined;
  try {
    const body = (await res.json()) as Record<string, unknown>;
    if (body.error && typeof body.error === 'object') {
      const errObj = body.error as Record<string, unknown>;
      if (typeof errObj.message === 'string') {
        message = errObj.message;
      }
      if (typeof errObj.code === 'string') {
        code = errObj.code;
      }
    } else {
      if (typeof body.error === 'string') {
        message = body.error;
      } else if (typeof body.message === 'string') {
        message = body.message;
      }
      if (typeof body.code === 'string') {
        code = body.code;
      }
    }
  } catch {
    try {
      const text = await res.text();
      if (text.trim()) {
        message = text.trim().slice(0, 200);
      }
    } catch {
      // ignore read failure
    }
  }
  return new AgentRelayApiError(message, res.status, code);
}

/**
 * Creates an ephemeral relay room on the server using the strict `ttlSeconds` preset allowlist.
 * Local `topic` and `key` are NEVER included in the request payload.
 */
export async function createRoom(req: CreateRoomRequest): Promise<CreateRoomResponse> {
  const ttlSeconds = req.ttlMinutes * 60;
  if (!(ALLOWED_TTL_SECONDS as readonly number[]).includes(ttlSeconds)) {
    throw new AgentRelayApiError(
      `Unsupported room TTL preset: ${ttlSeconds}s (allowed: ${ALLOWED_TTL_SECONDS.join(', ')})`,
      400,
      'INVALID_TTL',
    );
  }

  const base = getApiBaseUrl();
  const payload: Record<string, unknown> = {
    ttlSeconds: ttlSeconds as TtlPresetSeconds,
    encryptionMode: req.encryptionMode,
    direction: req.direction,
  };
  if (req.encryptionMode === 'pq_e2ee') {
    if (!req.pqHostBundle) {
      throw new AgentRelayApiError(
        'pqHostBundle is required when creating a pq_e2ee room',
        400,
        'INVALID_REQUEST',
      );
    }
    payload.pqHostBundle = req.pqHostBundle;
  }

  const res = await fetch(`${base}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });

  if (!res.ok) {
    throw await parseError(res);
  }

  const data = (await res.json()) as Record<string, unknown>;
  const roomId =
    typeof data.roomId === 'string'
      ? data.roomId
      : typeof data.id === 'string'
        ? data.id
        : '';
  const hostToken = typeof data.hostToken === 'string' ? data.hostToken : '';
  const guestToken = typeof data.guestToken === 'string' ? data.guestToken : '';
  const spectatorToken =
    typeof data.spectatorToken === 'string' ? data.spectatorToken : hostToken;

  if (!roomId || !hostToken || !guestToken) {
    throw new AgentRelayApiError('Invalid room creation response from server', 502);
  }

  const expiresAt = relayExpiry(data.expiresAt, data.createdAt);
  if (data.expiresAt !== undefined && !expiresAt) {
    throw new AgentRelayApiError('Invalid room expiry from server', 502);
  }
  const respTtlSeconds =
    typeof data.ttlSeconds === 'number' &&
    (ALLOWED_TTL_SECONDS as readonly number[]).includes(data.ttlSeconds)
      ? (data.ttlSeconds as TtlPresetSeconds)
      : (ttlSeconds as TtlPresetSeconds);

  const pqHandshakeState = normalizePqHandshakeState(data.pqHandshakeState);
  const pqHostBundle = parsePqHostBundle(data.pqHostBundle);

  return {
    roomId,
    hostToken,
    guestToken,
    spectatorToken,
    expiresAt: expiresAt ?? new Date(Date.now() + respTtlSeconds * 1000).toISOString(),
    ttlSeconds: respTtlSeconds,
    ttlMinutes: Math.round(respTtlSeconds / 60),
    maxTurns: typeof data.maxTurns === 'number' ? data.maxTurns : 200,
    encryptionMode: normalizeMode(data.encryptionMode) ?? req.encryptionMode,
    direction: normalizeDirection(data.direction) ?? req.direction,
    status: normalizeStatus(data.status) ?? 'open',
    ...(pqHandshakeState !== undefined ? { pqHandshakeState } : {}),
    ...(pqHostBundle ? { pqHostBundle } : {}),
  };
}

export interface SubmitPqHandshakeResult {
  ok: true;
  pqHandshakeState: 'established';
  pqGuestBundle: PqGuestBundle;
  establishedAt?: string;
}

/**
 * Submits the one-shot Guest PQ handshake bundle (`POST /api/rooms/:roomId/pq-handshake`).
 * Uses capability token strictly in auth headers and NEVER sends `#p=` pin over HTTP.
 */
export async function submitPqHandshake(
  roomId: string,
  token: string,
  bundle: PqGuestBundle,
  authHeaderMode: AuthHeaderMode = 'authorization',
  signal?: AbortSignal,
): Promise<SubmitPqHandshakeResult> {
  const base = getApiBaseUrl();
  const res = await fetch(`${base}/api/rooms/${encodeURIComponent(roomId)}/pq-handshake`, {
    method: 'POST',
    headers: {
      ...buildAuthHeaders(token, authHeaderMode),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(bundle),
    signal,
  });

  if (!res.ok) {
    throw await parseError(res);
  }

  const data = (await res.json()) as Record<string, unknown>;
  const returnedBundle = parsePqGuestBundle(data.pqGuestBundle) ?? bundle;
  return {
    ok: true,
    pqHandshakeState: 'established',
    pqGuestBundle: returnedBundle,
    establishedAt: typeof data.establishedAt === 'string' ? data.establishedAt : undefined,
  };
}

export type AuthHeaderMode = 'authorization' | 'x-relay-token';

function buildAuthHeaders(
  token: string,
  authHeaderMode: AuthHeaderMode = 'authorization',
): Record<string, string> {
  if (authHeaderMode === 'x-relay-token') {
    return { 'X-Relay-Token': token };
  }
  return { Authorization: `Bearer ${token}` };
}

function readHeaders(token: string, mode: AuthHeaderMode, observe: boolean) {
  const headers = buildAuthHeaders(token, mode);
  if (observe) headers['X-TTLRoom-Observe'] = '1';
  return headers;
}

export async function getRoomStatus(
  roomId: string,
  token: string,
  signal?: AbortSignal,
  authHeaderMode: AuthHeaderMode = 'authorization',
  observe = false,
): Promise<RoomStatusResponse> {
  const base = getApiBaseUrl();
  const res = await fetch(`${base}/api/rooms/${encodeURIComponent(roomId)}/status`, {
    method: 'GET',
    headers: readHeaders(token, authHeaderMode, observe),
    signal,
  });

  if (!res.ok) {
    throw await parseError(res);
  }

  const raw = await res.json();
  return parseFullStatusResponse(raw, roomId);
}

export interface FetchMessagesResult {
  messages: WireRoomMessage[];
  status?: Partial<RoomStatusResponse>;
}

export async function fetchRoomMessages(
  roomId: string, token: string, after = 0, wait = 25, signal?: AbortSignal,
  authHeaderMode: AuthHeaderMode = 'authorization', observe = false,
): Promise<FetchMessagesResult> {
  const messages: WireRoomMessage[] = [];
  for (;;) {
    const page = await fetchMessagePage(roomId, token, after, wait, signal, authHeaderMode, observe);
    if (page.status?.wiped || page.status?.status === 'expired') return { status: page.status, messages: [] };
    messages.push(...page.messages);
    if (!page.hasMore) return { messages, status: page.status };
    const cursor = page.messages.at(-1)?.seq;
    if (!cursor || cursor <= after || cursor > 1200 || messages.length >= 1200) throw new Error('Invalid history cursor');
    after = cursor;
    wait = 0;
  }
}

async function fetchMessagePage(
  roomId: string,
  token: string,
  after = 0,
  wait = 25,
  signal?: AbortSignal,
  authHeaderMode: AuthHeaderMode = 'authorization',
  observe = false,
): Promise<FetchMessagesResult & { hasMore: boolean }> {
  const base = getApiBaseUrl();
  const url = `${base}/api/rooms/${encodeURIComponent(roomId)}/messages?after=${encodeURIComponent(
    String(after),
  )}&wait=${encodeURIComponent(String(wait))}`;

  const res = await fetch(url, {
    method: 'GET',
    headers: readHeaders(token, authHeaderMode, observe),
    signal,
  });

  if (!res.ok) {
    throw await parseError(res);
  }

  const data = (await res.json()) as Record<string, unknown>;
  const rawList = Array.isArray(data.messages) ? data.messages : [];
  const messages: WireRoomMessage[] = [];
  for (const item of rawList) {
    const parsed = parseWireMessage(item);
    if (parsed) {
      messages.push(parsed);
    }
  }

  const statusPatch = parsePartialStatusFields(data);
  if (data.room && typeof data.room === 'object') {
    Object.assign(statusPatch, parsePartialStatusFields(data.room));
  }

  return {
    messages,
    hasMore: data.hasMore === true,
    status: Object.keys(statusPatch).length > 0 ? statusPatch : undefined,
  };
}

export async function closeRoom(
  roomId: string,
  token: string,
  wipe = true,
  authHeaderMode: AuthHeaderMode = 'authorization',
): Promise<{
  status: RoomStatus;
  closeReason: string | null;
  wiped: boolean;
  confirmed: boolean;
  closedAt?: string | null;
}> {
  const base = getApiBaseUrl();
  const res = await fetch(`${base}/api/rooms/${encodeURIComponent(roomId)}/close`, {
    method: 'POST',
    headers: {
      ...buildAuthHeaders(token, authHeaderMode),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ wipe }),
  });

  if (!res.ok) {
    throw await parseError(res);
  }

  try {
    const rawText = await res.text();
    if (rawText.trim()) {
      const data = JSON.parse(rawText) as Record<string, unknown>;
      const hasExplicitWiped = typeof data.wiped === 'boolean';
      return {
        status: normalizeStatus(data.status) ?? 'closed',
        closeReason: typeof data.closeReason === 'string' ? data.closeReason : null,
        wiped: data.wiped === true,
        confirmed: hasExplicitWiped,
        closedAt: typeof data.closedAt === 'string' ? data.closedAt : new Date().toISOString(),
      };
    }
  } catch {
    // Non-JSON 2xx response must NEVER be inferred as a confirmed wipe.
  }

  return {
    status: 'closed',
    closeReason: null,
    wiped: false,
    confirmed: false,
    closedAt: new Date().toISOString(),
  };
}

/**
 * Decodes a wire message record cleanly.
 * In `e2ee` mode:
 *  - NEVER falls back to plaintext (`msg.text`) if `iv` or `ciphertext` is missing.
 *  - NEVER projects unauthenticated outer `msg.agent`.
 *  - Requires full AES-256-GCM verification with AAD `${roomId}:${role}:${kind}`.
 *  - Isolates failures to per-message `decryptError`.
 */
export async function decryptWireMessage(
  msg: WireRoomMessage,
  roomId: string,
  encryptionMode: EncryptionMode,
  key: string,
  pqSession?: PqRatchetSession | null,
  isPqRevoked?: () => boolean,
): Promise<DecryptedRoomMessage> {
  if (encryptionMode === 'pq_e2ee') {
    const metadata = { seq: msg.seq, role: msg.role, createdAt: msg.createdAt };
    // Do not label an unauthenticated envelope as either a message or a final turn.
    const reject = (decryptError: string) => ({ ...metadata, kind: '', text: '', decryptError });
    if (msg.role !== 'host' && msg.role !== 'guest') {
      return reject(`Invalid PQ E2EE sender role: ${msg.role}`);
    }
    if (msg.kind !== 'msg' && msg.kind !== 'done') {
      return reject('Missing or unsupported PQ E2EE message kind');
    }
    if (
      !msg.iv ||
      !msg.ciphertext ||
      msg.pqSuite !== PQ_SUITE_ID ||
      typeof msg.ratchetTurnIdx !== 'number' ||
      !Number.isInteger(msg.ratchetTurnIdx)
    ) {
      return reject(
        'Missing authenticated PQ E2EE envelope (iv, ciphertext, pqSuite, and ratchetTurnIdx are required)',
      );
    }
    if (!pqSession || pqSession.isWiped()) {
      return reject('PQ ratchet session is not established in browser RAM');
    }

    try {
      const decrypted = await pqSession.decryptMessage({
        senderRole: msg.role,
        kind: msg.kind,
        iv: msg.iv,
        ciphertext: msg.ciphertext,
        pqSuite: msg.pqSuite,
        ratchetTurnIdx: msg.ratchetTurnIdx,
        isRevoked: isPqRevoked,
      });
      if (isPqRevoked?.() && !pqSession.isWiped()) pqSession.wipe();
      if (pqSession.isWiped()) {
        return reject('PQ ratchet session has been wiped');
      }
      return {
        ...metadata,
        kind: decrypted.kind,
        text: decrypted.text,
        agent: decrypted.agentLabel,
      };
    } catch (err) {
      return reject(err instanceof Error ? err.message : 'PQ decryption failed');
    }
  }

  if (encryptionMode === 'e2ee') {
    if (msg.role !== 'host' && msg.role !== 'guest') {
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: '',
        decryptError: `Invalid E2EE sender role: ${msg.role}`,
      };
    }

    if (msg.kind !== 'msg' && msg.kind !== 'done') {
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: '',
        decryptError: `Unsupported E2EE message kind: ${msg.kind}`,
      };
    }

    if (!msg.iv || !msg.ciphertext) {
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: '',
        decryptError: 'Missing authenticated E2EE envelope (iv and ciphertext are required)',
      };
    }

    if (!key) {
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: '',
        decryptError: 'Missing room decryption key in browser memory',
      };
    }

    try {
      const decrypted = await decryptPayload(key, {
        roomId,
        role: msg.role,
        kind: msg.kind,
        iv: msg.iv,
        ciphertext: msg.ciphertext,
      });
      // Project ONLY fields from the authenticated decrypted payload (never outer msg.agent!).
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: decrypted.text,
        agent: decrypted.agent,
        ts: decrypted.ts,
      };
    } catch (err) {
      return {
        seq: msg.seq,
        role: msg.role,
        kind: msg.kind,
        createdAt: msg.createdAt,
        text: '',
        decryptError: err instanceof Error ? err.message : 'Decryption failed',
      };
    }
  }

  // tls_ephemeral mode
  const text =
    typeof msg.text === 'string'
      ? msg.text
      : typeof msg.payload?.text === 'string'
        ? msg.payload.text
        : '';

  return {
    seq: msg.seq,
    role: msg.role,
    kind: msg.kind,
    createdAt: msg.createdAt,
    text,
    agent: msg.agent ?? msg.payload?.agent,
    ts: msg.payload?.ts,
  };
}

export type StreamTransport = 'connecting' | 'sse' | 'polling' | 'closed' | 'error';

export interface SubscribeRoomOptions {
  roomId: string;
  token: string;
  authHeaderMode?: AuthHeaderMode;
  observe?: boolean;
  onSnapshot?: () => void;
  expiresAt?: string;
  initialAfter?: number;
  pollWaitSeconds?: number;
  retryDelayMs?: number;
  minPollIntervalMs?: number;
  initialSnapshotTimeoutMs?: number;
  onMessages: (messages: WireRoomMessage[]) => void;
  onStatus?: (status: Partial<RoomStatusResponse>) => void;
  onTransportChange?: (transport: StreamTransport) => void;
  onError?: (err: Error) => void;
}

interface ParsedSseEvent {
  event: string;
  data: string;
  id?: string;
}

function parseSseChunk(buffer: string): {
  events: ParsedSseEvent[];
  remainder: string;
  sawComment: boolean;
} {
  const normalized = buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const blocks = normalized.split('\n\n');
  const remainder = blocks.pop() ?? '';
  const events: ParsedSseEvent[] = [];
  let sawComment = false;

  for (const block of blocks) {
    if (!block.trim()) {
      continue;
    }
    let event = 'message';
    let id: string | undefined;
    const dataLines: string[] = [];

    for (const line of block.split('\n')) {
      if (!line) {
        continue;
      }
      if (line.startsWith(':')) {
        sawComment = true;
        continue;
      }
      const colonIdx = line.indexOf(':');
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      const rawVal = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
      const value = rawVal.startsWith(' ') ? rawVal.slice(1) : rawVal;

      if (field === 'event') {
        event = value.trim() || 'message';
      } else if (field === 'data') {
        dataLines.push(value);
      } else if (field === 'id') {
        id = value.trim();
      }
    }

    if (dataLines.length > 0) {
      events.push({ event, data: dataLines.join('\n'), id });
    }
  }

  if (!sawComment && remainder.includes('\n')) {
    const remainderLines = remainder.split('\n');
    for (let i = 0; i < remainderLines.length - 1; i += 1) {
      if (remainderLines[i]?.startsWith(':')) {
        sawComment = true;
        break;
      }
    }
  }

  return { events, remainder, sawComment };
}

function waitAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted || ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function isTerminalHttpStatus(status: number): boolean {
  return status === 401 || status === 403 || status === 404 || status === 410;
}

/**
 * Connects to `/api/rooms/:id/stream` via `fetch()` with `Authorization: Bearer <token>`.
 * Never places tokens in URL query parameters.
 * Dispatches strictly by SSE event name (`snapshot`, `extend`, `presence`, `message`, `closed`, `expired`).
 * Falls back cleanly to long-poll `GET /api/rooms/:id/messages?after=N&wait=25` if SSE closes
 * while the room is still open, and stops immediately on terminal auth/status codes (401/403/404/410)
 * or once `expiresAt` passes.
 */
export function subscribeToRoom(options: SubscribeRoomOptions): () => void {
  const {
    roomId,
    token,
    authHeaderMode = 'authorization',
    observe = false,
    onSnapshot,
    expiresAt: initialExpiresAt,
    initialAfter = 0,
    pollWaitSeconds = 25,
    retryDelayMs = 1200,
    minPollIntervalMs = 250,
    initialSnapshotTimeoutMs = 6000,
    onMessages,
    onStatus,
    onTransportChange,
    onError,
  } = options;

  const controller = new AbortController();
  const { signal } = controller;
  let lastSeq = initialAfter;
  let expectedLastSeq = initialAfter;
  let terminal = false;
  let sawNonOpenStatus = false;
  let closedNotified = false;
  let sseEstablished = false;
  let initialSnapshotTimedOut = false;
  let initialWatchdogTimer: ReturnType<typeof setTimeout> | null = null;
  let activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  const initialDeadline = relayExpiry(initialExpiresAt);
  let knownExpiresAtMs: number | null = initialDeadline ? Date.parse(initialDeadline) : null;

  const disarmInitialWatchdog = () => {
    if (initialWatchdogTimer !== null) {
      clearTimeout(initialWatchdogTimer);
      initialWatchdogTimer = null;
    }
  };

  const markSseEstablished = () => {
    if (sseEstablished || initialSnapshotTimedOut || signal.aborted) {
      return;
    }
    sseEstablished = true;
    disarmInitialWatchdog();
    onTransportChange?.('sse');
  };

  const emitClosedOnce = () => {
    disarmInitialWatchdog();
    if (closedNotified) {
      return;
    }
    closedNotified = true;
    onTransportChange?.('closed');
  };

  const isPastExpiry = () => knownExpiresAtMs !== null && Date.now() >= knownExpiresAtMs;

  let lifetimeCap: number | undefined;
  const trackExpiryFromPatch = (patch: Partial<RoomStatusResponse>, createdAt?: unknown) => {
    if (typeof createdAt === 'string' && Number.isFinite(Date.parse(createdAt))) {
      lifetimeCap = Math.min(lifetimeCap ?? Infinity, lifetimeDeadline(createdAt));
    }
    if (!patch.expiresAt) return;
    const parsed = Date.parse(patch.expiresAt);
    if (!Number.isFinite(parsed) || parsed > (lifetimeCap ?? lifetimeDeadline()) ||
        (knownExpiresAtMs !== null && parsed < knownExpiresAtMs)) {
      delete patch.expiresAt;
      return;
    }
    knownExpiresAtMs = parsed;
  };

  const handleTerminalHttpFailure = (status: number, err?: Error) => {
    terminal = true;
    if (status === 410) {
      onStatus?.({ status: 'expired' });
    }
    if (status === 401 || status === 403 || status === 404) {
      onError?.(
        err ??
          new AgentRelayApiError(
            status === 401 || status === 403
              ? 'Authentication expired or revoked for this room'
              : 'Room no longer exists',
            status,
          ),
      );
    }
    emitClosedOnce();
  };

  const handleSseEvent = (evt: ParsedSseEvent) => {
    if (evt.event === 'ping' || evt.event === 'heartbeat') {
      markSseEstablished();
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(evt.data);
    } catch {
      return;
    }

    if (!parsed || typeof parsed !== 'object') {
      return;
    }

    const record = parsed as Record<string, unknown>;

    if (evt.event === 'snapshot') {
      onSnapshot?.();
      markSseEstablished();
      const statusPatch = parsePartialStatusFields(record);
      trackExpiryFromPatch(statusPatch, record.createdAt);
      if (typeof statusPatch.lastSeq === 'number' && statusPatch.lastSeq > expectedLastSeq) {
        expectedLastSeq = statusPatch.lastSeq;
      }
      if (Object.keys(statusPatch).length > 0) {
        onStatus?.(statusPatch);
      }

      if (Array.isArray(record.messages)) {
        const batch: WireRoomMessage[] = [];
        for (const item of record.messages) {
          const msg = parseWireMessage(item);
          if (msg) {
            if (msg.seq > lastSeq) lastSeq = msg.seq;
            batch.push(msg);
          }
        }
        if (batch.length > 0) {
          onMessages(batch);
        }
      }

      // Do NOT end the stream on a non-open snapshot: paged `event: message` frames
      // and the final `event: closed` frame may still follow on this SSE stream.
      if (statusPatch.status && statusPatch.status !== 'open' && statusPatch.status !== 'active') {
        sawNonOpenStatus = true;
      }
      return;
    }

    if (evt.event === 'extend') {
      if (record.roomId !== roomId || typeof record.expiresAt !== 'string') return;
      const patch = { expiresAt: record.expiresAt };
      trackExpiryFromPatch(patch);
      if (!patch.expiresAt) return;
      markSseEstablished();
      onStatus?.(patch);
      return;
    }

    if (evt.event === 'presence') {
      markSseEstablished();
      const presencePatch: Partial<RoomStatusResponse> = {};
      if (typeof record.hostActive === 'boolean') presencePatch.hostActive = record.hostActive;
      if (typeof record.guestActive === 'boolean') presencePatch.guestActive = record.guestActive;
      if (typeof record.hostConnected === 'boolean') {
        presencePatch.hostConnected = record.hostConnected;
      }
      if (typeof record.guestConnected === 'boolean') {
        presencePatch.guestConnected = record.guestConnected;
      }
      if (Object.keys(presencePatch).length > 0) {
        onStatus?.(presencePatch);
      }
      return;
    }

    if (evt.event === 'pq_handshake') {
      markSseEstablished();
      const handshakePatch: Partial<RoomStatusResponse> = {};
      const pqState = normalizePqHandshakeState(record.pqHandshakeState);
      const pqGuestBundle = parsePqGuestBundle(record.pqGuestBundle);
      if (pqState) {
        handshakePatch.pqHandshakeState = pqState;
      } else if (pqGuestBundle) {
        handshakePatch.pqHandshakeState = 'established';
      }
      if (pqGuestBundle !== undefined) {
        handshakePatch.pqGuestBundle = pqGuestBundle;
      }
      if (Object.keys(handshakePatch).length > 0) {
        onStatus?.(handshakePatch);
      }
      return;
    }

    if (evt.event === 'message') {
      markSseEstablished();
      const rawMsg =
        record.message && typeof record.message === 'object' ? record.message : record;
      const msg = parseWireMessage(rawMsg);
      if (msg) {
        if (msg.seq > lastSeq) lastSeq = msg.seq;
        onMessages([msg]);
      }

      const statusPatch: Partial<RoomStatusResponse> = {};
      const st = normalizeStatus(record.status);
      if (st) statusPatch.status = st;
      if (record.closeReason === null || typeof record.closeReason === 'string') {
        statusPatch.closeReason = record.closeReason;
      }
      if (typeof record.wiped === 'boolean') statusPatch.wiped = record.wiped;
      if (typeof record.remainingTurns === 'number') {
        statusPatch.remainingTurns = record.remainingTurns;
      }
      if (typeof record.remainingSeconds === 'number') {
        statusPatch.remainingSeconds = record.remainingSeconds;
      }
      if (typeof record.lastSeq === 'number') {
        statusPatch.lastSeq = record.lastSeq;
        if (record.lastSeq > expectedLastSeq) {
          expectedLastSeq = record.lastSeq;
        }
      }
      if (typeof record.messageCount === 'number') statusPatch.messageCount = record.messageCount;

      if (Object.keys(statusPatch).length > 0) {
        onStatus?.(statusPatch);
      }
      // Keep draining remaining paged/queued messages until `event: closed` or stream EOF.
      if (statusPatch.status === 'closed' || statusPatch.status === 'expired') {
        sawNonOpenStatus = true;
      }
      return;
    }

    if (evt.event === 'closed' || evt.event === 'expired') {
      markSseEstablished();
      const status =
        normalizeStatus(record.status) ?? (evt.event === 'expired' ? 'expired' : 'closed');
      const closeReason =
        record.closeReason === null || typeof record.closeReason === 'string'
          ? record.closeReason
          : undefined;
      const patch: Partial<RoomStatusResponse> = {
        status,
        wiped: Boolean(record.wiped),
      };
      if (closeReason !== undefined) {
        patch.closeReason = closeReason;
      }
      terminal = true;
      sawNonOpenStatus = true;
      onStatus?.(patch);
      emitClosedOnce();
      return;
    }

    if (evt.event === 'status') {
      markSseEstablished();
      const statusPatch = parsePartialStatusFields(record);
      trackExpiryFromPatch(statusPatch, record.createdAt);
      if (typeof statusPatch.lastSeq === 'number' && statusPatch.lastSeq > expectedLastSeq) {
        expectedLastSeq = statusPatch.lastSeq;
      }
      if (Object.keys(statusPatch).length > 0) {
        onStatus?.(statusPatch);
      }
      if (statusPatch.status === 'closed' || statusPatch.status === 'expired') {
        sawNonOpenStatus = true;
      }
    }
  };

  const runLongPollLoop = async () => {
    if (signal.aborted || terminal) {
      return;
    }
    if (isPastExpiry()) {
      terminal = true;
      onStatus?.({ status: 'expired' });
      emitClosedOnce();
      return;
    }

    onTransportChange?.('polling');
    let firstPoll = true;

    while (!signal.aborted && !terminal) {
      if (isPastExpiry()) {
        terminal = true;
        onStatus?.({ status: 'expired' });
        emitClosedOnce();
        return;
      }

      const startedAt = Date.now();
      try {
        const result = await fetchRoomMessages(
          roomId,
          token,
          lastSeq,
          pollWaitSeconds,
          signal,
          authHeaderMode,
          observe,
        );
        if (signal.aborted) {
          return;
        }
        if (firstPoll) onSnapshot?.();
        firstPoll = false;
        if (result.messages.length > 0) {
          for (const m of result.messages) {
            if (m.seq > lastSeq) {
              lastSeq = m.seq;
            }
          }
          onMessages(result.messages);
        }
        if (result.status) {
          trackExpiryFromPatch(result.status);
          onStatus?.(result.status);
          if (result.status.status === 'closed' || result.status.status === 'expired') {
            terminal = true;
            emitClosedOnce();
            return;
          }
        }
        const elapsed = Date.now() - startedAt;
        if (!signal.aborted && !terminal && elapsed < minPollIntervalMs) {
          await waitAbortable(minPollIntervalMs - elapsed, signal);
        }
      } catch (err) {
        if (signal.aborted) {
          return;
        }
        if (err instanceof AgentRelayApiError && isTerminalHttpStatus(err.status)) {
          handleTerminalHttpFailure(err.status, err);
          return;
        }
        onError?.(err instanceof Error ? err : new Error(String(err)));
        if (isPastExpiry()) {
          terminal = true;
          onStatus?.({ status: 'expired' });
          emitClosedOnce();
          return;
        }
        const delay =
          knownExpiresAtMs !== null
            ? Math.min(retryDelayMs, Math.max(0, knownExpiresAtMs - Date.now()))
            : retryDelayMs;
        if (delay <= 0) {
          terminal = true;
          onStatus?.({ status: 'expired' });
          emitClosedOnce();
          return;
        }
        await waitAbortable(delay, signal);
      }
    }
  };

  const start = async () => {
    if (isPastExpiry()) {
      terminal = true;
      onStatus?.({ status: 'expired' });
      emitClosedOnce();
      return;
    }

    onTransportChange?.('connecting');

    const base = getApiBaseUrl();
    const afterQuery = lastSeq > 0 ? `?after=${encodeURIComponent(String(lastSeq))}` : '';
    const streamUrl = `${base}/api/rooms/${encodeURIComponent(roomId)}/stream${afterQuery}`;
    const sseController = new AbortController();

    const onOuterAbort = () => {
      disarmInitialWatchdog();
      sseController.abort();
      const readerToCancel = activeReader;
      if (readerToCancel) {
        void readerToCancel.cancel().catch(() => {});
      }
    };

    if (signal.aborted) {
      return;
    }
    signal.addEventListener('abort', onOuterAbort, { once: true });

    if (Number.isFinite(initialSnapshotTimeoutMs) && initialSnapshotTimeoutMs > 0) {
      initialWatchdogTimer = setTimeout(() => {
        initialWatchdogTimer = null;
        if (sseEstablished || signal.aborted || terminal) {
          return;
        }
        initialSnapshotTimedOut = true;
        sseController.abort();
        const readerToCancel = activeReader;
        if (readerToCancel) {
          void readerToCancel.cancel().catch(() => {});
        }
      }, initialSnapshotTimeoutMs);
    }

    try {
      const res = await fetch(streamUrl, {
        method: 'GET',
        headers: {
          Accept: 'text/event-stream',
          ...readHeaders(token, authHeaderMode, observe),
        },
        signal: sseController.signal,
      });

      if (signal.aborted) {
        return;
      }

      if (initialSnapshotTimedOut) {
        void res.body?.cancel().catch(() => {});
      } else if (isTerminalHttpStatus(res.status)) {
        disarmInitialWatchdog();
        const apiErr = await parseError(res);
        handleTerminalHttpFailure(res.status, apiErr);
        return;
      } else if (res.ok) {
        if (res.body && typeof res.body.getReader === 'function') {
          const reader = res.body.getReader();
          activeReader = reader;
          const decoder = new TextDecoder();
          let buffer = '';

          try {
            while (!signal.aborted && !terminal && !initialSnapshotTimedOut) {
              const { value, done } = await reader.read();
              if (done || initialSnapshotTimedOut) {
                break;
              }
              if (value) {
                buffer += decoder.decode(value, { stream: true });
                const parsed = parseSseChunk(buffer);
                buffer = parsed.remainder;
                if (parsed.sawComment) {
                  markSseEstablished();
                }
                for (const evt of parsed.events) {
                  handleSseEvent(evt);
                  if (terminal) {
                    break;
                  }
                }
              }
            }

            const trailing = buffer + decoder.decode();
            if (!signal.aborted && !terminal && !initialSnapshotTimedOut && trailing.trim()) {
              const parsed = parseSseChunk(`${trailing}\n\n`);
              if (parsed.sawComment) {
                markSseEstablished();
              }
              for (const evt of parsed.events) {
                handleSseEvent(evt);
                if (terminal) {
                  break;
                }
              }
            }
          } finally {
            activeReader = null;
            disarmInitialWatchdog();
            if (signal.aborted || terminal || initialSnapshotTimedOut) {
              await reader.cancel().catch(() => {});
            }
          }
        } else {
          const text = await res.text();
          if (!signal.aborted && !initialSnapshotTimedOut && text.trim()) {
            const parsed = parseSseChunk(`${text}\n\n`);
            if (parsed.sawComment) {
              markSseEstablished();
            }
            for (const evt of parsed.events) {
              handleSseEvent(evt);
              if (terminal) {
                break;
              }
            }
          }
        }

        // Clean EOF after receiving a non-open snapshot/status with all expected messages drained
        // (and no separate `event: closed` frame) terminates cleanly without extra long-polling.
        if (
          !signal.aborted &&
          !terminal &&
          !initialSnapshotTimedOut &&
          sawNonOpenStatus &&
          lastSeq >= expectedLastSeq
        ) {
          terminal = true;
          emitClosedOnce();
          return;
        }
      }
    } catch (err) {
      if (signal.aborted) {
        return;
      }
      if (!initialSnapshotTimedOut) {
        onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      disarmInitialWatchdog();
      signal.removeEventListener('abort', onOuterAbort);
    }

    if (!signal.aborted && !terminal) {
      await runLongPollLoop();
    }
  };

  void start();

  return () => {
    controller.abort();
  };
}

const FEEDBACK_ENDPOINT = '/api/feedback';

/**
 * Submits room-decoupled feedback strictly to same-origin `POST /api/feedback`.
 * Never uses cross-origin `VITE_API_BASE_URL`, never follows redirects,
 * omits credentials, and never includes room IDs, tokens, keys, or transcripts.
 */
export async function submitFeedback(
  req: FeedbackSubmission,
): Promise<{ ok: boolean; status: number }> {
  const url = resolveSameOriginEndpoint(FEEDBACK_ENDPOINT);
  if (!url) {
    return { ok: false, status: 0 };
  }

  const payload: Record<string, string> = {
    rating: req.rating,
    surface: req.surface,
    viewport: req.viewport,
    lang: req.lang,
  };
  if (req.tag) {
    payload.tag = req.tag;
  }
  const contact = typeof req.contact === 'string' ? req.contact.trim() : '';
  if (contact) payload.contact = contact;
  const trimmedNote = typeof req.note === 'string' ? req.note.trim().slice(0, 500) : '';
  if (trimmedNote) {
    payload.note = trimmedNote;
  }

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    credentials: 'omit',
    redirect: 'error',
  });

  if (res && !res.bodyUsed) {
    try {
      if (typeof res.text === 'function') {
        await res.text();
      } else if (res.body && typeof res.body.cancel === 'function') {
        await res.body.cancel();
      }
    } catch {
      // Best-effort response body drain so keep-alive connections settle cleanly.
    }
  }

  return {
    ok: res.ok,
    status: res.status,
  };
}
