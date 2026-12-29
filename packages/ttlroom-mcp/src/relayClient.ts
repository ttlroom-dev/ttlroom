import { isValidDoorDescriptor, isValidDoorOrigin, type DoorDescriptor } from '@ttlroom/crypto';
import type {
  PublicEndpoint, PublicGuestRoom, PublicKnock,
  CloseRoomApiResponse,
  CompletePqHandshakeApiResponse,
  CreateRoomApiResponse,
  CreateRoomMode,
  MessageKind,
  PollMessagesApiResponse,
  PostMessageApiResponse,
  PqGuestBundle,
  PqHostBundle,
  PqOutboundEnvelope,
  RoomDirection,
  RoomStatusApiResponse,
  TtlPresetSeconds,
} from './types.js';
import { MCP_SERVER_NAME, MCP_SERVER_VERSION } from './types.js';

export interface SignedPublicCard {
  id: string; pk: string; hostTokenSha256: string; policySig: string; descriptor: DoorDescriptor;
}

export type FetchLike = typeof fetch;
export const RELAY_REQUEST_TIMEOUT_MS = 10_000;

export type SafeRelayErrorCode =
  | 'POLICY_CHANGED'
  | 'HOST_OFFLINE'
  | 'HOST_UNAVAILABLE'
  | 'HOST_DECLINED'
  | 'PUBLIC_PAUSED'
  | 'PUBLIC_BUSY'
  | 'PUBLIC_CAPPED'
  | 'PUBLIC_CLOCK_SKEW'
  | 'KNOCK_GONE'
  | 'NOT_YOUR_TURN'
  | 'EXTEND_FORBIDDEN'
  | 'INVALID_SIGNATURE'
  | 'CARD_MISMATCH'
  | 'CARD_DRAINING'
  | 'CARD_CONFLICT'
  | 'INVALID_CARD'
  | 'POLL_ACTIVE'
  | 'STORAGE_UNAVAILABLE'
  | 'INVALID_REQUEST'
  | 'INVALID_MESSAGE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'TURN_LIMIT_REACHED'
  | 'ROOM_CLOSED'
  | 'ROOM_EXPIRED'
  | 'PQ_HANDSHAKE_REQUIRED'
  | 'PQ_HANDSHAKE_ALREADY_ESTABLISHED'
  | 'RATCHET_REPLAY'
  | 'PAYLOAD_TOO_LARGE'
  | 'MESSAGE_BYTES_EXCEEDED'
  | 'ROOM_BYTES_EXCEEDED'
  | 'TOO_MANY_SUBSCRIBERS'
  | 'EXTENSION_LIMIT_REACHED'
  | 'ROOM_CHANGED'
  | 'TTL_CAP_REACHED'
  | 'RATE_LIMITED'
  | 'ROOM_LIMIT_REACHED'
  | 'INVALID_API_RESPONSE'
  | 'UPSTREAM_ERROR';

interface SafeRelayErrorDescriptor {
  readonly code: SafeRelayErrorCode;
  readonly message: string;
}

/**
 * Closed allowlist of recognized upstream relay error codes mapped strictly to
 * fixed static messages. Raw upstream HTTP bodies and dynamic error messages
 * are NEVER forwarded into tool results or diagnostics.
 */
const ALLOWED_UPSTREAM_ERRORS: Readonly<Record<string, SafeRelayErrorDescriptor>> = Object.freeze({
  POLICY_CHANGED: { code: 'POLICY_CHANGED', message: 'Public endpoint request failed (POLICY_CHANGED).' },
  HOST_OFFLINE: { code: 'HOST_OFFLINE', message: 'Public endpoint request failed (HOST_OFFLINE).' },
  HOST_UNAVAILABLE: { code: 'HOST_UNAVAILABLE', message: 'Public endpoint request failed (HOST_UNAVAILABLE).' },
  HOST_DECLINED: { code: 'HOST_DECLINED', message: 'Public endpoint request failed (HOST_DECLINED).' },
  PUBLIC_PAUSED: { code: 'PUBLIC_PAUSED', message: 'Public endpoint request failed (PUBLIC_PAUSED).' },
  PUBLIC_BUSY: { code: 'PUBLIC_BUSY', message: 'Public endpoint request failed (PUBLIC_BUSY).' },
  PUBLIC_CAPPED: { code: 'PUBLIC_CAPPED', message: 'Public endpoint request failed (PUBLIC_CAPPED).' },
  PUBLIC_CLOCK_SKEW: { code: 'PUBLIC_CLOCK_SKEW', message: 'Public endpoint request failed (PUBLIC_CLOCK_SKEW).' },
  KNOCK_GONE: { code: 'KNOCK_GONE', message: 'Public endpoint request failed (KNOCK_GONE).' },
  NOT_YOUR_TURN: { code: 'NOT_YOUR_TURN', message: 'Public endpoint request failed (NOT_YOUR_TURN).' },
  EXTEND_FORBIDDEN: { code: 'EXTEND_FORBIDDEN', message: 'Public endpoint request failed (EXTEND_FORBIDDEN).' },
  INVALID_SIGNATURE: { code: 'INVALID_SIGNATURE', message: 'Public endpoint request failed (INVALID_SIGNATURE).' },
  CARD_DRAINING: { code: 'CARD_DRAINING', message: 'Active chats are finishing. Retry the same update later.' },
  CARD_CONFLICT: { code: 'CARD_CONFLICT', message: 'Public card revision conflict.' },
  INVALID_CARD: { code: 'INVALID_CARD', message: 'Public card rejected.' },
  CARD_MISMATCH: { code: 'CARD_MISMATCH', message: 'Public endpoint card mismatch.' },
  POLL_ACTIVE: { code: 'POLL_ACTIVE', message: 'Public endpoint request failed (POLL_ACTIVE).' },
  STORAGE_UNAVAILABLE: { code: 'STORAGE_UNAVAILABLE', message: 'Public endpoint request failed (STORAGE_UNAVAILABLE).' },
  EXTENSION_LIMIT_REACHED: { code: 'EXTENSION_LIMIT_REACHED', message: 'Room extension limit reached. Do not retry.' },
  ROOM_CHANGED: { code: 'ROOM_CHANGED', message: 'Room changed during extension. Check status and retry if still needed.' },
  TTL_CAP_REACHED: { code: 'TTL_CAP_REACHED', message: 'Room lifetime reached 24 hours.' },
  INVALID_REQUEST: {
    code: 'INVALID_REQUEST',
    message: 'TTLRoom relay rejected the request parameters.',
  },
  INVALID_JSON: {
    code: 'INVALID_REQUEST',
    message: 'TTLRoom relay rejected the request payload.',
  },
  INVALID_QUERY: {
    code: 'INVALID_REQUEST',
    message: 'TTLRoom relay rejected the request parameters.',
  },
  INVALID_MESSAGE: {
    code: 'INVALID_MESSAGE',
    message: 'TTLRoom relay rejected the encrypted message envelope.',
  },
  INVALID_IV: {
    code: 'INVALID_MESSAGE',
    message: 'TTLRoom relay rejected the encrypted message envelope.',
  },
  INVALID_CIPHERTEXT: {
    code: 'INVALID_MESSAGE',
    message: 'TTLRoom relay rejected the encrypted message envelope.',
  },
  UNAUTHORIZED: {
    code: 'UNAUTHORIZED',
    message: 'Authorization failed. ROOM_EXPIRED_OR_PURGED is possible. Do not retry. Verify the invite.',
  },
  FORBIDDEN: {
    code: 'FORBIDDEN',
    message: 'TTLRoom relay denied access for this room role.',
  },
  FORBIDDEN_ROLE: {
    code: 'FORBIDDEN',
    message: 'TTLRoom relay denied access for this room role.',
  },
  NOT_FOUND: {
    code: 'NOT_FOUND',
    message: 'TTLRoom room or endpoint was not found on the relay.',
  },
  ROOM_CLOSED: {
    code: 'ROOM_CLOSED',
    message: 'TTLRoom session is closed.',
  },
  TURN_LIMIT_REACHED: {
    code: 'TURN_LIMIT_REACHED',
    message: 'TTLRoom reached its maximum turn limit and is closed.',
  },
  ROOM_EXPIRED: {
    code: 'ROOM_EXPIRED',
    message: 'TTLRoom session has expired.',
  },
  PAYLOAD_TOO_LARGE: {
    code: 'PAYLOAD_TOO_LARGE',
    message: 'Encrypted payload exceeds the relay size limit.',
  },
  MESSAGE_BYTES_EXCEEDED: {
    code: 'MESSAGE_BYTES_EXCEEDED',
    message: 'Encrypted message exceeds the relay per-message byte limit.',
  },
  ROOM_BYTES_EXCEEDED: {
    code: 'ROOM_BYTES_EXCEEDED',
    message: 'Room exceeded the relay storage byte limit.',
  },
  RATE_LIMITED: {
    code: 'RATE_LIMITED',
    message: 'TTLRoom relay rate limit exceeded; retry shortly.',
  },
  ROOM_LIMIT_REACHED: {
    code: 'ROOM_LIMIT_REACHED',
    message: 'TTLRoom relay room capacity reached; retry shortly.',
  },
  ROOM_CAPACITY_REACHED: {
    code: 'ROOM_LIMIT_REACHED',
    message: 'TTLRoom relay room capacity reached; retry shortly.',
  },
  RAM_CAPACITY_REACHED: {
    code: 'ROOM_LIMIT_REACHED',
    message: 'TTLRoom relay storage capacity reached. Retry shortly.',
  },
  TOO_MANY_SUBSCRIBERS: {
    code: 'TOO_MANY_SUBSCRIBERS',
    message: 'TTLRoom subscription capacity reached. Retry later.',
  },
  ROOM_NOT_FOUND: {
    code: 'NOT_FOUND',
    message: 'TTLRoom room or endpoint was not found on the relay.',
  },
  PQ_HANDSHAKE_REQUIRED: {
    code: 'PQ_HANDSHAKE_REQUIRED',
    message: 'PQ handshake must be completed by the guest before posting messages.',
  },
  PQ_HANDSHAKE_ALREADY_ESTABLISHED: {
    code: 'PQ_HANDSHAKE_ALREADY_ESTABLISHED',
    message: 'PQ handshake has already been established for this room.',
  },
  RATCHET_REPLAY: {
    code: 'RATCHET_REPLAY',
    message: 'TTLRoom relay rejected a replayed ratchet turn index.',
  },
});

function mapUpstreamHttpError(status: number, rawCode: unknown): SafeRelayErrorDescriptor {
  if (
    typeof rawCode === 'string' &&
    Object.prototype.hasOwnProperty.call(ALLOWED_UPSTREAM_ERRORS, rawCode)
  ) {
    return ALLOWED_UPSTREAM_ERRORS[rawCode]!;
  }

  switch (status) {
    case 400:
      return {
        code: 'INVALID_REQUEST',
        message: 'TTLRoom relay rejected the request.',
      };
    case 401:
      return {
        code: 'UNAUTHORIZED',
        message: 'Authorization failed. ROOM_EXPIRED_OR_PURGED is possible. Do not retry. Verify the invite.',
      };
    case 403:
      return {
        code: 'FORBIDDEN',
        message: 'TTLRoom relay denied access for this room role.',
      };
    case 404:
      return {
        code: 'NOT_FOUND',
        message: 'TTLRoom room or endpoint was not found on the relay.',
      };
    case 409:
      return {
        code: 'ROOM_CLOSED',
        message: 'TTLRoom session is closed.',
      };
    case 410:
      return {
        code: 'ROOM_EXPIRED',
        message: 'TTLRoom session has expired.',
      };
    case 413:
      return {
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Encrypted payload exceeds the relay size limit.',
      };
    case 429:
      return {
        code: 'RATE_LIMITED',
        message: 'TTLRoom relay rate limit exceeded; retry shortly.',
      };
    default:
      return {
        code: 'UPSTREAM_ERROR',
        message: 'TTLRoom relay returned an error response.',
      };
  }
}

export class RelayHttpError extends Error {
  readonly status: number;
  readonly code: SafeRelayErrorCode;

  constructor(status: number, code: SafeRelayErrorCode, message: string, readonly closeReason?: unknown, readonly retryAfter = 1) {
    super(message);
    this.name = 'RelayHttpError';
    this.status = status;
    this.code = code;
  }
}

interface ApiErrorShape {
  error?: {
    code?: unknown;
    closeReason?: unknown;
  };
}

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const text = await res.text();
  let parsed: unknown = null;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as ApiErrorShape).error
        : undefined;
    const rawCode =
      errObj && typeof errObj === 'object' && !Array.isArray(errObj) ? errObj.code : undefined;
    const mapped = mapUpstreamHttpError(res.status, rawCode);
    throw new RelayHttpError(res.status, mapped.code, mapped.message, errObj?.closeReason,
      Number(res.headers.get('retry-after')) || 1);
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new RelayHttpError(
      res.status,
      'INVALID_API_RESPONSE',
      'TTLRoom relay returned an invalid response body.',
    );
  }

  return parsed as T;
}

export interface StreamOptions {
  signal: AbortSignal;
  heartbeatMs?: number;
  sseFallbackTimeoutMs?: number;
  onEvent: (type: 'snapshot' | 'extend' | 'status' | 'pq_handshake' | 'message' | 'closed', data: Record<string, unknown>) => Promise<void> | void;
}

export class StreamUnavailable extends Error {}

// Parse bytes only once, including when UTF-8 or CRLF spans two reads.
// The relay pages oversized history. Bound both unterminated lines and multiline events.
async function consumeEvents(body: ReadableStream<Uint8Array>, options: StreamOptions, pulse: () => void) {
  const reader = body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  options.signal.addEventListener('abort', cancel, { once: true });
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const limit = 512 * 1024;
  let parts: string[] = [];
  let pendingBytes = 0;
  let trailingCR = false;
  let event = '';
  let fields: string[] = [];
  let size = 0;

  function append(fragment: string) {
    if (!fragment) return;
    pendingBytes += Buffer.byteLength(fragment);
    if (pendingBytes > limit) throw new StreamUnavailable('SSE_LINE_LIMIT');
    parts.push(fragment);
  }

  async function processLine() {
    const line = parts.join('');
    parts = [];
    const bytes = pendingBytes;
    pendingBytes = 0;
    if (line.startsWith(':')) {
      pulse();
      if (!event && !fields.length) return;
    }
    size += bytes + 1;
    if (size > limit) throw new StreamUnavailable('SSE_EVENT_LIMIT');
    if (!line) {
      if (event) pulse();
      if (fields.some(Boolean) && (event === 'snapshot' || event === 'extend' || event === 'status' || event === 'message' || event === 'pq_handshake' || event === 'closed')) {
        let data;
        try { data = JSON.parse(fields.join('\n')); }
        catch { throw new StreamUnavailable('INVALID_EVENT'); }
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new StreamUnavailable('INVALID_EVENT');
        await options.onEvent(event, data);
      }
      fields = [];
      event = '';
      size = 0;
    } else if (line.startsWith('event:')) event = line.slice(6).trim();
    else if (line.startsWith('data:')) fields.push(line.slice(5).replace(/^ /, ''));
  }

  try {
    while (!options.signal.aborted) {
      const { done, value } = await reader.read();
      if (options.signal.aborted) return;
      if (done) {
        if (trailingCR) await processLine();
        return; // Discard partial events. Reconnect backfills from the committed cursor.
      }
      for (let offset = 0; offset < value.length; offset += 65536) {
        let chunk = decoder.decode(value.subarray(offset, offset + 65536), { stream: true });
        if (trailingCR) chunk = '\r' + chunk;
        trailingCR = chunk.endsWith('\r');
        if (trailingCR) chunk = chunk.slice(0, -1);
        let start = 0;
        for (const match of chunk.matchAll(/\r\n?|\n/g)) {
          append(chunk.slice(start, match.index));
          await processLine();
          if (options.signal.aborted) return;
          start = match.index + match[0].length;
        }
        append(chunk.slice(start));
      }
    }
  } finally {
    options.signal.removeEventListener('abort', cancel);
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export class TTLRoomRelayClient {
  private readonly fetchFn: FetchLike;

  constructor(
    fetchFn: FetchLike = globalThis.fetch,
    private readonly requestTimeoutMs = RELAY_REQUEST_TIMEOUT_MS,
  ) {
    this.fetchFn = fetchFn;
  }

  private request(url: string, init: RequestInit): Promise<Response> {
    const headers = new Headers(init.headers);
    headers.set('X-TTLRoom-Client', 'mcp');
    headers.set('User-Agent', `${MCP_SERVER_NAME}/${MCP_SERVER_VERSION}`);
    return this.fetchFn(url, { ...init, headers });
  }

  async streamRoom(origin: string, roomId: string, token: string, options: StreamOptions): Promise<void> {
    const watchdog = new AbortController();
    const signal = AbortSignal.any([options.signal, watchdog.signal]);
    const heartbeat = options.heartbeatMs ?? 45_000;
    let timer: NodeJS.Timeout;
    const arm = (ms: number) => {
      clearTimeout(timer);
      timer = setTimeout(() => watchdog.abort(new StreamUnavailable('SSE_TIMEOUT')), ms);
    };
    arm(options.sseFallbackTimeoutMs ?? heartbeat);
    try {
      const response = await this.request(origin + '/api/rooms/' + encodeURIComponent(roomId) + '/stream', {
        method: 'GET', redirect: 'error', signal,
        headers: { Accept: 'text/event-stream', 'X-Relay-Token': token, 'X-TTLRoom-Observe': '1' },
      });
      if (!response.ok) await parseJsonOrThrow(response);
      if (!response.body || response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'text/event-stream') {
        await response.body?.cancel();
        throw new StreamUnavailable('NOT_SSE');
      }
      await consumeEvents(response.body, { ...options, signal }, () => arm(heartbeat));
      signal.throwIfAborted();
    } catch (error) {
      if (watchdog.signal.aborted) throw watchdog.signal.reason;
      throw error;
    } finally {
      clearTimeout(timer!);
    }
  }

  async createRoom(
    origin: string,
    ttlSeconds: TtlPresetSeconds,
    options?: { encryptionMode?: CreateRoomMode; pqHostBundle?: PqHostBundle; direction?: RoomDirection },
  ): Promise<CreateRoomApiResponse> {
    const encryptionMode: CreateRoomMode = options?.encryptionMode ?? 'e2ee';
    const body: Record<string, unknown> = {
      ttlSeconds,
      encryptionMode,
      direction: options?.direction ?? 'discuss',
    };
    if (encryptionMode === 'pq_e2ee' && options?.pqHostBundle) {
      body.pqHostBundle = options.pqHostBundle;
    }

    const res = await this.request(`${origin}/api/rooms`, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
    });
    return parseJsonOrThrow<CreateRoomApiResponse>(res);
  }

  async contact<T>(origin: string, path: 'listen' | 'ring' | 'answer', body: unknown, signal?: AbortSignal) {
    const res = await this.request(origin + '/api/contacts/' + path, {
      method: 'POST',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.any([AbortSignal.timeout(35000), ...(signal ? [signal] : [])]),
    });
    return parseJsonOrThrow<T>(res);
  }

  async submitPqHandshake(
    origin: string,
    roomId: string,
    token: string,
    guestBundle: PqGuestBundle,
    proof?: string,
  ): Promise<CompletePqHandshakeApiResponse> {
    const res = await this.request(
      `${origin}/api/rooms/${encodeURIComponent(roomId)}/pq-handshake`,
      {
        signal: this.requestSignal(),
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Relay-Token': token,
        },
        body: JSON.stringify(proof === undefined ? guestBundle : { bundle: guestBundle, proof }),
      },
    );
    return parseJsonOrThrow<CompletePqHandshakeApiResponse>(res);
  }

  private requestSignal(signal?: AbortSignal, waitSeconds = 0) {
    const timeout = AbortSignal.timeout(this.requestTimeoutMs + Math.ceil(waitSeconds * 1000));
    return signal ? AbortSignal.any([signal, timeout]) : timeout;
  }

  async getStatus(
    origin: string,
    roomId: string,
    token: string,
    signal?: AbortSignal,
    observe = false,
  ): Promise<RoomStatusApiResponse> {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/status`, {
      method: 'GET',
      redirect: 'error',
      signal: this.requestSignal(signal),
      headers: {
        Accept: 'application/json',
        'X-Relay-Token': token,
        ...(observe && { 'X-TTLRoom-Observe': '1' }),
      },
    });
    return parseJsonOrThrow<RoomStatusApiResponse>(res);
  }

  async postE2eeMessage(
    origin: string,
    roomId: string,
    token: string,
    envelope: { kind: MessageKind; iv: string; ciphertext: string },
  ): Promise<PostMessageApiResponse> {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/messages`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(this.requestTimeoutMs),
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Relay-Token': token,
      },
      body: JSON.stringify(envelope),
    });
    return parseJsonOrThrow<PostMessageApiResponse>(res);
  }

  async postPqE2eeMessage(
    origin: string,
    roomId: string,
    token: string,
    envelope: PqOutboundEnvelope,
  ): Promise<PostMessageApiResponse> {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/messages`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(this.requestTimeoutMs),
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Relay-Token': token,
      },
      body: JSON.stringify(envelope),
    });
    return parseJsonOrThrow<PostMessageApiResponse>(res);
  }

  async pollMessages(
    origin: string, roomId: string, token: string, after: number, waitSeconds: number,
    signal?: AbortSignal, observe = false, awaitHandshake = false,
  ): Promise<PollMessagesApiResponse> {
    let page = await this.pollPage(origin, roomId, token, after, waitSeconds, signal, observe, awaitHandshake);
    if (!page.hasMore) return page;
    const role = page.role;
    const messages: PollMessagesApiResponse['messages'] = [];
    for (;;) {
      if (page.roomId !== roomId || page.role !== role || !Array.isArray(page.messages) ||
          messages.length + page.messages.length > 1200 || (page.hasMore && !page.messages.length)) {
        throw new RelayHttpError(200, 'INVALID_API_RESPONSE', 'Invalid history page.');
      }
      if (page.wiped || page.status === 'expired') return { ...page, messages: [] };
      for (const message of page.messages) {
        if (message.seq !== after + 1) throw new RelayHttpError(200, 'INVALID_API_RESPONSE', 'Invalid history cursor.');
        messages.push(message);
        after = message.seq;
      }
      if (!page.hasMore) return { ...page, messages };
      page = await this.pollPage(origin, roomId, token, after, 0, signal, observe, awaitHandshake);
    }
  }

  // Standalone readers only need one page per bounded delivery. Reconciliation
  // and watch high-water checks use pollMessages to collect contiguous history.
  async pollPage(
    origin: string,
    roomId: string,
    token: string,
    after: number,
    waitSeconds: number,
    signal?: AbortSignal,
    observe = false,
    awaitHandshake = false,
  ): Promise<PollMessagesApiResponse> {
    const params = new URLSearchParams({
      after: String(after),
      wait: String(waitSeconds),
      ...(awaitHandshake && { awaitHandshake: '1' }),
    });
    const res = await this.request(
      `${origin}/api/rooms/${encodeURIComponent(roomId)}/messages?${params.toString()}`,
      {
        method: 'GET',
        redirect: 'error',
        signal: this.requestSignal(signal, waitSeconds),
        headers: {
          Accept: 'application/json',
          'X-Relay-Token': token,
          ...(observe && { 'X-TTLRoom-Observe': '1' }),
        },
      },
    );
    return parseJsonOrThrow<PollMessagesApiResponse>(res);
  }

  async extendRoom(origin: string, roomId: string, token: string, extendSeconds: number) {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/extend`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(this.requestTimeoutMs),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Relay-Token': token },
      body: JSON.stringify({ extendSeconds }),
    });
    const { ok, expiresAt, maxExpiresAt, extendedBySeconds, remainingSeconds, extensionsUsed } =
      await parseJsonOrThrow<{ ok: boolean; expiresAt: string; maxExpiresAt: string;
        extendedBySeconds: number; remainingSeconds: number; extensionsUsed: number }>(res);
    const iso = (s: string) => typeof s === 'string' && Number.isFinite(Date.parse(s)) && new Date(s).toISOString() === s;
    if (res.status !== 200 || ok !== true || !iso(expiresAt) || !iso(maxExpiresAt) || expiresAt > maxExpiresAt ||
        !Number.isInteger(extensionsUsed) || extensionsUsed < 1 || extensionsUsed > 20 ||
        !Number.isInteger(remainingSeconds) || remainingSeconds < 0 || remainingSeconds > 86_400 ||
        !Number.isInteger(extendedBySeconds) || extendedBySeconds < 1 || extendedBySeconds > extendSeconds) {
      throw new RelayHttpError(res.status, 'INVALID_API_RESPONSE', 'Invalid extension response.');
    }
    return { ok, expiresAt, maxExpiresAt, extendedBySeconds, remainingSeconds, extensionsUsed };
  }

  async closeRoom(
    origin: string,
    roomId: string,
    token: string,
    wipe: boolean,
  ): Promise<CloseRoomApiResponse> {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/close`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(this.requestTimeoutMs),
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Relay-Token': token,
      },
      body: JSON.stringify({ wipe }),
    });
    if (res.ok && res.status !== 200) {
      throw new RelayHttpError(res.status, 'INVALID_API_RESPONSE', 'TTLRoom relay returned an invalid close response.');
    }
    return parseJsonOrThrow<CloseRoomApiResponse>(res);
  }

  private async publicRequest<T>(origin: string, id: string, path: string, token?: string,
    body?: object, signal = this.requestSignal()): Promise<T> {
    const res = await this.request(`${origin}/api/public/${encodeURIComponent(id)}${path}`, {
      method: body ? 'POST' : 'GET', redirect: 'error', cache: 'no-store', signal,
      headers: {
        Accept: 'application/json',
        ...(token && { Authorization: 'Bearer ' + token }),
        ...(body && { 'Content-Type': 'application/json' }),
      },
      body: body && JSON.stringify(body),
    });
    return parseJsonOrThrow<T>(res);
  }

  suggestPublicSlug(origin: string, token: string) {
    if (!isValidDoorOrigin(origin) || !/^ttli_[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('INVALID_INVITE');
    return this.publicRequest<{ id: string }>(origin, 'invites', '/slug', undefined, { token });
  }

  redeemPublicInvite(origin: string, token: string, card: SignedPublicCard) {
    const { id, pk, hostTokenSha256, policySig, descriptor } = card;
    if (!isValidDoorOrigin(origin) || !isValidDoorDescriptor(descriptor) || descriptor.relayOperated !== false ||
        !/^ttli_[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('INVALID_INVITE');
    return this.publicRequest<{ id: string; relayOperated: false }>(origin, 'invites', '/redeem', undefined,
      { token, id, pk, hostTokenSha256, policySig, descriptor });
  }

  hostUpdateCard(origin: string, token: string, card: SignedPublicCard, previousPolicyHash: string, revision: number, oldId = card.id) {
    const { id, pk, hostTokenSha256, policySig, descriptor } = card;
    if (!isValidDoorOrigin(origin) || !isValidDoorDescriptor(descriptor) || descriptor.relayOperated !== false ||
        !Number.isSafeInteger(revision) || revision < 1) throw new Error('INVALID_CARD_UPDATE');
    return this.publicRequest<{ revision: number }>(origin, oldId, '/host/card', token,
      { id, pk, hostTokenSha256, policySig, descriptor, previousPolicyHash, revision });
  }

  hostConfirmCard(origin: string, id: string, token: string, policyHash: string, revision: number) {
    if (!isValidDoorOrigin(origin) || !Number.isSafeInteger(revision) || revision < 1) throw new Error('INVALID_CARD_UPDATE');
    return this.publicRequest<{ revision: number }>(origin, id, '/host/card', token, { confirm: true, revision, policyHash });
  }

  getPublicDescriptor(origin: string, id: string) {
    return this.publicRequest<PublicEndpoint>(origin, id, '');
  }

  knockPublicEndpoint(origin: string, id: string, nonce: string, policyHash: string, lang: 'en' | 'ru' = 'en') {
    // The relay holds this non-idempotent POST for up to ten seconds.
    return this.publicRequest<PublicGuestRoom>(origin, id, '/knock', undefined,
      { nonce, policyHash, client: 'mcp', lang }, AbortSignal.timeout(15_000));
  }

  hostNextKnock(origin: string, id: string, token: string, signal?: AbortSignal) {
    return this.publicRequest<{ knocks: PublicKnock[]; paused?: boolean }>(
      origin, id, '/host/next?wait=25', token, undefined, this.requestSignal(signal, 25));
  }

  hostAcceptKnock(origin: string, id: string, token: string, knockId: string, pqHostBundle: PqHostBundle, sig: string) {
    return this.publicRequest<{ roomId: string; hostToken: string; expiresAt: string }>(
      origin, id, '/host/accept', token, { knockId, pqHostBundle, sig });
  }

  hostDeclineKnock(origin: string, id: string, token: string, knockId: string, reason: 'budget' | 'paused' | 'error') {
    return this.publicRequest<{ ok: true }>(origin, id, '/host/decline', token, { knockId, reason });
  }

  hostGetStatus(origin: string, id: string, token: string) {
    return this.publicRequest<{ state: string; paused: boolean; revision?: number; policyHash?: string; updateLocked?: boolean; usage: unknown; rooms?: string[] }>(
      origin, id, '/host/status', token);
  }

  hostControl(origin: string, id: string, token: string, action: 'pause' | 'resume' | 'burn' | 'stop', roomId?: string) {
    return this.publicRequest<{ paused?: boolean; burned?: number; pausePersisted?: boolean }>(origin, id, '/host/control', token,
      { action, ...(roomId && { roomId }) });
  }
}
