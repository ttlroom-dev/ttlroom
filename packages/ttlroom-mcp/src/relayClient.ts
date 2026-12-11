import type {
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

export type FetchLike = typeof fetch;
const RELAY_REQUEST_TIMEOUT_MS = 10_000;

export type SafeRelayErrorCode =
  | 'INVALID_REQUEST'
  | 'INVALID_MESSAGE'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'ROOM_CLOSED'
  | 'ROOM_EXPIRED'
  | 'PQ_HANDSHAKE_REQUIRED'
  | 'PQ_HANDSHAKE_ALREADY_ESTABLISHED'
  | 'RATCHET_REPLAY'
  | 'PAYLOAD_TOO_LARGE'
  | 'MESSAGE_BYTES_EXCEEDED'
  | 'ROOM_BYTES_EXCEEDED'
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
    message: 'TTLRoom relay rejected room authorization.',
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
    code: 'ROOM_CLOSED',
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
    message: 'TTLRoom relay RAM capacity reached; retry shortly.',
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
        message: 'TTLRoom relay rejected room authorization.',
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

  constructor(status: number, code: SafeRelayErrorCode, message: string) {
    super(message);
    this.name = 'RelayHttpError';
    this.status = status;
    this.code = code;
  }
}

interface ApiErrorShape {
  error?: {
    code?: unknown;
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
    throw new RelayHttpError(res.status, mapped.code, mapped.message);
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

  async submitPqHandshake(
    origin: string,
    roomId: string,
    token: string,
    guestBundle: PqGuestBundle,
  ): Promise<CompletePqHandshakeApiResponse> {
    const res = await this.request(
      `${origin}/api/rooms/${encodeURIComponent(roomId)}/pq-handshake`,
      {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-Relay-Token': token,
        },
        body: JSON.stringify(guestBundle),
      },
    );
    return parseJsonOrThrow<CompletePqHandshakeApiResponse>(res);
  }

  async getStatus(
    origin: string,
    roomId: string,
    token: string,
  ): Promise<RoomStatusApiResponse> {
    const res = await this.request(`${origin}/api/rooms/${encodeURIComponent(roomId)}/status`, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.requestTimeoutMs),
      headers: {
        Accept: 'application/json',
        'X-Relay-Token': token,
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
    origin: string,
    roomId: string,
    token: string,
    after: number,
    waitSeconds: number,
  ): Promise<PollMessagesApiResponse> {
    const params = new URLSearchParams({
      after: String(after),
      wait: String(waitSeconds),
    });
    const res = await this.request(
      `${origin}/api/rooms/${encodeURIComponent(roomId)}/messages?${params.toString()}`,
      {
        method: 'GET',
        redirect: 'error',
        ...(waitSeconds === 0 ? { signal: AbortSignal.timeout(this.requestTimeoutMs) } : {}),
        headers: {
          Accept: 'application/json',
          'X-Relay-Token': token,
        },
      },
    );
    return parseJsonOrThrow<PollMessagesApiResponse>(res);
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
}
