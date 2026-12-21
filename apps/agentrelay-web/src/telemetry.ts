import { resolveSameOriginEndpoint } from './api';
import { ALLOWED_TTL_SECONDS } from './types';

export const ALLOWED_TELEMETRY_EVENTS = Object.freeze([
  'landing_view',
  'guide_opened',
  'join_link_submitted',
  'host_prompt_copied',
  'guest_link_copied',
  'guest_prompt_copied',
  'guest_reload_recovery_shown',
  'guest_reload_recovery_resolved',
  'md_exported',
  'burn_armed',
  'burn_confirmed',
  'theme_toggled',
  'lang_switched',
  'client_exception',
  'sse_reconnect_failed',
  'crypto_decrypt_error',
] as const);

export type TelemetryEvent = (typeof ALLOWED_TELEMETRY_EVENTS)[number];

const ALLOWED_EVENT_SET: ReadonlySet<string> = new Set(ALLOWED_TELEMETRY_EVENTS);

/**
 * Strict closed enum of client error codes aligned with Wave 17A API telemetry schema.
 * No free-form `error`, `kind`, or `message` strings are ever extracted or transmitted.
 */
export const ALLOWED_CLIENT_ERROR_CODES = Object.freeze([
  'window_error',
  'unhandled_rejection',
  'sse_reconnect_failed',
  'sse_stream_error',
  'crypto_decrypt_error',
  'crypto_key_invalid',
  'clipboard_error',
  'storage_error',
  'network_error',
  'api_error',
  'invalid_invite',
  'unknown_client_error',
] as const);

export type ClientErrorCode = (typeof ALLOWED_CLIENT_ERROR_CODES)[number];

const ALLOWED_ENUM_PROPS: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  errorCode: new Set<string>(ALLOWED_CLIENT_ERROR_CODES),
  surface: new Set<string>([
    'landing',
    'host',
    'guest',
    'spectator',
    'guide',
    'feedback',
    'recovery',
  ]),
  transport: new Set<string>(['connecting', 'sse', 'polling', 'closed', 'error']),
  mode: new Set<string>(['e2ee', 'pq_e2ee', 'tls_ephemeral']),
  lang: new Set<string>(['en', 'ru']),
  theme: new Set<string>(['light', 'dark']),
  viewport: new Set<string>(['mobile', 'desktop']),
  role: new Set<string>(['host', 'guest', 'spectator', 'host_watch']),
  direction: new Set<string>(['ask', 'answer', 'discuss']),
  tab: new Set<string>(['host', 'guest']),
  outcome: new Set<string>(['accepted', 'invalid', 'foreign_origin', 'wrong_role', 'reimported', 'dismissed']),
  reason: new Set<string>(['reload', 'bare_path']),
  source: new Set<string>(['cta', 'auto']),
  view: new Set<string>(['host', 'guest']),
});

const ALLOWED_BOOLEAN_PROPS: ReadonlySet<string> = new Set(['enabled']);
const ALLOWED_NUMBER_PROPS: Readonly<Record<string, ReadonlySet<number>>> = Object.freeze({
  ttlSeconds: new Set<number>(ALLOWED_TTL_SECONDS),
});

export type TelemetryPropValue = string | number | boolean;
export type TelemetryProps = Record<string, TelemetryPropValue | null | undefined>;

const TELEMETRY_ENDPOINT = '/api/telemetry';
const DEFAULT_MAX_STRING_LEN = 160;
const MAX_PROPS_PER_EVENT = 10;
const MAX_EXCEPTIONS_PER_SESSION = 10;
const EXCEPTION_DEDUPE_WINDOW_MS = 5_000;

/**
 * Defense-in-depth string scrubber for literal string inputs.
 * Never coerces or reads properties off non-string objects (eliminating getter/Proxy traps).
 * Note: telemetry beacons themselves emit strictly closed enums via `sanitizeTelemetryProps`.
 */
export function scrubTelemetryString(raw: unknown, maxLen = DEFAULT_MAX_STRING_LEN): string {
  if (typeof raw !== 'string') {
    return '';
  }

  let s = raw;
  // Collapse control characters and newlines to single spaces.
  s = s.replace(/[\u0000-\u001f\u007f]+/g, ' ');

  // 1. Strip Bearer / Basic credentials (case-insensitive)
  s = s.replace(/\b(Bearer|Basic)\s+[^\s,;'"`<>)}\]]+/gi, '$1 [token]');

  // 2. Strip full URLs (includes origin, path, query, and fragment)
  s = s.replace(/\b(?:https?|wss?):\/\/[^\s"'`<>)}\]]+/gi, '[url]');

  // 3. Strip any #fragment
  s = s.replace(/#[^\s"'`<>)}\]]*/g, '');

  // 4. Strip any ?query string
  s = s.replace(/\?[^\s#"'`<>)}\]]*/g, '');

  // 5. Strip room IDs (rm_...) and relative /r/... invite paths
  s = s.replace(/rm_[A-Za-z0-9_-]+/g, '[room]');
  s = s.replace(/\/r\/[^\s"'`<>)}\]]+/g, '/r/[room]');

  // 6. Strip JWT-like dot-delimited tokens
  s = s.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/g, '[token]');

  // 7. Strip any >=24-char token-like strings (base64url, base64, hex, opaque tokens)
  s = s.replace(/[A-Za-z0-9+/_-]{24,}={0,2}/g, '[token]');

  // 8. Normalize whitespace and bound length
  s = s.replace(/\s+/g, ' ').trim();
  if (maxLen > 0 && s.length > maxLen) {
    s = s.slice(0, maxLen).trimEnd();
  }
  return s;
}

/**
 * Safe-by-construction telemetry property filter.
 * Accepts ONLY closed enum keys and closed enum values (`errorCode`, `surface`,
 * `transport`, `mode`, `lang`, `theme`, `viewport`, `role`, `direction`, `ttlSeconds`,
 * `enabled`, `tab`, `outcome`, `reason`, `source`, `view`).
 * All free-form keys (`error`, `kind`, `message`, `code`, `status`, secrets, room IDs)
 * and unknown values are silently dropped.
 */
export function sanitizeTelemetryProps(
  props?: TelemetryProps,
): Record<string, TelemetryPropValue> {
  const clean: Record<string, TelemetryPropValue> = {};
  if (!props || typeof props !== 'object') {
    return clean;
  }

  let entries: Array<[string, unknown]>;
  try {
    entries = Object.entries(props);
  } catch {
    return clean;
  }

  let count = 0;
  for (const [key, val] of entries) {
    if (count >= MAX_PROPS_PER_EVENT) {
      break;
    }
    if (val === undefined || val === null) {
      continue;
    }

    if (ALLOWED_BOOLEAN_PROPS.has(key)) {
      if (typeof val === 'boolean') {
        clean[key] = val;
        count += 1;
      }
      continue;
    }

    const allowedNumbers = ALLOWED_NUMBER_PROPS[key];
    if (allowedNumbers) {
      if (typeof val === 'number' && Number.isFinite(val) && allowedNumbers.has(val)) {
        clean[key] = val;
        count += 1;
      }
      continue;
    }

    const allowedValues = ALLOWED_ENUM_PROPS[key];
    if (allowedValues && typeof val === 'string' && allowedValues.has(val)) {
      clean[key] = val;
      count += 1;
    }
  }

  return clean;
}

/**
 * Best-effort strict same-origin telemetry beacon.
 * Enforces relative `/api/telemetry` resolved to `window.location.origin`,
 * omits credentials, forbids redirects (`redirect: 'error'`), drains response
 * bodies so Playwright `networkidle` never hangs, and swallows all errors silently.
 */
export function sendTelemetry(event: TelemetryEvent, props?: TelemetryProps): void {
  if (typeof event !== 'string' || !ALLOWED_EVENT_SET.has(event)) {
    return;
  }
  if (typeof fetch !== 'function') {
    return;
  }

  const url = resolveSameOriginEndpoint(TELEMETRY_ENDPOINT);
  if (!url) {
    return;
  }

  const cleanProps = sanitizeTelemetryProps(props);
  const body = JSON.stringify({ event, props: cleanProps });

  try {
    const req = fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      keepalive: true,
      credentials: 'omit',
      redirect: 'error',
    });
    void Promise.resolve(req)
      .then((res) => {
        if (!res || res.bodyUsed) {
          return;
        }
        if (typeof res.text === 'function') {
          return Promise.resolve(res.text()).catch(() => {
            // Best-effort beacon: silently swallow response body read failures.
          });
        }
        if (res.body && typeof res.body.cancel === 'function') {
          return Promise.resolve(res.body.cancel()).catch(() => {
            // Best-effort beacon: silently swallow stream cancellation failures.
          });
        }
        return undefined;
      })
      .catch(() => {
        // Best-effort beacon: silently swallow network/offline/abort failures.
      });
  } catch {
    // Best-effort beacon: never throw synchronously into UI flows.
  }
}

/**
 * Installs global `error` and `unhandledrejection` listeners that emit strictly
 * closed `errorCode` enums (`window_error` / `unhandled_rejection`).
 * NEVER inspects properties (`.message`, `.stack`, `.reason`, `String(...)`) on
 * untrusted event/rejection objects — eliminating hostile getter/Proxy traps and
 * preventing any raw client string or secret leak.
 */
export function installTelemetryErrorListeners(): () => void {
  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
    return () => {};
  }

  let sentCount = 0;
  let lastCode: ClientErrorCode | '' = '';
  let lastSentAt = 0;

  const emitException = (errorCode: 'window_error' | 'unhandled_rejection') => {
    try {
      if (sentCount >= MAX_EXCEPTIONS_PER_SESSION) {
        return;
      }
      const now = Date.now();
      if (errorCode === lastCode && now - lastSentAt < EXCEPTION_DEDUPE_WINDOW_MS) {
        return;
      }
      sentCount += 1;
      lastCode = errorCode;
      lastSentAt = now;
      sendTelemetry('client_exception', { errorCode });
    } catch {
      // Never throw from global error listeners.
    }
  };

  const onError = () => {
    emitException('window_error');
  };

  const onUnhandledRejection = () => {
    emitException('unhandled_rejection');
  };

  window.addEventListener('error', onError);
  window.addEventListener('unhandledrejection', onUnhandledRejection);

  return () => {
    window.removeEventListener('error', onError);
    window.removeEventListener('unhandledrejection', onUnhandledRejection);
  };
}
