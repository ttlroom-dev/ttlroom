import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { parseGuestInviteFragment } from '../../../apps/agentrelay-web/src/prompts';

declare global {
  interface ImportMeta {
    readonly env?: Record<string, string | undefined>;
  }
}
import { bytesToBase64Url, generateRoomKeyBytes } from '../src/crypto';
import {
  buildGuestInviteUrl,
  buildPqGuestInviteUrl,
  buildPqWatchUrl,
  buildWatchUrl,
  parseInviteUrl,
  resolveOriginPolicy,
} from '../src/origin';

describe('ttlroom-mcp origin allowlist & URL hygiene', () => {
  const roomId = 'rm_OriginTest1234567890ab';
  const token = bytesToBase64Url(crypto.randomBytes(32));
  const key = bytesToBase64Url(generateRoomKeyBytes());

  it('permits only https://ttlroom.dev by default and rejects loopback & foreign origins', () => {
    const policy = resolveOriginPolicy({});
    expect(policy.configuredOrigin).toBe('https://ttlroom.dev');
    expect(Array.from(policy.allowedOrigins)).toEqual(['https://ttlroom.dev']);

    // Valid production guest & host URLs
    const prodGuest = buildGuestInviteUrl('https://ttlroom.dev', roomId, token, key);
    const parsedGuest = parseInviteUrl(prodGuest, policy.allowedOrigins);
    expect(parsedGuest.ok).toBe(true);
    if (parsedGuest.ok && parsedGuest.mode === 'e2ee') {
      expect(parsedGuest.role).toBe('guest');
      expect(parsedGuest.roomId).toBe(roomId);
      expect(parsedGuest.origin).toBe('https://ttlroom.dev');
      expect(parsedGuest.keyBytes.byteLength).toBe(32);
    }

    // Verify guestInviteUrl also parses cleanly in apps/agentrelay-web!
    const parsedUrlObj = new URL(prodGuest);
    const webInvite = parseGuestInviteFragment(parsedUrlObj.pathname, parsedUrlObj.hash);
    expect(webInvite).not.toBeNull();
    expect(webInvite?.roomId).toBe(roomId);
    expect(webInvite?.guestToken).toBe(token);
    expect(webInvite?.key).toBe(key);

    const prodWatch = buildWatchUrl('https://ttlroom.dev', roomId, token, key);
    const parsedHost = parseInviteUrl(prodWatch, policy.allowedOrigins);
    expect(parsedHost.ok).toBe(true);
    if (parsedHost.ok) {
      expect(parsedHost.role).toBe('host');
      expect(parsedHost.token).toBe(token);
    }

    // Reject foreign origin
    const evil = parseInviteUrl(
      `https://evil.example/r/${roomId}#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(evil.ok).toBe(false);
    if (!evil.ok) expect(evil.code).toBe('UNTRUSTED_ORIGIN');

    // Reject non-HTTPS remote origin
    const httpRemote = parseInviteUrl(
      `http://ttlroom.dev/r/${roomId}#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(httpRemote.ok).toBe(false);
    if (!httpRemote.ok) expect(httpRemote.code).toBe('UNTRUSTED_ORIGIN');

    // Reject loopback when TTLROOM_API_URL is NOT explicitly configured
    const unconfiguredLoopback = parseInviteUrl(
      `http://127.0.0.1:8789/r/${roomId}#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(unconfiguredLoopback.ok).toBe(false);
    if (!unconfiguredLoopback.ok) expect(unconfiguredLoopback.code).toBe('UNTRUSTED_ORIGIN');
  });

  it('rejects embedded credentials, non-http(s) protocols, query params, and malformed fragments', () => {
    const policy = resolveOriginPolicy({});

    const withCreds = parseInviteUrl(
      `https://${'user:pass'}@ttlroom.dev/r/${roomId}#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(withCreds.ok).toBe(false);
    if (!withCreds.ok) expect(withCreds.code).toBe('EMBEDDED_CREDENTIALS_FORBIDDEN');

    const badProto = parseInviteUrl(
      `javascript:alert(1)//ttlroom.dev/r/${roomId}#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(badProto.ok).toBe(false);
    if (!badProto.ok) expect(badProto.code).toBe('INVALID_PROTOCOL');

    const withQuery = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}?token=leak#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(withQuery.ok).toBe(false);
    if (!withQuery.ok) expect(withQuery.code).toBe('QUERY_FORBIDDEN');

    const missingFrag = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}`,
      policy.allowedOrigins,
    );
    expect(missingFrag.ok).toBe(false);
    if (!missingFrag.ok) expect(missingFrag.code).toBe('MISSING_FRAGMENT');

    const missingKey = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#g=${token}`,
      policy.allowedOrigins,
    );
    expect(missingKey.ok).toBe(false);
    if (!missingKey.ok) expect(missingKey.code).toBe('INVALID_FRAGMENT');

    const badRoom = parseInviteUrl(
      `https://ttlroom.dev/r/not-a-room#g=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(badRoom.ok).toBe(false);
    if (!badRoom.ok) expect(badRoom.code).toBe('INVALID_ROOM_ID');

    const ambiguousRoles = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#g=${token}&h=${token}&k=${key}`,
      policy.allowedOrigins,
    );
    expect(ambiguousRoles.ok).toBe(false);
    if (!ambiguousRoles.ok) expect(ambiguousRoles.code).toBe('INVALID_FRAGMENT');

    const nonE2ee = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#g=${token}&k=${key}&m=tls_ephemeral`,
      policy.allowedOrigins,
    );
    expect(nonE2ee.ok).toBe(false);
    if (!nonE2ee.ok) expect(nonE2ee.code).toBe('UNSUPPORTED_ENCRYPTION_MODE');
  });

  it('accepts exact configured loopback TTLROOM_API_URL and rejects non-loopback overrides', () => {
    const loopbackPolicy = resolveOriginPolicy({ TTLROOM_API_URL: 'http://127.0.0.1:8789' });
    expect(loopbackPolicy.configuredOrigin).toBe('http://127.0.0.1:8789');

    const matching = parseInviteUrl(
      `http://127.0.0.1:8789/r/${roomId}#g=${token}&k=${key}`,
      loopbackPolicy.allowedOrigins,
    );
    expect(matching.ok).toBe(true);

    // Different loopback port must still be rejected
    const wrongPort = parseInviteUrl(
      `http://127.0.0.1:9999/r/${roomId}#g=${token}&k=${key}`,
      loopbackPolicy.allowedOrigins,
    );
    expect(wrongPort.ok).toBe(false);
    if (!wrongPort.ok) expect(wrongPort.code).toBe('UNTRUSTED_ORIGIN');

    // Localhost variant also works when explicitly configured
    const localhostPolicy = resolveOriginPolicy({ TTLROOM_API_URL: 'http://localhost:8789' });
    expect(localhostPolicy.configuredOrigin).toBe('http://localhost:8789');

    // Foreign / insecure TTLROOM_API_URL values must throw
    expect(() => resolveOriginPolicy({ TTLROOM_API_URL: 'https://evil.example' })).toThrow(
      /UNTRUSTED_ORIGIN/,
    );
    expect(() => resolveOriginPolicy({ TTLROOM_API_URL: 'http://ttlroom.dev' })).toThrow(
      /UNTRUSTED_ORIGIN/,
    );
    expect(() => resolveOriginPolicy({ TTLROOM_API_URL: 'http://192.168.1.50:8789' })).toThrow(
      /UNTRUSTED_ORIGIN/,
    );
    expect(() =>
      resolveOriginPolicy({ TTLROOM_API_URL: `https://${'user:pass'}@ttlroom.dev` }),
    ).toThrow(/UNTRUSTED_ORIGIN/);
  });

  it('checks Classic prompt keys when the link contains a checksum', () => {
    const policy = resolveOriginPolicy({});
    const knownKey = bytesToBase64Url(Uint8Array.from({ length: 32 }, (_, i) => i));
    const link = buildWatchUrl('https://ttlroom.dev', roomId, token, knownKey);
    // CRC-16/IBM-3740 of the canonical encoding of bytes 0 through 31.
    expect(parseInviteUrl(link + '&kc=873b', policy.allowedOrigins)).toMatchObject({ ok: true, role: 'host' });
    for (const checksum of ['', '0000', '873b&kc=873b']) {
      expect(parseInviteUrl(link + '&kc=' + checksum, policy.allowedOrigins)).toMatchObject({
        ok: false, code: 'INVITE_KEY_CHECK_FAILED',
      });
    }
  });

  it('builds and parses keyless PQ Tier B (#g=&p=) invite URLs and rejects invalid PQ fragments', () => {
    const policy = resolveOriginPolicy({});
    const hostPin = bytesToBase64Url(crypto.randomBytes(32));

    const pqInvite = buildPqGuestInviteUrl('https://ttlroom.dev', roomId, token, hostPin);
    expect(pqInvite).toBe(`https://ttlroom.dev/r/${roomId}#g=${token}&p=${hostPin}`);
    expect(pqInvite).not.toContain('k=');

    const pqWatch = buildPqWatchUrl('https://ttlroom.dev', roomId, token);
    expect(pqWatch).toBe(`https://ttlroom.dev/r/${roomId}#h=${token}`);
    expect(pqWatch).not.toContain('k=');
    expect(pqWatch).not.toContain('p=');

    const parsedPq = parseInviteUrl(pqInvite, policy.allowedOrigins);
    expect(parsedPq.ok).toBe(true);
    if (parsedPq.ok && parsedPq.mode === 'pq_e2ee') {
      expect(parsedPq.role).toBe('guest');
      expect(parsedPq.roomId).toBe(roomId);
      expect(parsedPq.token).toBe(token);
      expect(parsedPq.hostPinBytes.byteLength).toBe(32);
      expect(bytesToBase64Url(parsedPq.hostPinBytes)).toBe(hostPin);
    }

    // Cannot mix #k= and #p=
    const mixed = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#g=${token}&k=${key}&p=${hostPin}`,
      policy.allowedOrigins,
    );
    expect(mixed.ok).toBe(false);
    if (!mixed.ok) expect(mixed.code).toBe('INVALID_FRAGMENT');

    // Cannot use #h= with #p=
    const hostPinWithHostToken = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#h=${token}&p=${hostPin}`,
      policy.allowedOrigins,
    );
    expect(hostPinWithHostToken.ok).toBe(false);
    if (!hostPinWithHostToken.ok) expect(hostPinWithHostToken.code).toBe('INVALID_FRAGMENT');

    // Wrong host pin byte length
    const shortPin = parseInviteUrl(
      `https://ttlroom.dev/r/${roomId}#g=${token}&p=${bytesToBase64Url(crypto.randomBytes(16))}`,
      policy.allowedOrigins,
    );
    expect(shortPin.ok).toBe(false);
    if (!shortPin.ok) expect(shortPin.code).toBe('INVALID_FRAGMENT');
  });
});
