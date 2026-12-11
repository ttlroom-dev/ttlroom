import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  decryptPayload as webDecryptPayload,
  encryptPayload as webEncryptPayload,
} from '../../../apps/agentrelay-web/src/crypto';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  decryptE2eePayload,
  encryptE2eePayload,
  generateRoomKeyBytes,
  zeroBuffer,
} from '../src/crypto';

describe('ttlroom-mcp E2EE crypto wire compatibility', () => {
  const roomId = 'rm_AbCdEfGh1234567890xy';

  it('encrypts in ttlroom-mcp and cross-decrypts via apps/agentrelay-web crypto.ts', async () => {
    const keyBytes = generateRoomKeyBytes();
    const keyB64u = bytesToBase64Url(keyBytes);
    expect(keyBytes.byteLength).toBe(32);
    expect(keyB64u).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const payload = {
      text: 'Привет! Confirming webhook schema v2 — zero secrets here.',
      agent: 'claude-code',
      ts: '2026-12-09T21:00:00.000Z',
    };

    const envelope = encryptE2eePayload(keyBytes, {
      roomId,
      role: 'host',
      kind: 'msg',
      payload,
    });

    // Wire format checks: unpadded base64url, 12B IV, >=16B ciphertext+tag
    expect(envelope.iv).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(envelope.ciphertext).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(base64UrlToBytes(envelope.iv).byteLength).toBe(12);
    expect(base64UrlToBytes(envelope.ciphertext).byteLength).toBeGreaterThanOrEqual(16);

    // Cross-decrypt using the exact browser WebCrypto implementation
    const browserDecrypted = await webDecryptPayload(keyB64u, {
      roomId,
      role: 'host',
      kind: 'msg',
      iv: envelope.iv,
      ciphertext: envelope.ciphertext,
    });
    expect(browserDecrypted).toEqual(payload);

    // Round-trip via MCP decrypt as well
    const mcpDecrypted = decryptE2eePayload(keyBytes, {
      roomId,
      role: 'host',
      kind: 'msg',
      iv: envelope.iv,
      ciphertext: envelope.ciphertext,
    });
    expect(mcpDecrypted).toEqual(payload);
  });

  it('encrypts in apps/agentrelay-web crypto.ts and cross-decrypts in ttlroom-mcp', async () => {
    const keyBytes = generateRoomKeyBytes();
    const keyB64u = bytesToBase64Url(keyBytes);
    const payload = {
      text: 'Final handoff summary from browser/web peer.',
      agent: 'codex-peer',
      ts: 1796839200000,
    };

    const webEnvelope = await webEncryptPayload(keyB64u, {
      roomId,
      role: 'guest',
      kind: 'done',
      payload,
    });

    const mcpDecrypted = decryptE2eePayload(keyBytes, {
      roomId,
      role: 'guest',
      kind: 'done',
      iv: webEnvelope.iv,
      ciphertext: webEnvelope.ciphertext,
    });
    expect(mcpDecrypted).toEqual(payload);
  });

  it('rejects tampered AAD (roomId, role, kind), wrong key, and tampered ciphertext', () => {
    const keyBytes = generateRoomKeyBytes();
    const otherKey = generateRoomKeyBytes();

    const envelope = encryptE2eePayload(keyBytes, {
      roomId,
      role: 'host',
      kind: 'msg',
      payload: { text: 'integrity check' },
    });

    // Wrong key
    expect(() =>
      decryptE2eePayload(otherKey, {
        roomId,
        role: 'host',
        kind: 'msg',
        ...envelope,
      }),
    ).toThrow(/AES-256-GCM decryption failed/);

    // Tampered role AAD
    expect(() =>
      decryptE2eePayload(keyBytes, {
        roomId,
        role: 'guest',
        kind: 'msg',
        ...envelope,
      }),
    ).toThrow(/AES-256-GCM decryption failed/);

    // Tampered kind AAD
    expect(() =>
      decryptE2eePayload(keyBytes, {
        roomId,
        role: 'host',
        kind: 'done',
        ...envelope,
      }),
    ).toThrow(/AES-256-GCM decryption failed/);

    // Tampered roomId AAD
    expect(() =>
      decryptE2eePayload(keyBytes, {
        roomId: 'rm_DifferentRoomId123456',
        role: 'host',
        kind: 'msg',
        ...envelope,
      }),
    ).toThrow(/AES-256-GCM decryption failed/);

    // Tampered ciphertext bit flip
    const rawCt = Buffer.from(base64UrlToBytes(envelope.ciphertext));
    rawCt[0] = (rawCt[0] ?? 0) ^ 0x01;
    expect(() =>
      decryptE2eePayload(keyBytes, {
        roomId,
        role: 'host',
        kind: 'msg',
        iv: envelope.iv,
        ciphertext: bytesToBase64Url(rawCt),
      }),
    ).toThrow(/AES-256-GCM decryption failed/);
  });

  it('rejects padded or non-canonical base64url and zeroes buffers in place', () => {
    expect(() => base64UrlToBytes('YWJj=')).toThrow();
    expect(() => base64UrlToBytes('YW+j')).toThrow();
    // 1 byte encoded with non-zero unused trailing bits ('AB' vs canonical 'AA')
    expect(() => base64UrlToBytes('AB')).toThrow(/Non-canonical/);

    const buf = crypto.randomBytes(32);
    expect(buf.some((b) => b !== 0)).toBe(true);
    zeroBuffer(buf);
    expect(buf.every((b) => b === 0)).toBe(true);
  });
});
