import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { bytesToBase64Url } from '../src/crypto';
import {
  buildPqAad,
  computeHostPin,
  computeTranscriptHash,
  decryptPqRatchetPayload,
  derivePqInitialChainKeys,
  encryptPqRatchetPayload,
  extractRawMlKem768PublicKey,
  extractRawX25519PublicKey,
  formatSasFingerprint,
  generatePqHostKeyMaterial,
  guestEncapsulateAndDerive,
  hostDecapsulateAndDerive,
  importRawMlKem768PublicKey,
  importRawX25519PublicKey,
  ML_KEM_768_SPKI_PREFIX,
  PQ_MAX_MESSAGE_BYTES,
  PQ_MAX_RATCHET_TURN_IDX,
  PQ_ML_KEM_768_CT_BYTES,
  PQ_ML_KEM_768_EK_BYTES,
  PQ_SUITE_ID,
  PQ_X25519_PUBLIC_KEY_BYTES,
  PqCryptoError,
  verifyHostBundlePin,
  X25519_SPKI_PREFIX,
  zeroEstablishedRatchet,
} from '../src/pqCrypto';

describe('ttlroom-pq-v1 native Node 24 ML-KEM-768 + X25519 & HKDF ratchet', () => {
  const roomId = 'rm_RatchetTest12345678901';
  const makeRatchet = () => derivePqInitialChainKeys({
    ssKem: Buffer.alloc(32, 1),
    ssX25519: Buffer.alloc(32, 2),
    transcriptHashBytes: Buffer.alloc(32, 3),
  });

  it('checks escaped JSON and UTF-8 bytes before consuming a turn, and accepts the exact byte boundary', () => {
    const ratchet = makeRatchet();
    const predecessor = ratchet.hostChainKey;
    const snapshot = Buffer.from(predecessor);
    const payload = { text: '', agentLabel: '', kind: 'msg' } as const;
    const remaining = PQ_MAX_MESSAGE_BYTES - 16 - Buffer.byteLength(JSON.stringify(payload));
    const text = '🙂'.repeat(Math.floor(remaining / 4)) + 'a'.repeat(remaining % 4);
    for (const oversized of [text + 'a', '\n'.repeat(Math.floor(remaining / 2) + 1)]) {
      expect(() => encryptPqRatchetPayload(ratchet, {
        roomId, senderRole: 'host', payload: { ...payload, text: oversized },
      })).toThrow(expect.objectContaining({ code: 'MESSAGE_BYTES_EXCEEDED' }));
      expect(ratchet.nextHostTurnIdx).toBe(0);
      expect(ratchet.hostChainKey).toBe(predecessor);
      expect(predecessor).toEqual(snapshot);
    }
    const envelope = encryptPqRatchetPayload(ratchet, {
      roomId, senderRole: 'host', payload: { ...payload, text },
    });
    expect(Buffer.from(envelope.ciphertext, 'base64url')).toHaveLength(PQ_MAX_MESSAGE_BYTES);
    expect(Buffer.byteLength(JSON.stringify(envelope))).toBeLessThanOrEqual(32_768);
    expect(envelope.ratchetTurnIdx).toBe(0);
    expect(predecessor.every((byte) => byte === 0)).toBe(true);
  });

  it.each(['msg', 'done'] as const)('encrypts exactly the wire JSON for %s', (kind) => {
    const sender = makeRatchet();
    const { key, aad } = hostTurnZeroCrypto(sender);
    const payload = { text: 'escaped\n🙂', agentLabel: 'host', kind };
    const envelope = encryptPqRatchetPayload(sender, { roomId, senderRole: 'host', payload });
    expect(envelope.kind).toBe(kind);
    const combined = Buffer.from(envelope.ciphertext, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64url'));
    decipher.setAAD(aad);
    decipher.setAuthTag(combined.subarray(-16));
    const plaintext = Buffer.concat([decipher.update(combined.subarray(0, -16)), decipher.final()]);
    expect(JSON.parse(plaintext.toString('utf8'))).toEqual(payload);
  });

  it.each(['msg', 'done'] as const)('rejects mismatched outer kind for an authenticated %s turn', (kind) => {
    const sender = makeRatchet();
    const receiver = makeRatchet();
    const chainKey = Buffer.from(receiver.hostChainKey);
    const payload = { text: 'test turn', agentLabel: '', kind };
    const envelope = encryptPqRatchetPayload(sender, {
      roomId, senderRole: 'host', payload,
    });
    const params = { roomId, senderRole: 'host', ...envelope } as const;
    const wrongKind = kind === 'msg' ? 'done' : 'msg';
    expect(() => decryptPqRatchetPayload(receiver, { ...params, kind: wrongKind }))
      .toThrow(expect.objectContaining({
        code: 'PQ_DECRYPT_FAILED',
        message: 'PQ envelope kind does not match authenticated payload kind',
      }));
    expect(receiver.nextHostTurnIdx).toBe(0);
    expect(receiver.hostChainKey).toEqual(chainKey);
    expect(decryptPqRatchetPayload(receiver, params)).toEqual(payload);
  });

  function hostTurnZeroCrypto(ratchet: ReturnType<typeof makeRatchet>) {
    const key = Buffer.from(crypto.hkdfSync(
      'sha256', Buffer.alloc(4), ratchet.hostChainKey, 'ttlroom-pq-v1:msg:host', 32,
    ));
    const aad = buildPqAad({
      roomId, senderRole: 'host', turnIdx: 0, transcriptHashB64Url: ratchet.transcriptHashB64Url,
    });
    return { key, aad };
  }

  it.each([
    { label: 'without kind and agentLabel', kind: 'msg', inner: { text: 'old format', agent: 'legacy', ts: 0 } },
    { label: 'with kind message', kind: 'msg', inner: { text: 'old format', agentLabel: '', kind: 'message' } },
    { label: 'with kind final', kind: 'done', inner: { text: 'old format', agentLabel: '', kind: 'final' } },
  ] as const)('rejects an authenticated legacy payload $label', ({ kind, inner }) => {
    const receiver = makeRatchet();
    const chainKey = Buffer.from(receiver.hostChainKey);
    const { key, aad } = hostTurnZeroCrypto(receiver);
    const iv = Buffer.alloc(12, 0x42);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(inner)), cipher.final(), cipher.getAuthTag(),
    ]).toString('base64url');
    expect(() => decryptPqRatchetPayload(receiver, {
      roomId, senderRole: 'host', kind, pqSuite: PQ_SUITE_ID,
      ratchetTurnIdx: 0, iv: iv.toString('base64url'), ciphertext,
    })).toThrow(expect.objectContaining({
      code: 'PQ_DECRYPT_FAILED',
      message: 'Decrypted PQ payload must contain exactly text, agentLabel, and kind ("msg" or "done")',
    }));
    expect(receiver.nextHostTurnIdx).toBe(0);
    expect(receiver.hostChainKey).toEqual(chainKey);
  });

  it('matches exact Node 24 SPKI DER prefixes and raw key lengths for ML-KEM-768 and X25519', () => {
    expect(ML_KEM_768_SPKI_PREFIX.toString('hex')).toBe(
      '308204b2300b0609608648016503040402038204a100',
    );
    expect(ML_KEM_768_SPKI_PREFIX.byteLength).toBe(22);
    expect(X25519_SPKI_PREFIX.toString('hex')).toBe('302a300506032b656e032100');
    expect(X25519_SPKI_PREFIX.byteLength).toBe(12);

    const kem = crypto.generateKeyPairSync('ml-kem-768');
    const rawKem = extractRawMlKem768PublicKey(kem.publicKey);
    expect(rawKem.byteLength).toBe(PQ_ML_KEM_768_EK_BYTES);
    const reimportedKem = importRawMlKem768PublicKey(rawKem);
    expect(reimportedKem.export({ type: 'spki', format: 'der' })).toEqual(
      kem.publicKey.export({ type: 'spki', format: 'der' }),
    );

    const x = crypto.generateKeyPairSync('x25519');
    const rawX = extractRawX25519PublicKey(x.publicKey);
    expect(rawX.byteLength).toBe(PQ_X25519_PUBLIC_KEY_BYTES);
    const reimportedX = importRawX25519PublicKey(rawX);
    expect(reimportedX.export({ type: 'spki', format: 'der' })).toEqual(
      x.publicKey.export({ type: 'spki', format: 'der' }),
    );
  });

  it('verifies #p= host public-key pin and fails closed with PQ_HOST_PIN_MISMATCH on tamper', () => {
    const hostMat = generatePqHostKeyMaterial();
    const expectedPin = computeHostPin(
      hostMat.pendingHostKeys.hostKemPk,
      hostMat.pendingHostKeys.hostX25519Pk,
    );
    expect(bytesToBase64Url(expectedPin)).toBe(hostMat.hostPinB64Url);

    const okRes = verifyHostBundlePin(hostMat.pqHostBundle, expectedPin);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.hostKemPk.byteLength).toBe(PQ_ML_KEM_768_EK_BYTES);
      expect(okRes.hostX25519Pk.byteLength).toBe(PQ_X25519_PUBLIC_KEY_BYTES);
    }

    // Flip 1 bit in expected pin -> PQ_HOST_PIN_MISMATCH
    const tamperedPin = Buffer.from(expectedPin);
    tamperedPin[0]! ^= 0x01;
    const mismatchRes = verifyHostBundlePin(hostMat.pqHostBundle, tamperedPin);
    expect(mismatchRes.ok).toBe(false);
    if (!mismatchRes.ok) {
      expect(mismatchRes.code).toBe('PQ_HOST_PIN_MISMATCH');
    }

    // Substituted host bundle from an attacker -> PQ_HOST_PIN_MISMATCH
    const attackerMat = generatePqHostKeyMaterial();
    const substitutedRes = verifyHostBundlePin(attackerMat.pqHostBundle, expectedPin);
    expect(substitutedRes.ok).toBe(false);
    if (!substitutedRes.ok) {
      expect(substitutedRes.code).toBe('PQ_HOST_PIN_MISMATCH');
    }
  });

  it('completes hybrid ML-KEM-768 + X25519 handshake with matching chain keys & SAS, and zeroes Host private keys immediately', () => {
    const roomId = 'rm_PqCryptoHandshake12345';
    const hostMat = generatePqHostKeyMaterial();
    const kemPrivRef = hostMat.pendingHostKeys.kemPrivateKeyDer;
    const x25519PrivRef = hostMat.pendingHostKeys.x25519PrivateKeyDer;
    expect(kemPrivRef.some((b) => b !== 0)).toBe(true);
    expect(x25519PrivRef.some((b) => b !== 0)).toBe(true);

    const guestOut = guestEncapsulateAndDerive({
      roomId,
      hostKemPk: hostMat.pendingHostKeys.hostKemPk,
      hostX25519Pk: hostMat.pendingHostKeys.hostX25519Pk,
    });
    expect(guestOut.pqGuestBundle.suite).toBe(PQ_SUITE_ID);
    expect(Buffer.from(guestOut.pqGuestBundle.kemCiphertextB64Url, 'base64url').byteLength).toBe(
      PQ_ML_KEM_768_CT_BYTES,
    );
    expect(guestOut.ratchet.sasFingerprint).toMatch(/^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/);

    const hostRatchet = hostDecapsulateAndDerive({
      roomId,
      pendingHostKeys: hostMat.pendingHostKeys,
      guestBundle: guestOut.pqGuestBundle,
    });

    // Host ephemeral private key buffers MUST be zeroed immediately on decapsulation!
    expect(kemPrivRef.every((b) => b === 0)).toBe(true);
    expect(x25519PrivRef.every((b) => b === 0)).toBe(true);
    expect(hostMat.pendingHostKeys.hostKemPk.every((b) => b === 0)).toBe(true);
    expect(hostMat.pendingHostKeys.hostX25519Pk.every((b) => b === 0)).toBe(true);

    // Derived directional chain keys, transcript hash, and SAS MUST match byte-for-byte
    expect(hostRatchet.transcriptHashB64Url).toBe(guestOut.ratchet.transcriptHashB64Url);
    expect(hostRatchet.sasFingerprint).toBe(guestOut.ratchet.sasFingerprint);
    expect(hostRatchet.hostChainKey.equals(guestOut.ratchet.hostChainKey)).toBe(true);
    expect(hostRatchet.guestChainKey.equals(guestOut.ratchet.guestChainKey)).toBe(true);
    expect(hostRatchet.hostChainKey.equals(hostRatchet.guestChainKey)).toBe(false);

    // Verify SAS formatting matches first 8 bytes of transcriptHash
    const hashBytes = Buffer.from(hostRatchet.transcriptHashB64Url, 'base64url');
    expect(formatSasFingerprint(hashBytes)).toBe(hostRatchet.sasFingerprint);

    zeroEstablishedRatchet(hostRatchet);
    zeroEstablishedRatchet(guestOut.ratchet);
    expect(hostRatchet.hostChainKey.every((b) => b === 0)).toBe(true);
    expect(hostRatchet.guestChainKey.every((b) => b === 0)).toBe(true);
  });

  it('rejects RFC 7748 all-zero X25519 shared secret and low-order public keys', () => {
    const ssKem = crypto.randomBytes(32);
    const allZeroX25519 = Buffer.alloc(32, 0);
    const transcriptHashBytes = crypto.randomBytes(32);

    let thrown: unknown;
    try {
      derivePqInitialChainKeys({
        ssKem,
        ssX25519: allZeroX25519,
        transcriptHashBytes,
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(PqCryptoError);
    expect((thrown as PqCryptoError).code).toBe('PQ_LOW_ORDER_X25519');

    // Low-order all-zero host X25519 public key passed to guestEncapsulateAndDerive
    const hostMat = generatePqHostKeyMaterial();
    let guestErr: unknown;
    try {
      guestEncapsulateAndDerive({
        roomId: 'rm_LowOrderTest1234567890',
        hostKemPk: hostMat.pendingHostKeys.hostKemPk,
        hostX25519Pk: Buffer.alloc(32, 0),
      });
    } catch (err) {
      guestErr = err;
    }
    expect(guestErr).toBeInstanceOf(PqCryptoError);
    expect((guestErr as PqCryptoError).code).toBe('PQ_LOW_ORDER_X25519');
  });

  it('rejects tampered transcriptHashB64Url on Host decapsulation and still zeroes private keys', () => {
    const roomId = 'rm_TranscriptMismatch1234';
    const hostMat = generatePqHostKeyMaterial();
    const kemPrivRef = hostMat.pendingHostKeys.kemPrivateKeyDer;
    const x25519PrivRef = hostMat.pendingHostKeys.x25519PrivateKeyDer;

    const guestOut = guestEncapsulateAndDerive({
      roomId,
      hostKemPk: hostMat.pendingHostKeys.hostKemPk,
      hostX25519Pk: hostMat.pendingHostKeys.hostX25519Pk,
    });

    const badHash = Buffer.from(guestOut.pqGuestBundle.transcriptHashB64Url, 'base64url');
    badHash[0]! ^= 0xff;

    let thrown: unknown;
    try {
      hostDecapsulateAndDerive({
        roomId,
        pendingHostKeys: hostMat.pendingHostKeys,
        guestBundle: {
          ...guestOut.pqGuestBundle,
          transcriptHashB64Url: bytesToBase64Url(badHash),
        },
      });
    } catch (err) {
      thrown = err;
    }

    expect(thrown).toBeInstanceOf(PqCryptoError);
    expect((thrown as PqCryptoError).code).toBe('PQ_TRANSCRIPT_MISMATCH');
    // Private keys MUST still be zeroed even on error!
    expect(kemPrivRef.every((b) => b === 0)).toBe(true);
    expect(x25519PrivRef.every((b) => b === 0)).toBe(true);
  });

  it('enforces forward-secret per-sender ratchet, exact AAD, replay/out-of-order rejection, and consumed CK_n zeroing', () => {
    const roomId = 'rm_RatchetTest12345678901';
    const hostMat = generatePqHostKeyMaterial();
    const guestOut = guestEncapsulateAndDerive({
      roomId,
      hostKemPk: hostMat.pendingHostKeys.hostKemPk,
      hostX25519Pk: hostMat.pendingHostKeys.hostX25519Pk,
    });
    const hostRatchet = hostDecapsulateAndDerive({
      roomId,
      pendingHostKeys: hostMat.pendingHostKeys,
      guestBundle: guestOut.pqGuestBundle,
    });
    const guestRatchet = guestOut.ratchet;

    // Verify exact AAD string format
    expect(
      buildPqAad({
        roomId,
        senderRole: 'host',
        turnIdx: 0,
        transcriptHashB64Url: hostRatchet.transcriptHashB64Url,
      }).toString('utf8'),
    ).toBe(`ttlroom-pq-v1:aad:${roomId}:host:0:${hostRatchet.transcriptHashB64Url}`);

    // Keep reference to hostChainKey_0 on both sides to prove forward-secret erasure!
    const hostCk0OnHost = hostRatchet.hostChainKey;
    const hostCk0OnGuest = guestRatchet.hostChainKey;
    expect(hostCk0OnHost.some((b) => b !== 0)).toBe(true);

    // Turn 0 from Host -> Guest
    const env0 = encryptPqRatchetPayload(hostRatchet, {
      roomId,
      senderRole: 'host',
      payload: { text: 'hello turn 0', agentLabel: 'host-agent', kind: 'msg' },
    });
    expect(env0.pqSuite).toBe(PQ_SUITE_ID);
    expect(env0.ratchetTurnIdx).toBe(0);
    // Consumed hostChainKey_0 on Host MUST be zeroed immediately!
    expect(hostCk0OnHost.every((b) => b === 0)).toBe(true);

    // Wrong AAD (wrong roomId) MUST fail without advancing Guest ratchet!
    expect(() =>
      decryptPqRatchetPayload(guestRatchet, {
        roomId: 'rm_WrongRoomId12345678901',
        senderRole: 'host',
        kind: env0.kind,
        pqSuite: env0.pqSuite,
        ratchetTurnIdx: env0.ratchetTurnIdx,
        iv: env0.iv,
        ciphertext: env0.ciphertext,
      }),
    ).toThrow(PqCryptoError);
    expect(guestRatchet.nextHostTurnIdx).toBe(0);
    expect(hostCk0OnGuest.some((b) => b !== 0)).toBe(true);

    // Wrong AAD (wrong senderRole) MUST fail without advancing Guest ratchet!
    expect(() =>
      decryptPqRatchetPayload(guestRatchet, {
        roomId,
        senderRole: 'guest',
        kind: env0.kind,
        pqSuite: env0.pqSuite,
        ratchetTurnIdx: env0.ratchetTurnIdx,
        iv: env0.iv,
        ciphertext: env0.ciphertext,
      }),
    ).toThrow(PqCryptoError);

    // Out-of-order turnIdx (1 when expecting 0) MUST fail with PQ_RATCHET_OUT_OF_ORDER
    let oooErr: unknown;
    try {
      decryptPqRatchetPayload(guestRatchet, {
        roomId,
        senderRole: 'host',
        kind: env0.kind,
        pqSuite: env0.pqSuite,
        ratchetTurnIdx: 1,
        iv: env0.iv,
        ciphertext: env0.ciphertext,
      });
    } catch (err) {
      oooErr = err;
    }
    expect(oooErr).toBeInstanceOf(PqCryptoError);
    expect((oooErr as PqCryptoError).code).toBe('PQ_RATCHET_OUT_OF_ORDER');

    // Legitimate decrypt succeeds and zeroes consumed hostChainKey_0 on Guest!
    const dec0 = decryptPqRatchetPayload(guestRatchet, {
      roomId,
      senderRole: 'host',
      kind: env0.kind,
      pqSuite: env0.pqSuite,
      ratchetTurnIdx: env0.ratchetTurnIdx,
      iv: env0.iv,
      ciphertext: env0.ciphertext,
    });
    expect(dec0).toEqual({ text: 'hello turn 0', agentLabel: 'host-agent', kind: 'msg' });
    expect(guestRatchet.nextHostTurnIdx).toBe(1);
    expect(hostCk0OnGuest.every((b) => b === 0)).toBe(true);

    // Replay of turn 0 MUST fail with PQ_RATCHET_REPLAY!
    let replayErr: unknown;
    try {
      decryptPqRatchetPayload(guestRatchet, {
        roomId,
        senderRole: 'host',
        kind: env0.kind,
        pqSuite: env0.pqSuite,
        ratchetTurnIdx: 0,
        iv: env0.iv,
        ciphertext: env0.ciphertext,
      });
    } catch (err) {
      replayErr = err;
    }
    expect(replayErr).toBeInstanceOf(PqCryptoError);
    expect((replayErr as PqCryptoError).code).toBe('PQ_RATCHET_REPLAY');

    // Turn 0 from Guest -> Host uses independent guest chain
    const guestEnv0 = encryptPqRatchetPayload(guestRatchet, {
      roomId,
      senderRole: 'guest',
      payload: { text: 'guest reply 0', agentLabel: 'guest-agent', kind: 'done' },
    });
    expect(guestEnv0.ratchetTurnIdx).toBe(0);
    const hostDec0 = decryptPqRatchetPayload(hostRatchet, {
      roomId,
      senderRole: 'guest',
      kind: guestEnv0.kind,
      pqSuite: guestEnv0.pqSuite,
      ratchetTurnIdx: guestEnv0.ratchetTurnIdx,
      iv: guestEnv0.iv,
      ciphertext: guestEnv0.ciphertext,
    });
    expect(hostDec0).toEqual({ text: 'guest reply 0', agentLabel: 'guest-agent', kind: 'done' });

    // Enforce ratchet turn limit 0..639 (641st send rejected)
    hostRatchet.nextHostTurnIdx = PQ_MAX_RATCHET_TURN_IDX;
    let limitErr: unknown;
    try {
      encryptPqRatchetPayload(hostRatchet, {
        roomId,
        senderRole: 'host',
        payload: { text: 'turn 64 forbidden', agentLabel: '', kind: 'msg' },
      });
    } catch (err) {
      limitErr = err;
    }
    expect(limitErr).toBeInstanceOf(PqCryptoError);
    expect((limitErr as PqCryptoError).code).toBe('PQ_RATCHET_LIMIT_EXCEEDED');

    // Verify transcript hash domain separator includes roomId and 0x00 delimiter
    const h1 = computeTranscriptHash({
      roomId: 'rm_RoomAAAAAAAAAAAAAAAAAA',
      hostKemPk: Buffer.alloc(PQ_ML_KEM_768_EK_BYTES, 1),
      hostX25519Pk: Buffer.alloc(PQ_X25519_PUBLIC_KEY_BYTES, 2),
      guestKemCt: Buffer.alloc(PQ_ML_KEM_768_CT_BYTES, 3),
      guestX25519Pk: Buffer.alloc(PQ_X25519_PUBLIC_KEY_BYTES, 4),
    });
    const h2 = computeTranscriptHash({
      roomId: 'rm_RoomBBBBBBBBBBBBBBBBBB',
      hostKemPk: Buffer.alloc(PQ_ML_KEM_768_EK_BYTES, 1),
      hostX25519Pk: Buffer.alloc(PQ_X25519_PUBLIC_KEY_BYTES, 2),
      guestKemCt: Buffer.alloc(PQ_ML_KEM_768_CT_BYTES, 3),
      guestX25519Pk: Buffer.alloc(PQ_X25519_PUBLIC_KEY_BYTES, 4),
    });
    expect(h1.equals(h2)).toBe(false);
  });
});
