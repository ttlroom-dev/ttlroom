import nodeCrypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { deferred } from './deferred';
import {
  PQ_HOST_PIN_BYTES,
  PQ_ML_KEM_768_CT_BYTES,
  PQ_ML_KEM_768_EK_BYTES,
  PQ_SUITE_ID,
  PQ_X25519_PUBLIC_KEY_BYTES,
  PqCryptoError,
  PqRatchetSession,
  completePqGuestHandshake,
  completePqHostHandshake,
  computePqHostPinB64Url,
  derivePqInitialChainKeys,
  formatPqGuestInviteUrl,
  formatPqSasFingerprint,
  generatePqHostHandshake,
  parsePqGuestFragment,
  verifyPqHostPinOrThrow,
} from '../src/pqCrypto';
import { decryptWireMessage } from '../src/api';
import type { PqGuestBundle, PqHostBundle } from '../src/types';

// Normative Node 24 native SPKI DER prefixes from ttlroom-pq-v1-spec.md Section 2
const ML_KEM_768_SPKI_PREFIX = Buffer.from(
  '308204b2300b0609608648016503040402038204a100',
  'hex',
);
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function nodeComputeHostPin(hostKemPk: Buffer, hostX25519Pk: Buffer): Buffer {
  return nodeCrypto
    .createHash('sha256')
    .update(Buffer.from('ttlroom-pq-v1:host-pk:', 'utf8'))
    .update(hostKemPk)
    .update(hostX25519Pk)
    .digest();
}

function nodeComputeTranscriptHash(params: {
  roomId: string;
  hostKemPk: Buffer;
  hostX25519Pk: Buffer;
  guestKemCt: Buffer;
  guestX25519Pk: Buffer;
}): Buffer {
  return nodeCrypto
    .createHash('sha256')
    .update(Buffer.from('ttlroom-pq-v1:transcript:', 'utf8'))
    .update(Buffer.from(params.roomId, 'utf8'))
    .update(Buffer.from([0x00]))
    .update(params.hostKemPk)
    .update(params.hostX25519Pk)
    .update(params.guestKemCt)
    .update(params.guestX25519Pk)
    .digest();
}

function nodeFormatSas(transcriptHash: Buffer): string {
  const groups: string[] = [];
  for (let i = 0; i < 8; i += 2) {
    groups.push(
      transcriptHash
        .subarray(i, i + 2)
        .toString('hex')
        .toUpperCase(),
    );
  }
  return groups.join(' ');
}

function nodeDeriveInitialChains(
  ssKem: Buffer,
  ssX25519: Buffer,
  transcriptHash: Buffer,
): { hostCk: Buffer; guestCk: Buffer } {
  const ikm = Buffer.concat([ssKem, ssX25519]);
  const rootKey = Buffer.from(
    nodeCrypto.hkdfSync('sha256', ikm, transcriptHash, Buffer.from('ttlroom-pq-v1:root', 'utf8'), 32),
  );
  const hostCk = Buffer.from(
    nodeCrypto.hkdfSync(
      'sha256',
      transcriptHash,
      rootKey,
      Buffer.from('ttlroom-pq-v1:chain:host', 'utf8'),
      32,
    ),
  );
  const guestCk = Buffer.from(
    nodeCrypto.hkdfSync(
      'sha256',
      transcriptHash,
      rootKey,
      Buffer.from('ttlroom-pq-v1:chain:guest', 'utf8'),
      32,
    ),
  );
  ikm.fill(0);
  rootKey.fill(0);
  return { hostCk, guestCk };
}

function nodeRatchetStep(
  ck: Buffer,
  senderRole: 'host' | 'guest',
  turnIdx: number,
): { msgKey: Buffer; nextCk: Buffer } {
  const idxBuf = Buffer.alloc(4);
  idxBuf.writeUInt32BE(turnIdx, 0);
  const msgKey = Buffer.from(
    nodeCrypto.hkdfSync('sha256', idxBuf, ck, Buffer.from(`ttlroom-pq-v1:msg:${senderRole}`, 'utf8'), 32),
  );
  const nextCk = Buffer.from(
    nodeCrypto.hkdfSync(
      'sha256',
      idxBuf,
      ck,
      Buffer.from(`ttlroom-pq-v1:next:${senderRole}`, 'utf8'),
      32,
    ),
  );
  return { msgKey, nextCk };
}

function nodePqEncrypt(params: {
  roomId: string;
  senderRole: 'host' | 'guest';
  turnIdx: number;
  transcriptHashB64Url: string;
  msgKey: Buffer;
  payload: Record<string, unknown>;
}): { iv: string; ciphertext: string; pqSuite: typeof PQ_SUITE_ID; ratchetTurnIdx: number } {
  const iv = nodeCrypto.randomBytes(12);
  const aad = Buffer.from(
    `ttlroom-pq-v1:aad:${params.roomId}:${params.senderRole}:${String(params.turnIdx)}:${params.transcriptHashB64Url}`,
    'utf8',
  );
  const cipher = nodeCrypto.createCipheriv('aes-256-gcm', params.msgKey, iv);
  cipher.setAAD(aad);
  const pt = Buffer.from(JSON.stringify(params.payload), 'utf8');
  const ct = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]);
  return {
    iv: iv.toString('base64url'),
    ciphertext: ct.toString('base64url'),
    pqSuite: PQ_SUITE_ID,
    ratchetTurnIdx: params.turnIdx,
  };
}

function nodePqDecrypt(params: {
  roomId: string;
  senderRole: 'host' | 'guest';
  turnIdx: number;
  transcriptHashB64Url: string;
  msgKey: Buffer;
  iv: string;
  ciphertext: string;
}): Record<string, unknown> {
  const iv = Buffer.from(params.iv, 'base64url');
  const raw = Buffer.from(params.ciphertext, 'base64url');
  const aad = Buffer.from(
    `ttlroom-pq-v1:aad:${params.roomId}:${params.senderRole}:${String(params.turnIdx)}:${params.transcriptHashB64Url}`,
    'utf8',
  );
  const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', params.msgKey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  const pt = Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
  return JSON.parse(pt.toString('utf8')) as Record<string, unknown>;
}

describe('pqCrypto (ttlroom-pq-v1) — cross-implementation interop & security invariants', () => {
  const roomId = 'rm_pqinteroptest0000001';

  it('interops Browser Host (@noble/post-quantum + WebCrypto) <-> Node 24 native Guest (node:crypto) with identical SAS and bidirectional ratchet', async () => {
    // 1. Browser Host generates ephemeral ML-KEM-768 + X25519 keypair
    const hostPending = await generatePqHostHandshake();
    expect(hostPending.hostKemPk.byteLength).toBe(PQ_ML_KEM_768_EK_BYTES);
    expect(hostPending.hostX25519Pk.byteLength).toBe(PQ_X25519_PUBLIC_KEY_BYTES);
    expect(hostPending.skKem.some((b) => b !== 0)).toBe(true);
    expect(hostPending.hasX25519PrivateKey()).toBe(true);

    // 2. Node 24 native Guest verifies hostPin, encapsulates ML-KEM-768, derives X25519
    const hostKemPkBuf = Buffer.from(hostPending.hostBundle.kemPublicKeyB64Url, 'base64url');
    const hostX25519PkBuf = Buffer.from(hostPending.hostBundle.x25519PublicKeyB64Url, 'base64url');
    const nodeHostPin = nodeComputeHostPin(hostKemPkBuf, hostX25519PkBuf);
    expect(nodeHostPin.byteLength).toBe(PQ_HOST_PIN_BYTES);
    expect(nodeHostPin.toString('base64url')).toBe(hostPending.hostPinB64Url);

    const nodeHostKemPub = nodeCrypto.createPublicKey({
      key: Buffer.concat([ML_KEM_768_SPKI_PREFIX, hostKemPkBuf]),
      format: 'der',
      type: 'spki',
    });
    const kemEnc = nodeCrypto.encapsulate(nodeHostKemPub);
    expect(kemEnc.ciphertext.byteLength).toBe(PQ_ML_KEM_768_CT_BYTES);

    const nodeGuestX = nodeCrypto.generateKeyPairSync('x25519');
    const nodeGuestXSpki = nodeGuestX.publicKey.export({ format: 'der', type: 'spki' });
    const guestX25519PkBuf = Buffer.from(nodeGuestXSpki.subarray(12));
    const nodeHostXPub = nodeCrypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, hostX25519PkBuf]),
      format: 'der',
      type: 'spki',
    });
    const ssX25519 = nodeCrypto.diffieHellman({
      privateKey: nodeGuestX.privateKey,
      publicKey: nodeHostXPub,
    });

    const nodeTranscriptHash = nodeComputeTranscriptHash({
      roomId,
      hostKemPk: hostKemPkBuf,
      hostX25519Pk: hostX25519PkBuf,
      guestKemCt: Buffer.from(kemEnc.ciphertext),
      guestX25519Pk: guestX25519PkBuf,
    });
    const nodeTranscriptHashB64Url = nodeTranscriptHash.toString('base64url');
    const nodeSas = nodeFormatSas(nodeTranscriptHash);

    let { hostCk: nodeHostCk, guestCk: nodeGuestCk } = nodeDeriveInitialChains(
      Buffer.from(kemEnc.sharedKey),
      ssX25519,
      nodeTranscriptHash,
    );

    const guestBundle: PqGuestBundle = {
      suite: PQ_SUITE_ID,
      kemCiphertextB64Url: Buffer.from(kemEnc.ciphertext).toString('base64url'),
      guestX25519PublicKeyB64Url: guestX25519PkBuf.toString('base64url'),
      transcriptHashB64Url: nodeTranscriptHashB64Url,
    };

    // 3. Browser Host decapsulates and derives directional chain keys
    const hostSession = await completePqHostHandshake(hostPending, roomId, guestBundle);

    // Immediate zeroing of Host ephemeral private keys
    expect(hostPending.isConsumed()).toBe(true);
    expect(hostPending.hasX25519PrivateKey()).toBe(false);
    expect(hostPending.skKem.every((b) => b === 0)).toBe(true);

    // Identical transcript hash & SAS fingerprint
    expect(hostSession.transcriptHashB64Url).toBe(nodeTranscriptHashB64Url);
    expect(hostSession.sasFingerprint).toBe(nodeSas);
    expect(hostSession.sasFingerprint).toMatch(/^[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}$/);

    // 4. Bidirectional multi-turn ratcheted roundtrip
    // Turn 0: Node Guest -> Browser Host
    const g0Step = nodeRatchetStep(nodeGuestCk, 'guest', 0);
    nodeGuestCk = g0Step.nextCk;
    const g0Env = nodePqEncrypt({
      roomId,
      senderRole: 'guest',
      turnIdx: 0,
      transcriptHashB64Url: nodeTranscriptHashB64Url,
      msgKey: g0Step.msgKey,
      payload: { text: 'Hello from Node 24 native ML-KEM-768 guest!', agentLabel: 'node24-mcp', kind: 'msg' },
    });
    const ckGuestBefore0 = hostSession.getChainKeySnapshotForTesting('guest')!;
    const decG0 = await hostSession.decryptMessage({
      senderRole: 'guest',
      kind: 'msg',
      ...g0Env,
    });
    expect(decG0.text).toBe('Hello from Node 24 native ML-KEM-768 guest!');
    expect(decG0.agentLabel).toBe('node24-mcp');
    expect(decG0.agentLabel).toBe('node24-mcp');
    // Consumed CK_0 immediately zeroed!
    expect(ckGuestBefore0.every((b) => b === 0)).toBe(true);

    // Turn 0: Browser Host -> Node Guest
    const ckHostBefore0 = hostSession.getChainKeySnapshotForTesting('host')!;
    const h0Env = await hostSession.encryptMessage({
      kind: 'msg',
      payload: { text: 'Reply from Browser Noble ML-KEM-768 host!', agentLabel: 'browser-host' },
    });
    expect(h0Env.ratchetTurnIdx).toBe(0);
    expect(ckHostBefore0.every((b) => b === 0)).toBe(true);
    const h0Step = nodeRatchetStep(nodeHostCk, 'host', 0);
    nodeHostCk = h0Step.nextCk;
    const decH0 = nodePqDecrypt({
      roomId,
      senderRole: 'host',
      turnIdx: 0,
      transcriptHashB64Url: nodeTranscriptHashB64Url,
      msgKey: h0Step.msgKey,
      iv: h0Env.iv,
      ciphertext: h0Env.ciphertext,
    });
    expect(decH0.text).toBe('Reply from Browser Noble ML-KEM-768 host!');
    expect(decH0).toEqual({ text: 'Reply from Browser Noble ML-KEM-768 host!', agentLabel: 'browser-host', kind: 'msg' });

    // Turn 1: Node Guest -> Browser Host
    const g1Step = nodeRatchetStep(nodeGuestCk, 'guest', 1);
    nodeGuestCk = g1Step.nextCk;
    const g1Env = nodePqEncrypt({
      roomId,
      senderRole: 'guest',
      turnIdx: 1,
      transcriptHashB64Url: nodeTranscriptHashB64Url,
      msgKey: g1Step.msgKey,
      payload: { text: 'Second ratcheted turn', agentLabel: 'node24-mcp', kind: 'done' },
    });
    const finalTurn = { seq: 2, role: 'guest' as const, createdAt: '2026-12-10T00:00:00Z', ...g1Env };
    const forged = await decryptWireMessage({ ...finalTurn, kind: 'msg' }, roomId, 'pq_e2ee', '', hostSession);
    expect(forged).toMatchObject({ kind: '', text: '', decryptError: expect.any(String) });
    const decG1 = await decryptWireMessage({ ...finalTurn, kind: 'done' }, roomId, 'pq_e2ee', '', hostSession);
    expect(decG1).toMatchObject({ text: 'Second ratcheted turn', agent: 'node24-mcp', kind: 'done' });
    expect(decG1.decryptError).toBeUndefined();
    expect(hostSession.getNextTurnIdx('guest')).toBe(2);
    expect(hostSession.getNextTurnIdx('host')).toBe(1);

    // Wipe zeroes remaining chain keys
    const liveHostCk = hostSession.getChainKeySnapshotForTesting('host')!;
    const liveGuestCk = hostSession.getChainKeySnapshotForTesting('guest')!;
    hostSession.wipe();
    expect(hostSession.isWiped()).toBe(true);
    expect(liveHostCk.every((b) => b === 0)).toBe(true);
    expect(liveGuestCk.every((b) => b === 0)).toBe(true);
  });

  it('interops Node 24 native Host (node:crypto) <-> Browser Guest (@noble/post-quantum + WebCrypto) with identical SAS and bidirectional ratchet', async () => {
    // 1. Node 24 native Host generates ML-KEM-768 + X25519 keypairs
    const nodeKem = nodeCrypto.generateKeyPairSync('ml-kem-768');
    const kemSpki = nodeKem.publicKey.export({ format: 'der', type: 'spki' });
    expect(kemSpki.subarray(0, 22).equals(ML_KEM_768_SPKI_PREFIX)).toBe(true);
    const hostKemPkBuf = Buffer.from(kemSpki.subarray(22));

    const nodeX = nodeCrypto.generateKeyPairSync('x25519');
    const xSpki = nodeX.publicKey.export({ format: 'der', type: 'spki' });
    expect(xSpki.subarray(0, 12).equals(X25519_SPKI_PREFIX)).toBe(true);
    const hostX25519PkBuf = Buffer.from(xSpki.subarray(12));

    const hostBundle: PqHostBundle = {
      suite: PQ_SUITE_ID,
      kemPublicKeyB64Url: hostKemPkBuf.toString('base64url'),
      x25519PublicKeyB64Url: hostX25519PkBuf.toString('base64url'),
    };
    const hostPinB64Url = nodeComputeHostPin(hostKemPkBuf, hostX25519PkBuf).toString('base64url');
    expect(await computePqHostPinB64Url(hostBundle)).toBe(hostPinB64Url);

    // 2. Browser Guest verifies pin and completes handshake
    const { guestBundle, session: guestSession } = await completePqGuestHandshake({
      roomId,
      hostBundle,
      expectedHostPinB64Url: hostPinB64Url,
    });

    // 3. Node 24 native Host decapsulates and derives initial chains
    const guestKemCtBuf = Buffer.from(guestBundle.kemCiphertextB64Url, 'base64url');
    const guestX25519PkBuf = Buffer.from(guestBundle.guestX25519PublicKeyB64Url, 'base64url');
    const expectedTranscript = nodeComputeTranscriptHash({
      roomId,
      hostKemPk: hostKemPkBuf,
      hostX25519Pk: hostX25519PkBuf,
      guestKemCt: guestKemCtBuf,
      guestX25519Pk: guestX25519PkBuf,
    });
    expect(guestBundle.transcriptHashB64Url).toBe(expectedTranscript.toString('base64url'));
    expect(guestSession.sasFingerprint).toBe(nodeFormatSas(expectedTranscript));

    const ssKem = nodeCrypto.decapsulate(nodeKem.privateKey, guestKemCtBuf);
    const nodeGuestXPub = nodeCrypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, guestX25519PkBuf]),
      format: 'der',
      type: 'spki',
    });
    const ssX25519 = nodeCrypto.diffieHellman({
      privateKey: nodeX.privateKey,
      publicKey: nodeGuestXPub,
    });
    let { hostCk: nodeHostCk, guestCk: nodeGuestCk } = nodeDeriveInitialChains(
      Buffer.from(ssKem),
      ssX25519,
      expectedTranscript,
    );

    // 4. Node Host -> Browser Guest (turn 0 & 1) and Browser Guest -> Node Host (turn 0)
    const h0Step = nodeRatchetStep(nodeHostCk, 'host', 0);
    nodeHostCk = h0Step.nextCk;
    const h0Env = nodePqEncrypt({
      roomId,
      senderRole: 'host',
      turnIdx: 0,
      transcriptHashB64Url: guestBundle.transcriptHashB64Url,
      msgKey: h0Step.msgKey,
      payload: { text: 'Host turn 0 from Node 24', agentLabel: 'node-host', kind: 'msg' },
    });
    const decH0 = await guestSession.decryptMessage({
      senderRole: 'host',
      kind: 'msg',
      ...h0Env,
    });
    expect(decH0.text).toBe('Host turn 0 from Node 24');
    expect(decH0.agentLabel).toBe('node-host');

    const g0Env = await guestSession.encryptMessage({
      kind: 'msg',
      payload: { text: 'Guest turn 0 from Browser', agentLabel: 'browser-guest' },
    });
    const g0Step = nodeRatchetStep(nodeGuestCk, 'guest', 0);
    nodeGuestCk = g0Step.nextCk;
    const decG0 = nodePqDecrypt({
      roomId,
      senderRole: 'guest',
      turnIdx: 0,
      transcriptHashB64Url: guestBundle.transcriptHashB64Url,
      msgKey: g0Step.msgKey,
      iv: g0Env.iv,
      ciphertext: g0Env.ciphertext,
    });
    expect(decG0.text).toBe('Guest turn 0 from Browser');

    const h1Step = nodeRatchetStep(nodeHostCk, 'host', 1);
    nodeHostCk = h1Step.nextCk;
    const h1Env = nodePqEncrypt({
      roomId,
      senderRole: 'host',
      turnIdx: 1,
      transcriptHashB64Url: guestBundle.transcriptHashB64Url,
      msgKey: h1Step.msgKey,
      payload: { text: 'Host turn 1 from Node 24', agentLabel: 'node-host', kind: 'done' },
    });
    const decH1 = await guestSession.decryptMessage({
      senderRole: 'host',
      kind: 'done',
      ...h1Env,
    });
    expect(decH1.text).toBe('Host turn 1 from Node 24');
    guestSession.wipe();
  });

  it('rejects host pin mismatch (PQ_HOST_PIN_MISMATCH) before encapsulating', async () => {
    const hostPending = await generatePqHostHandshake();
    const wrongPin = Buffer.alloc(32, 0xaa).toString('base64url');

    await expect(
      verifyPqHostPinOrThrow(hostPending.hostBundle, wrongPin),
    ).rejects.toMatchObject({
      name: 'PqCryptoError',
      code: 'PQ_HOST_PIN_MISMATCH',
    });

    await expect(
      completePqGuestHandshake({
        roomId,
        hostBundle: hostPending.hostBundle,
        expectedHostPinB64Url: wrongPin,
      }),
    ).rejects.toMatchObject({
      name: 'PqCryptoError',
      code: 'PQ_HOST_PIN_MISMATCH',
    });

    // Also reject if server substitutes a single bit of hostKemPk
    const tamperedKem = Buffer.from(hostPending.hostBundle.kemPublicKeyB64Url, 'base64url');
    tamperedKem[0] = (tamperedKem[0] ?? 0) ^ 0x01;
    await expect(
      completePqGuestHandshake({
        roomId,
        hostBundle: {
          ...hostPending.hostBundle,
          kemPublicKeyB64Url: tamperedKem.toString('base64url'),
        },
        expectedHostPinB64Url: hostPending.hostPinB64Url,
      }),
    ).rejects.toMatchObject({
      name: 'PqCryptoError',
      code: 'PQ_HOST_PIN_MISMATCH',
    });

    hostPending.wipe();
  });

  it('rejects all-zero X25519 shared secret (RFC 7748 contributory check) and low-order public keys', async () => {
    const ssKem = new Uint8Array(32).fill(0x42);
    const zeroX25519 = new Uint8Array(32); // all zeros
    const transcriptHash = new Uint8Array(32).fill(0x77);

    await expect(
      derivePqInitialChainKeys({
        ssKem,
        ssX25519: zeroX25519,
        transcriptHashBytes: transcriptHash,
      }),
    ).rejects.toMatchObject({
      name: 'PqCryptoError',
      code: 'PQ_X25519_LOW_ORDER',
    });

    // Also test a low-order (all-zero) X25519 host public key with a matching host pin
    const hostPending = await generatePqHostHandshake();
    const lowOrderBundle: PqHostBundle = {
      suite: PQ_SUITE_ID,
      kemPublicKeyB64Url: hostPending.hostBundle.kemPublicKeyB64Url,
      x25519PublicKeyB64Url: Buffer.alloc(32, 0).toString('base64url'),
    };
    const lowOrderPin = await computePqHostPinB64Url(lowOrderBundle);
    await expect(
      completePqGuestHandshake({
        roomId,
        hostBundle: lowOrderBundle,
        expectedHostPinB64Url: lowOrderPin,
      }),
    ).rejects.toMatchObject({
      name: 'PqCryptoError',
      code: 'PQ_X25519_LOW_ORDER',
    });
    hostPending.wipe();
  });

  it('rejects replay, wrong AAD (role/roomId/turnIdx), tampered ciphertext, and tampered transcriptHash', async () => {
    const hostPending = await generatePqHostHandshake();
    const { guestBundle, session: guestSession } = await completePqGuestHandshake({
      roomId,
      hostBundle: hostPending.hostBundle,
      expectedHostPinB64Url: hostPending.hostPinB64Url,
    });

    // Tampered transcriptHash rejected by Host
    const tamperedHash = Buffer.from(guestBundle.transcriptHashB64Url, 'base64url');
    tamperedHash[0] = (tamperedHash[0] ?? 0) ^ 0xff;
    await expect(
      completePqHostHandshake(hostPending, roomId, {
        ...guestBundle,
        transcriptHashB64Url: tamperedHash.toString('base64url'),
      }),
    ).rejects.toMatchObject({
      code: 'PQ_TRANSCRIPT_MISMATCH',
    });

    // Valid handshake succeeds and consumes hostPending
    const hostSession = await completePqHostHandshake(hostPending, roomId, guestBundle);
    expect(hostSession.sasFingerprint).toBe(guestSession.sasFingerprint);
    expect(formatPqSasFingerprint(Buffer.from(guestBundle.transcriptHashB64Url, 'base64url'))).toBe(
      hostSession.sasFingerprint,
    );

    // Second decapsulation attempt on consumed handle fails closed
    await expect(
      completePqHostHandshake(hostPending, roomId, guestBundle),
    ).rejects.toMatchObject({
      code: 'PQ_HANDSHAKE_CONSUMED',
    });

    // Encrypt turn 0 from host
    const env0 = await hostSession.encryptMessage({
      kind: 'msg',
      payload: { text: 'Confidential PQ turn 0', agentLabel: 'host-agent' },
    });

    // Wrong AAD (wrong senderRole) fails without desyncing the chain
    await expect(
      guestSession.decryptMessage({
        senderRole: 'guest',
        kind: 'msg',
        ...env0,
      }),
    ).rejects.toMatchObject({
      code: 'PQ_DECRYPT_FAILED',
    });

    // Tampered ciphertext fails without desyncing the chain
    const badCt = Buffer.from(env0.ciphertext, 'base64url');
    badCt[0] = (badCt[0] ?? 0) ^ 0x01;
    await expect(
      guestSession.decryptMessage({
        senderRole: 'host',
        kind: 'msg',
        ...env0,
        ciphertext: badCt.toString('base64url'),
      }),
    ).rejects.toMatchObject({
      code: 'PQ_DECRYPT_FAILED',
    });

    // A valid ciphertext cannot be relabeled as a final turn by the relay.
    const liveKey = guestSession.getChainKeySnapshotForTesting('host')!;
    await expect(
      guestSession.decryptMessage({ senderRole: 'host', kind: 'done', ...env0 }),
    ).rejects.toMatchObject({ code: 'PQ_DECRYPT_FAILED' });

    const legacyEnvelope = nodePqEncrypt({
      roomId,
      senderRole: 'host',
      turnIdx: 0,
      transcriptHashB64Url: guestSession.transcriptHashB64Url,
      msgKey: nodeRatchetStep(Buffer.from(liveKey), 'host', 0).msgKey,
      payload: { text: 'Missing inner kind', agentLabel: 'node' },
    });
    await expect(
      guestSession.decryptMessage({ senderRole: 'host', kind: 'msg', ...legacyEnvelope }),
    ).rejects.toMatchObject({ code: 'PQ_DECRYPT_FAILED' });
    expect(guestSession.getChainKeySnapshotForTesting('host')).toBe(liveKey);
    expect(guestSession.getNextTurnIdx('host')).toBe(0);

    // Authentic turn 0 still decrypts cleanly
    const dec0 = await guestSession.decryptMessage({
      senderRole: 'host',
      kind: 'msg',
      ...env0,
    });
    expect(dec0.text).toBe('Confidential PQ turn 0');

    // Replaying turn 0 is rejected (PQ_RATCHET_REPLAY — CK_0 already zeroed)
    await expect(
      guestSession.decryptMessage({
        senderRole: 'host',
        kind: 'msg',
        ...env0,
      }),
    ).rejects.toBeInstanceOf(PqCryptoError);
    await expect(
      guestSession.decryptMessage({
        senderRole: 'host',
        kind: 'msg',
        ...env0,
      }),
    ).rejects.toMatchObject({
      code: 'PQ_RATCHET_REPLAY',
    });

    // Out-of-order turn 2 before turn 1 is rejected
    await expect(
      guestSession.decryptMessage({
        senderRole: 'host',
        kind: 'msg',
        ...env0,
        ratchetTurnIdx: 2,
      }),
    ).rejects.toMatchObject({
      code: 'PQ_RATCHET_OUT_OF_RANGE',
    });

    hostSession.wipe();
    guestSession.wipe();
  });

  it('formats and strictly parses keyless #g=<token>&p=<hostPin> invite URLs', async () => {
    const hostPending = await generatePqHostHandshake();
    const guestToken = Buffer.alloc(32, 0x33).toString('base64url');
    const url = formatPqGuestInviteUrl({
      origin: 'https://ttlroom.dev',
      roomId,
      guestToken,
      hostPinB64Url: hostPending.hostPinB64Url,
    });

    expect(url).toBe(`https://ttlroom.dev/r/${roomId}#g=${guestToken}&p=${hostPending.hostPinB64Url}`);
    expect(url).not.toContain('k=');
    expect(url).not.toContain('?');

    const parsedUrl = new URL(url);
    const parsed = parsePqGuestFragment(parsedUrl.pathname, parsedUrl.hash);
    expect(parsed).toEqual({
      roomId,
      guestToken,
      hostPin: hostPending.hostPinB64Url,
      direction: undefined,
      topic: '',
    });

    // Rejects combined #k= + #p=
    const k = Buffer.alloc(32, 0x11).toString('base64url');
    expect(parsePqGuestFragment(`/r/${roomId}`, `#g=${guestToken}&p=${hostPending.hostPinB64Url}&k=${k}`)).toBeNull();
    // Rejects wrong length pin
    expect(parsePqGuestFragment(`/r/${roomId}`, `#g=${guestToken}&p=AAAA`)).toBeNull();
    // Rejects padded base64url pin
    expect(
      parsePqGuestFragment(`/r/${roomId}`, `#g=${guestToken}&p=${hostPending.hostPinB64Url}=`),
    ).toBeNull();

    hostPending.wipe();
  });
});

describe('PQ revocation during WebCrypto', () => {
  it.each(['encrypt', 'decrypt'] as const)('zeroes derived buffers and never advances when wiped mid-%s', async (operation) => {
    const roomId = 'rm_abcdefghijklmnopqrstuv';
    const transcriptHashB64Url = Buffer.alloc(32, 0x55).toString('base64url');
    const hostChainKey = new Uint8Array(32).fill(0x42);
    const guestChainKey = new Uint8Array(32).fill(0x24);
    const session = new PqRatchetSession({
      roomId, role: 'host', transcriptHashB64Url, sasFingerprint: '',
      hostChainKey, guestChainKey,
    });
    const envelope = nodePqEncrypt({
      roomId, senderRole: 'host', turnIdx: 0, transcriptHashB64Url,
      msgKey: nodeRatchetStep(Buffer.from(hostChainKey), 'host', 0).msgKey,
      payload: { text: 'must not escape revocation', agentLabel: 'node', kind: 'msg' },
    });
    const subtle = globalThis.crypto.subtle;
    const deriveBits = subtle.deriveBits.bind(subtle);
    const cipher = subtle[operation].bind(subtle);
    const derived: Uint8Array[] = [];
    const aesBuffers: Uint8Array[] = [];
    const aesFinished = deferred<void>();
    const release = deferred<void>();
    const deriveSpy = vi.spyOn(subtle, 'deriveBits').mockImplementation(async (...args) => {
      const bits = await deriveBits(...args);
      derived.push(new Uint8Array(bits));
      return bits;
    });
    const cipherSpy = vi.spyOn(subtle, operation).mockImplementation(async (params, key, input) => {
      const output = await cipher(params, key, input);
      const { iv, additionalData } = params as AesGcmParams;
      aesBuffers.push(
        iv as Uint8Array, additionalData as Uint8Array, input as Uint8Array, new Uint8Array(output),
      );
      aesFinished.resolve();
      await release.promise;
      return output;
    });
    try {
      const pending = operation === 'encrypt'
        ? session.encryptMessage({ kind: 'msg', payload: { text: 'secret', agentLabel: 'host' } })
        : session.decryptMessage({ senderRole: 'host', kind: 'msg', ...envelope });
      const rejected = expect(pending).rejects.toMatchObject({ code: 'PQ_SESSION_WIPED' });
      await Promise.race([aesFinished.promise, pending]);
      expect(derived).toHaveLength(2);
      expect(derived.every((bytes) => bytes.some((byte) => byte !== 0))).toBe(true);

      session.wipe();
      expect(session.getChainKeySnapshotForTesting('host')).toBeNull();
      expect(session.getChainKeySnapshotForTesting('guest')).toBeNull();
      release.resolve();
      await rejected;

      expect(session.getNextTurnIdx('host')).toBe(0);
      expect(session.getChainKeySnapshotForTesting('host')).toBeNull();
      expect(session.getChainKeySnapshotForTesting('guest')).toBeNull();
      for (const bytes of [hostChainKey, guestChainKey, ...derived, ...aesBuffers]) {
        expect(bytes.every((byte) => byte === 0)).toBe(true);
      }
    } finally {
      release.resolve();
      session.wipe();
      cipherSpy.mockRestore();
      deriveSpy.mockRestore();
    }
  });

  it('revokes an in-flight host handshake and erases partially derived chains', async () => {
    const roomId = 'rm_abcdefghijklmnopqrstuv';
    const pending = await generatePqHostHandshake();
    const { guestBundle, session: guestSession } = await completePqGuestHandshake({
      roomId, hostBundle: pending.hostBundle, expectedHostPinB64Url: pending.hostPinB64Url,
    });
    guestSession.wipe();

    const subtle = globalThis.crypto.subtle;
    const deriveBits = subtle.deriveBits.bind(subtle);
    const derived: Uint8Array[] = [];
    const derivingGuestChain = deferred<void>();
    const release = deferred<void>();
    const spy = vi.spyOn(subtle, 'deriveBits').mockImplementation(async (...args) => {
      const bits = await deriveBits(...args);
      derived.push(new Uint8Array(bits));
      if (derived.length === 4) {
        derivingGuestChain.resolve();
        await release.promise;
      }
      return bits;
    });
    try {
      const completing = completePqHostHandshake(pending, roomId, guestBundle);
      const rejected = expect(completing).rejects.toMatchObject({ code: 'PQ_HANDSHAKE_CONSUMED' });
      await Promise.race([derivingGuestChain.promise, completing]);
      pending.wipe();
      release.resolve();
      await rejected;
      expect(pending.hasX25519PrivateKey()).toBe(false);
      for (const bytes of [pending.skKem, ...derived]) {
        expect(bytes.every((byte) => byte === 0)).toBe(true);
      }
    } finally {
      pending.wipe();
      release.resolve();
      spy.mockRestore();
    }
  });
});
