import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import {
  base64UrlToBytes as decode,
  buildE2eeAad,
  buildPqAad,
  bytesToBase64Url as encode,
  constantTimeEqual,
  decodeBase64UrlStrict,
  decodeE2eeEnvelope,
  encodeE2eePayload,
  formatSasFingerprint,
  hostPinPreimage,
  initialChainSchedule,
  isAllZeroBytes,
  isValidCapabilityToken,
  isValidRoomKey,
  parseE2eePayload,
  parsePqPayload,
  ratchetStepSchedule,
  runKeySchedule,
  runKeyScheduleAsync,
  serializePqPayload,
  transcriptPreimage,
  zeroBytes,
  type PqMessageKind,
} from '../src/index.js';
import {
  extractRawMlKem768PublicKey,
  extractRawX25519PublicKey,
  importRawMlKem768PublicKey,
  importRawX25519PublicKey,
  nodeCrypto as native,
} from '../src/node.js';
import { createWebPqProvider } from '../src/web.js';
import kat from '../vectors/ttlroom-v1.json' with { type: 'json' };

const web = createWebPqProvider(ml_kem768);
const utf8 = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;
const x25519Pkcs8 = Buffer.from('302e020100300506032b656e04220420', 'hex');

function x25519Der(scalar: string): Buffer<ArrayBuffer> {
  return Buffer.concat([x25519Pkcs8, decode(scalar)]);
}

function nativeX25519Private(scalar: string) {
  return crypto.createPrivateKey({ key: x25519Der(scalar), format: 'der', type: 'pkcs8' });
}

function webX25519Private(scalar: string) {
  return globalThis.crypto.subtle.importKey('pkcs8', x25519Der(scalar), 'X25519', false, ['deriveBits']);
}

async function nativeHandshakeKat() {
  const v = kat.pq;
  const kem = crypto.createPrivateKey({
    key: Buffer.from(v.kemSeed, 'base64url'), format: 'raw-seed', asymmetricKeyType: 'ml-kem-768',
  });
  const host = nativeX25519Private(v.hostXScalar);
  const guest = nativeX25519Private(v.guestXScalar);
  const ssX25519 = native.diffieHellman({
    privateKey: host, publicKey: importRawX25519PublicKey(decode(v.guestX25519Pk)),
  });
  expect(encode(native.diffieHellman({
    privateKey: guest, publicKey: importRawX25519PublicKey(decode(v.hostX25519Pk)),
  }))).toBe(v.ssX25519);
  return {
    hostKemPk: extractRawMlKem768PublicKey(crypto.createPublicKey(kem)),
    hostX25519Pk: extractRawX25519PublicKey(crypto.createPublicKey(host)),
    guestX25519Pk: extractRawX25519PublicKey(crypto.createPublicKey(guest)),
    guestKemCt: decode(v.guestKemCt),
    ssKem: native.decapsulate(kem, decode(v.guestKemCt)),
    ssX25519,
  };
}

async function webHandshakeKat() {
  const v = kat.pq;
  const { publicKey, secretKey } = web.kem.keygen(decode(v.kemSeed));
  try {
    const encap = web.kem.encapsulate(publicKey, decode(v.kemEntropy));
    const ssKem = web.kem.decapsulate(decode(v.guestKemCt), secretKey);
    expect(encode(encap.sharedSecret)).toBe(v.ssKem);
    const host = await webX25519Private(v.hostXScalar);
    const guest = await webX25519Private(v.guestXScalar);
    const basepoint = new Uint8Array(32);
    basepoint[0] = 9;
    const ssX25519 = await web.deriveX25519SharedSecret(host, decode(v.guestX25519Pk));
    expect(encode(await web.deriveX25519SharedSecret(guest, decode(v.hostX25519Pk)))).toBe(v.ssX25519);
    return {
      hostKemPk: publicKey,
      hostX25519Pk: await web.deriveX25519SharedSecret(host, basepoint),
      guestX25519Pk: await web.deriveX25519SharedSecret(guest, basepoint),
      guestKemCt: encap.cipherText,
      ssKem,
      ssX25519,
    };
  } finally {
    zeroBytes(secretKey);
  }
}

describe.each([
  {
    label: 'Node 24 native', backend: native, handshake: nativeHandshakeKat,
    initial: (s: Parameters<typeof initialChainSchedule>[0]) => runKeySchedule(initialChainSchedule(s), native),
    step: (...s: Parameters<typeof ratchetStepSchedule>) => runKeySchedule(ratchetStepSchedule(...s), native),
  },
  {
    label: 'Web Crypto + noble', backend: web, handshake: webHandshakeKat,
    initial: (s: Parameters<typeof initialChainSchedule>[0]) => runKeyScheduleAsync(initialChainSchedule(s), web),
    step: (...s: Parameters<typeof ratchetStepSchedule>) => runKeyScheduleAsync(ratchetStepSchedule(...s), web),
  },
])('$label known answers', ({ backend, handshake, initial, step }) => {
  it('matches legacy AAD and AES-256-GCM ciphertext byte-for-byte', async () => {
    const v = kat.e2ee;
    const key = decode(v.key);
    const aad = buildE2eeAad(v.roomId, v.role, v.kind);
    const { ivBytes, ciphertextBytes } = decodeE2eeEnvelope(v.iv, v.ciphertext);
    expect(encode(aad)).toBe(v.aad);
    expect(encode(await backend.encryptAesGcm(key, ivBytes, aad, encodeE2eePayload(v.payload))))
      .toBe(v.ciphertext);
    expect(parseE2eePayload(await backend.decryptAesGcm(key, ivBytes, aad, ciphertextBytes)))
      .toEqual(v.payload);
    await expect(async () => backend.decryptAesGcm(key, ivBytes, aad, decode(v.invalid.ciphertext)))
      .rejects.toThrow();
    const wrongAad = buildE2eeAad(v.roomId, v.invalid.role, v.kind);
    await expect(async () => backend.decryptAesGcm(key, ivBytes, wrongAad, ciphertextBytes))
      .rejects.toThrow();
  });

  it('matches ML-KEM-768, X25519, host pin, transcript, SAS, and both three-turn ratchets', async () => {
    const v = kat.pq;
    const material = await handshake();
    for (const label of ['hostKemPk', 'hostX25519Pk', 'guestX25519Pk', 'guestKemCt', 'ssKem', 'ssX25519'] as const) {
      expect(encode(material[label]), label).toBe(v[label]);
    }

    const pin = await backend.sha256(hostPinPreimage(material.hostKemPk, material.hostX25519Pk));
    expect(encode(pin)).toBe(v.pin);
    expect(constantTimeEqual(pin, decode(v.invalid.pin))).toBe(false);
    const transcript = await backend.sha256(transcriptPreimage({ roomId: v.roomId, ...material }));
    expect(encode(transcript)).toBe(v.transcriptHash);
    expect(constantTimeEqual(transcript, decode(v.invalid.transcriptHash))).toBe(false);
    expect(formatSasFingerprint(transcript)).toBe(v.sas);
    // Inspect the yielded root derivation before the shared schedule erases it.
    const schedule = initialChainSchedule({ ...material, transcriptHashBytes: transcript });
    const rootRequest = schedule.next();
    if (rootRequest.done) throw new Error('Missing root HKDF request');
    const root = await backend.hkdfSha256(...rootRequest.value);
    expect(encode(root)).toBe(v.rootKey);
    schedule.next(root);
    expect(() => schedule.throw(new Error('cancel KAT probe'))).toThrow('cancel KAT probe');
    expect(isAllZeroBytes(root)).toBe(true);

    const chains = await initial({ ...material, transcriptHashBytes: transcript });
    for (const role of ['host', 'guest'] as const) {
      const { initialChainKey, turns } = v.directions[role];
      let chain = role === 'host' ? chains.hostChainKey : chains.guestChainKey;
      expect(encode(chain)).toBe(initialChainKey);
      for (const turn of turns) {
        const { msgKey, nextChainKey } = await step(chain, role, turn.turn);
        const aad = buildPqAad(v.roomId, role, turn.turn, v.transcriptHash);
        expect(encode(aad)).toBe(turn.aad);
        expect(encode(msgKey)).toBe(turn.msgKey);
        expect(encode(nextChainKey)).toBe(turn.nextChainKey);
        const payload = { ...turn.payload, kind: turn.payload.kind as PqMessageKind };
        const plaintext = utf8.encode(serializePqPayload(payload));
        const { ivBytes, ciphertextBytes } = decodeE2eeEnvelope(turn.iv, turn.ciphertext);
        expect(encode(await backend.encryptAesGcm(msgKey, ivBytes, aad, plaintext))).toBe(turn.ciphertext);
        const opened = await backend.decryptAesGcm(msgKey, ivBytes, aad, ciphertextBytes);
        expect(parsePqPayload(opened, payload.kind)).toEqual(payload);
        zeroBytes(chain, msgKey, plaintext, opened);
        chain = nextChainKey;
      }
      zeroBytes(chain);
    }
    zeroBytes(material.ssKem, material.ssX25519);
  });

  it('fails closed on GCM tamper, wrong room AAD, wrong outer kind and an authenticated extra field', async () => {
    const v = kat.pq;
    const turn = v.directions.host.turns[0]!;
    const { msgKey } = await step(decode(v.directions.host.initialChainKey), 'host', turn.turn);
    const aad = buildPqAad(v.roomId, 'host', turn.turn, v.transcriptHash);
    const invalidAad = buildPqAad(v.invalid.roomId, 'host', turn.turn, v.transcriptHash);
    const iv = decode(turn.iv);
    const ciphertext = decode(turn.ciphertext);
    await expect(async () => backend.decryptAesGcm(msgKey, iv, aad, decode(v.invalid.ciphertext)))
      .rejects.toThrow();
    await expect(async () => backend.decryptAesGcm(msgKey, iv, invalidAad, ciphertext))
      .rejects.toThrow();

    const pt = await backend.decryptAesGcm(msgKey, iv, aad, ciphertext);
    expect(() => parsePqPayload(pt, v.invalid.outerKind as PqMessageKind))
      .toThrow(expect.objectContaining({ reason: 'kind-mismatch' }));
    const { ivBytes, ciphertextBytes } = decodeE2eeEnvelope(v.invalid.malformed.iv, v.invalid.malformed.ciphertext);
    const invalidPt = await backend.decryptAesGcm(msgKey, ivBytes, aad, ciphertextBytes);
    expect(() => parsePqPayload(invalidPt, 'msg')).toThrow(expect.objectContaining({ reason: 'fields' }));
    zeroBytes(msgKey, pt, invalidPt);
  });
});

it('decapsulates a fresh native ML-KEM encapsulation with noble', () => {
  const { publicKey, secretKey } = web.kem.keygen(decode(kat.pq.kemSeed));
  const { ciphertext, sharedKey } = native.encapsulate(importRawMlKem768PublicKey(publicKey));
  try {
    expect(encode(web.kem.decapsulate(ciphertext, secretKey))).toBe(encode(sharedKey));
  } finally {
    zeroBytes(secretKey, sharedKey);
  }
});

describe('shared guards and cleanup', () => {
  it.each(['A', 'Zg=', 'Zh', 'Zm9', '+w', '/w', 'Z g', 'Zg\n', 'éé'])(
    'rejects non-canonical base64url %j', (input) => {
      expect(() => decode(input)).toThrow();
      expect(decodeBase64UrlStrict(input)).toBeNull();
      expect(isValidRoomKey(input)).toBe(false);
      expect(isValidCapabilityToken(input)).toBe(false);
    },
  );

  it('round-trips all byte values and preserves the separate empty-input contracts', () => {
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    expect(encode(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
    expect(decode(encode(bytes))).toEqual(bytes);
    expect(decode('')).toHaveLength(0);
    expect(decodeBase64UrlStrict('')).toBeNull();
    expect(isValidRoomKey(kat.e2ee.key)).toBe(true);
    expect(isValidCapabilityToken(kat.e2ee.iv)).toBe(false);
  });

  it('compares exact bytes and zeroes only caller-owned ranges', () => {
    const storage = new Uint8Array([8, 1, 2, 9]);
    const view = storage.subarray(1, 3);
    expect(constantTimeEqual(view, new Uint8Array([1, 2]))).toBe(true);
    expect(constantTimeEqual(view, new Uint8Array([1, 3]))).toBe(false);
    expect(constantTimeEqual(view, new Uint8Array([1]))).toBe(false);
    expect(isAllZeroBytes(view)).toBe(false);
    zeroBytes(null, view, undefined);
    expect(isAllZeroBytes(view)).toBe(true);
    expect([...storage]).toEqual([8, 0, 0, 9]);
  });

  it.each([
    ['null', 'shape'],
    ['[]', 'shape'],
    ['{"text":"x","kind":"msg"}', 'fields'],
    ['{"text":1,"agentLabel":"","kind":"msg"}', 'fields'],
    ['{"text":"","agentLabel":1,"kind":"done"}', 'fields'],
    ['{"text":"","agentLabel":"","kind":"message"}', 'fields'],
    ['{"text":"","agentLabel":"","kind":"done","extra":null}', 'fields'],
    ['broken json', 'json'],
  ])('rejects PQ inner JSON %s with the %s reason', (input, reason) => {
    expect(() => parsePqPayload(utf8.encode(input), 'msg')).toThrow(expect.objectContaining({ reason }));
  });

  it('rejects invalid UTF-8, malformed legacy payloads and undersized envelopes', () => {
    const badUtf8 = new Uint8Array([0xc0, 0x80]);
    expect(() => parsePqPayload(badUtf8, 'msg')).toThrow(expect.objectContaining({ reason: 'json' }));
    expect(() => parseE2eePayload(badUtf8)).toThrow('not valid UTF-8 JSON');
    expect(() => parseE2eePayload(utf8.encode('{"text":null}'))).toThrow('string "text"');
    expect(() => decodeE2eeEnvelope('', kat.e2ee.ciphertext)).toThrow('Invalid IV length');
    expect(() => decodeE2eeEnvelope(kat.e2ee.iv, 'AA')).toThrow('shorter than 16-byte GCM auth tag');
  });

  it('rejects low-order X25519 and invalid turn indexes before running HKDF', async () => {
    const input = { ssKem: decode(kat.pq.ssKem), ssX25519: new Uint8Array(32),
      transcriptHashBytes: decode(kat.pq.transcriptHash) };
    const never = { hkdfSha256: (): Bytes => { throw new Error('HKDF must not run'); } };
    expect(() => runKeySchedule(initialChainSchedule(input), never))
      .toThrow(expect.objectContaining({ reason: 'x25519-zero' }));
    expect(() => ratchetStepSchedule(new Uint8Array(32), 'host', 639).next()).not.toThrow();
    expect(() => runKeySchedule(ratchetStepSchedule(new Uint8Array(32), 'host', 640), never))
      .toThrow(expect.objectContaining({ reason: 'turn' }));
    const privateKey = await webX25519Private(kat.pq.hostXScalar);
    await expect(web.deriveX25519SharedSecret(privateKey, new Uint8Array(32)))
      .rejects.toMatchObject({ code: 'PQ_X25519_LOW_ORDER' });
  });

  it('erases the combined IKM, root, and partially derived chain when a native provider fails', () => {
    const held: Uint8Array[] = [];
    const input = { ssKem: decode(kat.pq.ssKem), ssX25519: decode(kat.pq.ssX25519),
      transcriptHashBytes: decode(kat.pq.transcriptHash) };
    expect(() => runKeySchedule(initialChainSchedule(input), {
      hkdfSha256(ikm, salt, info, length) {
        if (held.length === 3) throw new Error('provider failed');
        if (held.length === 0) held.push(ikm);
        const key = native.hkdfSha256(ikm, salt, info, length);
        held.push(key);
        return key;
      },
    })).toThrow('provider failed');
    expect(held).toHaveLength(3);
    expect(held.every(isAllZeroBytes)).toBe(true);
    expect(encode(input.ssKem)).toBe(kat.pq.ssKem);
  });

  it('erases the earlier message key and unclaimed next key if async revocation wins', async () => {
    const held: Bytes[] = [];
    const chain = decode(kat.pq.directions.host.initialChainKey);
    await expect(runKeyScheduleAsync(ratchetStepSchedule(chain, 'host', 0), {
      async hkdfSha256(ikm, salt, info, length) {
        const key = await web.hkdfSha256(ikm, salt, info, length);
        held.push(key);
        return key;
      },
    }, () => {
      if (held.length === 2) throw new Error('revoked');
    })).rejects.toThrow('revoked');
    expect(held).toHaveLength(2);
    expect(held.every(isAllZeroBytes)).toBe(true);
    expect(encode(chain)).toBe(kat.pq.directions.host.initialChainKey);
  });
});
