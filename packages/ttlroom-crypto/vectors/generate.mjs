// Independent reference generator. Every byte of key material here is public test data.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const utf8 = (text) => Buffer.from(text, 'utf8');
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const seq = (length, start) => Buffer.from(Array.from({ length }, (_, i) => start + i));
const sha = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();
const hkdf = (ikm, salt, info) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));
const seal = (key, iv, aad, plaintext) => {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
};
const tamper = (bytes) => {
  const copy = Buffer.from(bytes);
  copy[copy.length - 1] ^= 1;
  return b64(copy);
};

const roomId = 'rm_PublicTestVector0001';
const legacyKey = Buffer.alloc(32);
const legacyIv = seq(12, 0);
const legacyPayload = { text: 'line 1\nline 2 🌱', agent: 'demo', ts: 0 };
const legacyAad = utf8(roomId + ':host:msg');
const legacyCiphertext = seal(legacyKey, legacyIv, legacyAad, utf8(JSON.stringify(legacyPayload)));
const kemSeed = seq(64, 0);
const kemEntropy = seq(32, 64);
const { publicKey: hostKemPk, secretKey: kemPrivate } = ml_kem768.keygen(kemSeed);
const { cipherText: guestKemCt, sharedSecret: ssKem } = ml_kem768.encapsulate(hostKemPk, kemEntropy);
const nativeKem = crypto.createPrivateKey({ key: kemSeed, format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });
assert.deepEqual(crypto.decapsulate(nativeKem, guestKemCt), Buffer.from(ssKem));

const xPrivate = (raw) => crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]),
  format: 'der', type: 'pkcs8',
});
const hostXScalar = seq(32, 96);
const guestXScalar = seq(32, 128);
const hostX = xPrivate(hostXScalar);
const guestX = xPrivate(guestXScalar);
const xPublic = (key) => crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
const hostX25519Pk = xPublic(hostX);
const guestX25519Pk = xPublic(guestX);
const ssX25519 = crypto.diffieHellman({ privateKey: hostX, publicKey: crypto.createPublicKey(guestX) });
const pin = sha(utf8('ttlroom-pq-v1:host-pk:'), hostKemPk, hostX25519Pk);
const hash = sha(utf8('ttlroom-pq-v1:transcript:' + roomId), Buffer.of(0),
  hostKemPk, hostX25519Pk, guestKemCt, guestX25519Pk);
const sas = hash.subarray(0, 8).toString('hex').toUpperCase().match(/.{4}/g).join(' ');
const root = hkdf(Buffer.concat([ssKem, ssX25519]), hash, 'ttlroom-pq-v1:root');

const directions = Object.fromEntries(['host', 'guest'].map((role, dir) => {
  const initial = hkdf(hash, root, 'ttlroom-pq-v1:chain:' + role);
  let chain = initial;
  const turns = [0, 1, 2].map((turn) => {
    const index = Buffer.alloc(4);
    index.writeUInt32BE(turn);
    const key = hkdf(index, chain, 'ttlroom-pq-v1:msg:' + role);
    chain = hkdf(index, chain, 'ttlroom-pq-v1:next:' + role);
    const aad = utf8(['ttlroom-pq-v1:aad', roomId, role, turn, b64(hash)].join(':'));
    const iv = seq(12, 16 + (dir * 3 + turn) * 12);
    const payload = { text: [role, '\n🌱', 'complete'][turn], agentLabel: role, kind: turn < 2 ? 'msg' : 'done' };
    const ciphertext = seal(key, iv, aad, utf8(JSON.stringify(payload)));
    return {
      turn, aad: b64(aad), iv: b64(iv), msgKey: b64(key), nextChainKey: b64(chain),
      payload, ciphertext: b64(ciphertext),
    };
  });
  return [role, { initialChainKey: b64(initial), turns }];
}));

const host0 = directions.host.turns[0];
const invalidIv = seq(12, 100);
const invalidInner = utf8(JSON.stringify({ text: 'x', agentLabel: '', kind: 'msg', extra: true }));
const malformed = seal(Buffer.from(host0.msgKey, 'base64url'), invalidIv,
  Buffer.from(host0.aad, 'base64url'), invalidInner);
const vectors = {
  e2ee: {
    roomId, role: 'host', kind: 'msg', key: b64(legacyKey), iv: b64(legacyIv),
    aad: b64(legacyAad), payload: legacyPayload, ciphertext: b64(legacyCiphertext),
    invalid: { ciphertext: tamper(legacyCiphertext), role: 'guest' },
  },
  pq: {
    roomId, kemSeed: b64(kemSeed), kemEntropy: b64(kemEntropy), hostKemPk: b64(hostKemPk),
    hostXScalar: b64(hostXScalar), guestXScalar: b64(guestXScalar), hostX25519Pk: b64(hostX25519Pk),
    guestKemCt: b64(guestKemCt), guestX25519Pk: b64(guestX25519Pk), ssKem: b64(ssKem), ssX25519: b64(ssX25519),
    pin: b64(pin), transcriptHash: b64(hash), sas, rootKey: b64(root), directions,
    invalid: {
      pin: tamper(pin), transcriptHash: tamper(hash), ciphertext: tamper(Buffer.from(host0.ciphertext, 'base64url')),
      roomId: 'rm_PublicTestVector0002', outerKind: 'done',
      malformed: { iv: b64(invalidIv), ciphertext: b64(malformed) },
    },
  },
};
kemPrivate.fill(0);
writeFileSync(new URL('ttlroom-v1.json', import.meta.url), JSON.stringify(vectors, null, 2) + '\n');
