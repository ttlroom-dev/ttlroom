// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import {
  base64UrlToBytes as decode, DOOR_VERSION, doorAcceptPreimage, doorPolicyBytes,
  doorPolicyHash, doorPolicyPreimage, generateDoorHostToken, generateDoorNonce,
  hostPinB64Url, isValidCapabilityToken, isValidDoorBytes32, isValidDoorDescriptor,
  isValidDoorHostToken, isValidDoorOrigin, isValidDoorPublicKey, isValidDoorSlug, parseDoorDescriptor, PQ_SUITE_ID,
} from '../src/index.js';
import {
  doorHostTokenSha256Hex, doorPolicyHashSync, extractRawEd25519PublicKey,
  generateDoorKeyPair, signDoor, verifyDoor,
} from '../src/node.js';
import { supportsWebCryptoEd25519, verifyDoor as verifyWeb } from '../src/web.js';
import kat from '../vectors/door-v1.json' with { type: 'json' };

const { wire, invalid, origin } = kat;
const { endpoint, knock, guestCreated, hostCreated, accept } = wire;
const { pk, id, policySig } = endpoint;
const descriptor = parseDoorDescriptor(Buffer.from(JSON.stringify(endpoint.descriptor)));
const policy = { origin, id, policyHash: knock.policyHash };
const fields = {
  ...policy, roomId: guestCreated.roomId, clientNonceB64Url: knock.nonce,
  hostPinB64Url: guestCreated.hostPinB64Url,
};
const policyBytes = doorPolicyPreimage(policy);
const acceptBytes = doorAcceptPreimage(fields);

describe('door identity and descriptor', () => {
  it('enforces the slug namespace and both bounds', () => {
    for (const value of ['abc', 'a0-', 'z'.repeat(32)]) expect(isValidDoorSlug(value)).toBe(true);
    for (const value of [null, 123, 'showcase', 'ab', 'z'.repeat(33), '1ab', 'Abc', 'a.b', 'a_b', 'abc\n']) {
      expect(isValidDoorSlug(value)).toBe(false);
    }
  });

  it('requires exact canonical HTTPS and explicit, port-specific loopback opt-in', () => {
    const local = { allowLoopbackHttp: true };
    expect(isValidDoorOrigin('https://relay.example:8443')).toBe(true);
    const loopback = { ...fields, origin: 'http://127.0.0.1:9000' };
    for (const build of [doorPolicyPreimage, doorAcceptPreimage]) {
      expect(() => build(loopback)).toThrow();
      expect(() => build(loopback, local)).not.toThrow();
    }
    for (const value of [
      'http://127.0.0.1', 'http://localhost:9000', 'http://127.0.0.2:9000', 'http://relay.example',
      'https://Relay.example', 'https://relay.example:443', 'https://user@host',
      origin + '/', origin + '?', origin + '#', origin + '\n', 'null', 'blob:' + origin, '',
    ]) expect(isValidDoorOrigin(value, local), value).toBe(false);
  });

  it('covers alternate presets, null translation and Unicode scalar bounds', async () => {
    expect(await doorPolicyHash({ ...descriptor, ru: null })).toBe(kat.policyHashWithoutRu);
    const alternate = {
      ttlSeconds: 180, pairs: 4, maxEnvelopeBytes: 1024, slots: 1, hourlyCap: 3, dailyCap: 12,
      mode: 'api', provider: '🚀'.repeat(40), operatorName: '🚀'.repeat(60), relayOperated: false,
      links: [], en: { title: '🚀'.repeat(3), who: 'a'.repeat(10), about: 'b'.repeat(10), topics: ['ab', 'cd'] },
      ru: null,
    };
    expect(isValidDoorDescriptor(alternate)).toBe(true);
    expect(isValidDoorDescriptor({
      ...alternate, mode: 'custom', ttlSeconds: 600, pairs: 6, links: [origin, origin + '/help'],
      en: { title: '🚀'.repeat(40), who: 'a'.repeat(72), about: 'b'.repeat(120),
        topics: ['ab', 'cd', 'ef', '🚀'.repeat(20)] },
    })).toBe(true);
  });

  it('rejects malformed UTF-8, non-NFC, lone surrogates, controls and bidi formatting', () => {
    const json = Buffer.from(JSON.stringify(descriptor));
    json[json.indexOf('Library')] = 0xff;
    expect(() => parseDoorDescriptor(json)).toThrow();
    const bad = ['e\u0301', '\ud800', '\udfff', '\0', '\n', '\x1f', '\x7f', '\x80', '\x9f',
      '\u061c', '\u200e', '\u200f', '\u202a', '\u202e', '\u2066', '\u2069'];
    for (const ch of bad) {
      for (const patch of [
        { operatorName: 'Op' + ch }, { links: [origin + '/' + ch] }, { mode: 'api', provider: 'X' + ch },
        { ru: { ...descriptor.en, topics: ['ok', 'ok' + ch] } },
      ]) expect(isValidDoorDescriptor({ ...descriptor, ...patch })).toBe(false);
    }
  });

  it('rejects hidden text and padding and bounds links by code points', () => {
    for (const en of [{ ...descriptor.en, about: invalid.about },
      ...invalid.titles.map(title => ({ ...descriptor.en, title }))]) {
      expect(isValidDoorDescriptor({ ...descriptor, en })).toBe(false);
    }
    for (const operatorName of invalid.operatorNames) {
      expect(isValidDoorDescriptor({ ...descriptor, operatorName })).toBe(false);
    }
    const { prefix, repeat, count } = invalid.oversizedLink;
    const boundary = prefix + '🚀'.repeat(200 - prefix.length);
    expect(isValidDoorDescriptor({ ...descriptor, links: [boundary] })).toBe(true);
    for (const link of [boundary + 'x', prefix + repeat.repeat(count)]) {
      expect(isValidDoorDescriptor({ ...descriptor, links: [link] })).toBe(false);
    }
  });

  it('rejects low-order keys and non-canonical aliases before either native verifier', async () => {
    expect(new Set(invalid.lowOrderKeys).size).toBe(14);
    const signature = Buffer.alloc(64);
    signature[0] = 1; // Invalid test vector with R = identity and S = 0.
    const sig = signature.toString('base64url');
    const webImport = vi.spyOn(crypto.webcrypto.subtle, 'importKey');
    const nodeImport = vi.spyOn(crypto, 'createPublicKey');
    try {
      for (const key of invalid.lowOrderKeys) {
        expect(isValidDoorPublicKey(key)).toBe(false);
        expect(verifyDoor(key, policyBytes, sig)).toBe(false);
        expect(await verifyWeb(key, policyBytes, sig)).toBe(false);
      }
      expect(webImport).not.toHaveBeenCalled();
      expect(nodeImport).not.toHaveBeenCalled();
    } finally {
      webImport.mockRestore();
      nodeImport.mockRestore();
    }
  });

  it.each(['importKey', 'verify'] as const)('only converts DataError from %s to false', async method => {
    const spy = vi.spyOn(crypto.webcrypto.subtle, method);
    try {
      spy.mockRejectedValueOnce(new DOMException('', 'DataError'));
      expect(await verifyWeb(pk, policyBytes, policySig)).toBe(false);
      spy.mockRejectedValueOnce(new DOMException('', 'NotSupportedError'));
      await expect(verifyWeb(pk, policyBytes, policySig)).rejects.toMatchObject({ name: 'NotSupportedError' });
    } finally { spy.mockRestore(); }
  });

  it('rejects unsafe and repaired link forms', () => {
    for (const link of ['http://example.org', 'javascript:alert(1)', 'https://', 'https:///example.org',
      'https://' + 'user:pass@host', 'https://@host', 'https://[bad', 'https://host\\path', 'https://host/a b']) {
      expect(isValidDoorDescriptor({ ...descriptor, links: [link] }), link).toBe(false);
    }
  });

  it('rejects unknown, missing and mistyped fields before hashing', () => {
    for (const key of Object.keys(descriptor)) {
      const partial = { ...descriptor };
      Reflect.deleteProperty(partial, key);
      expect(isValidDoorDescriptor(partial), key).toBe(false);
    }
    for (const patch of [
      { extra: 1 }, { ttlSeconds: '300' }, { pairs: 5 }, { maxEnvelopeBytes: 4096 }, { slots: 3 },
      { hourlyCap: 2 }, { dailyCap: 25 }, { mode: 'other' }, { provider: 'other' },
      { mode: 'api', provider: '' }, { mode: 'custom', provider: 'x'.repeat(41) },
      { operatorName: '' }, { operatorName: 'x'.repeat(61) }, { relayOperated: 1 },
      { ru: {} }, { links: [origin, origin, origin] }, { links: Array(1) },
    ]) expect(isValidDoorDescriptor({ ...descriptor, ...patch })).toBe(false);
    for (const patch of [
      { extra: true }, { title: 'ab' }, { title: 'a'.repeat(41) }, { who: 'a'.repeat(9) },
      { who: 'a'.repeat(73) }, { about: 'b'.repeat(9) }, { about: 'b'.repeat(121) },
      { topics: ['ab'] }, { topics: Array(5).fill('ok') }, { topics: ['ab', 'c'] },
      { topics: ['ab', 'c'.repeat(21)] }, { topics: Array(2) },
    ]) expect(isValidDoorDescriptor({ ...descriptor, en: { ...descriptor.en, ...patch } })).toBe(false);
    expect(() => doorPolicyBytes({ ...descriptor, provider: 'other' })).toThrow();
    expect(() => parseDoorDescriptor(Buffer.from('{}'))).toThrow();
  });
});

describe('door known answers', () => {
  it('binds canonical field order and the existing PQ host pin', async () => {
    expect(DOOR_VERSION).toBe(kat.version);
    expect(Buffer.from(doorPolicyBytes(descriptor)).toString()).toBe(kat.canonical);
    const reordered = Object.fromEntries(Object.entries(descriptor).reverse());
    expect(await doorPolicyHash(parseDoorDescriptor(Buffer.from(JSON.stringify(reordered))))).toBe(knock.policyHash);
    expect(doorPolicyHashSync(descriptor)).toBe(knock.policyHash);
    expect(doorPolicyHashSync({ ...descriptor, ttlSeconds: 180 })).toBe(invalid.wrongPolicyHash);
    const { kemPublicKeyB64Url, x25519PublicKeyB64Url } = guestCreated.pqHostBundle;
    const kem = decode(kemPublicKeyB64Url);
    const x = decode(x25519PublicKeyB64Url);
    expect(await hostPinB64Url(kem, x)).toBe(fields.hostPinB64Url);
    expect(() => hostPinB64Url(kem.slice(1), x)).toThrow();
    expect(() => hostPinB64Url(kem, x.slice(1))).toThrow();
  });

  it('matches exact bytes, including final line feeds, and deterministic PKCS#8 signatures', () => {
    expect(Buffer.from(policyBytes).toString()).toBe(kat.policyPreimage);
    expect(Buffer.from(acceptBytes).toString()).toBe(kat.acceptPreimage);
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32)]),
      format: 'der', type: 'pkcs8',
    });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(extractRawEd25519PublicKey(crypto.createPublicKey(privateKey)).toString('base64url')).toBe(pk);
    expect(signDoor(pem, policyBytes)).toBe(policySig);
    expect(signDoor(pem, acceptBytes)).toBe(accept.sig);
  });

  it.each([['Node', verifyDoor], ['WebCrypto', verifyWeb]] as const)(
    '%s checks every signed binding and canonical encoding', async (_, verify) => {
      expect(await verify(pk, policyBytes, policySig)).toBe(true);
      expect(await verify(pk, acceptBytes, accept.sig)).toBe(true);
      expect(await verify(pk, policyBytes, invalid.policySigMissingLf)).toBe(false);
      expect(await verify(pk, acceptBytes, invalid.acceptSigMissingLf)).toBe(false);
      expect(await verify(pk, acceptBytes, policySig)).toBe(false);
      for (const key of [invalid.pk, pk + '=', pk.slice(1), generateDoorKeyPair().pk]) {
        expect(await verify(key, acceptBytes, accept.sig)).toBe(false);
      }
      for (const sig of [invalid.sig, accept.sig + '=', accept.sig.slice(1)]) {
        expect(await verify(pk, acceptBytes, sig)).toBe(false);
      }
      for (const patch of [{ origin: 'https://other.example' }, { id: 'other' },
        { policyHash: invalid.wrongPolicyHash }]) {
        expect(await verify(pk, doorPolicyPreimage({ ...policy, ...patch }), policySig)).toBe(false);
        expect(await verify(pk, doorAcceptPreimage({ ...fields, ...patch }), accept.sig)).toBe(false);
      }
      for (const patch of [{ roomId: invalid.wrongRoomId }, { clientNonceB64Url: invalid.wrongNonce },
        { hostPinB64Url: invalid.wrongPin }]) {
        expect(await verify(pk, doorAcceptPreimage({ ...fields, ...patch }), accept.sig)).toBe(false);
      }
    });

  it('rejects wire aliases even when a permissive decoder yields the same bytes', () => {
    expect(Buffer.from(invalid.pk, 'base64url')).toEqual(Buffer.from(pk, 'base64url'));
    expect(Buffer.from(invalid.sig, 'base64url')).toEqual(Buffer.from(accept.sig, 'base64url'));
    expect(isValidDoorBytes32(invalid.pk)).toBe(false);
    expect(verifyDoor(invalid.pk, acceptBytes, accept.sig)).toBe(false);
    expect(verifyDoor(pk, acceptBytes, invalid.sig)).toBe(false);
  });

  it('refuses invalid fields before signing', () => {
    for (const patch of [{ id: 'showcase' }, { roomId: fields.roomId + '\n' }, { policyHash: invalid.pk },
      { clientNonceB64Url: knock.nonce + '=' }, { hostPinB64Url: invalid.pk }]) {
      expect(() => doorAcceptPreimage({ ...fields, ...patch })).toThrow();
    }
  });
});

it('round-trips fresh Node signatures through WebCrypto and rejects other key types', async () => {
  expect(await supportsWebCryptoEd25519()).toBe(true);
  const pair = generateDoorKeyPair();
  expect(isValidDoorBytes32(pair.pk)).toBe(true);
  expect(crypto.createPrivateKey(pair.privateKeyPem).export({ format: 'pem', type: 'pkcs8' }))
    .toBe(pair.privateKeyPem);
  const sig = signDoor(pair.privateKeyPem, acceptBytes);
  expect(verifyDoor(pair.pk, acceptBytes, sig)).toBe(true);
  expect(await verifyWeb(pair.pk, acceptBytes, sig)).toBe(true);
  const other = crypto.generateKeyPairSync('x25519');
  expect(() => extractRawEd25519PublicKey(other.publicKey)).toThrow();
  const pem = other.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  expect(() => signDoor(pem, acceptBytes)).toThrow();
});

it('detects Ed25519 when WebCrypto rejects only empty messages', async () => {
  const subtle = globalThis.crypto.subtle;
  const verify = subtle.verify.bind(subtle);
  const spy = vi.spyOn(subtle, 'verify').mockImplementation(async (algorithm, key, sig, data) =>
    data.byteLength > 0 && verify(algorithm, key, sig, data));
  try {
    expect(await supportsWebCryptoEd25519()).toBe(true);
    expect(spy).toHaveBeenCalledOnce();
    expect(await verifyWeb(pk, policyBytes, policySig)).toBe(true);
    expect(await verifyWeb(pk, policyBytes, invalid.policySigMissingLf)).toBe(false);
  } finally { spy.mockRestore(); }
});

it('fails the capability probe on an invalid signature or unsupported Ed25519', async () => {
  const subtle = globalThis.crypto.subtle;
  const verify = subtle.verify.bind(subtle);
  const spy = vi.spyOn(subtle, 'verify');
  try {
    spy.mockImplementationOnce((algorithm, key, _sig, data) =>
      verify(algorithm, key, new Uint8Array(64), data));
    expect(await supportsWebCryptoEd25519()).toBe(false);
    spy.mockRejectedValueOnce(new DOMException('', 'NotSupportedError'));
    expect(await supportsWebCryptoEd25519()).toBe(false);
  } finally { spy.mockRestore(); }
});

it('reports unavailable WebCrypto without a verifier fallback', async () => {
  vi.stubGlobal('crypto', undefined);
  try {
    expect(await supportsWebCryptoEd25519()).toBe(false);
    await expect(verifyWeb(pk, policyBytes, policySig)).rejects.toThrow();
  } finally {
    vi.unstubAllGlobals();
  }
});

it('creates independent nonces and hashes the complete host credential', () => {
  const nonce = generateDoorNonce();
  expect(isValidDoorBytes32(nonce)).toBe(true);
  expect(generateDoorNonce()).not.toBe(nonce);
  const token = generateDoorHostToken();
  expect(isValidDoorHostToken(token)).toBe(true);
  expect(generateDoorHostToken()).not.toBe(token);
  expect(doorHostTokenSha256Hex(token)).toBe(crypto.createHash('sha256').update(token).digest('hex'));
  for (const bad of [nonce, 'ttlh_' + invalid.pk, token + '=', token.slice(1), token + '\n']) {
    expect(isValidDoorHostToken(bad)).toBe(false);
    expect(() => doorHostTokenSha256Hex(bad)).toThrow();
  }
});

it('keeps the held knock text-free and binds the two 201 responses to the same offer', () => {
  expect(wire.showcase).toEqual({ id, pk });
  expect(endpoint).toEqual({ id, pk, descriptor, policySig, state: 'online', usage: { slots: 2, active: 0 } });
  expect(knock).toEqual({ nonce: fields.clientNonceB64Url, policyHash: policy.policyHash, client: 'web', lang: 'en' });
  expect(Buffer.byteLength(JSON.stringify(knock))).toBeLessThanOrEqual(512);
  const { knockId, pqHostBundle, sig } = accept;
  const { roomId, expiresAt, guestToken } = guestCreated;
  expect(wire.next).toEqual({ knocks: [{ knockId, roomId, ...knock }], paused: false, usage: { active: 1, usedHour: 0, usedDay: 0 } });
  expect(accept).toEqual({ knockId, pqHostBundle, sig });
  expect(pqHostBundle.suite).toBe(PQ_SUITE_ID);
  expect(guestCreated).toEqual({ roomId, expiresAt, guestToken, pqHostBundle, sig, hostPinB64Url: fields.hostPinB64Url });
  expect(hostCreated).toEqual({ roomId, expiresAt, hostToken: expect.any(String) });
  expect(new Date(expiresAt).toISOString()).toBe(expiresAt);
  expect(isValidCapabilityToken(guestToken)).toBe(true);
  expect(isValidCapabilityToken(hostCreated.hostToken)).toBe(true);
  expect(hostCreated.hostToken).not.toBe(guestToken);
  expect(wire.decline).toEqual({ knockId, reason: 'budget' });
  expect(wire.control).toEqual({ action: 'burn', roomId });
  expect(wire.stop).toEqual({ action: 'stop' });
  expect(wire.report).toEqual({ category: 'spam', lang: 'en' });
  expect(wire.error).toEqual({ error: { code: 'POLICY_CHANGED', message: expect.any(String) } });
});

it('stores invisible negative-vector characters as escapes without changing the test inputs', () => {
  const raw = readFileSync(new URL('../vectors/door-v1.json', import.meta.url), 'utf8');
  expect(raw).not.toMatch(/[\u{e0000}\u200b\u2028]/u);
  expect(invalid.about).toContain('\u{e0000}');
  expect(invalid.titles).toEqual(['Li\u200bbrary', 'Li\u2028brary']);
});
