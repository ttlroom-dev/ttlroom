// SPDX-License-Identifier: LicenseRef-MITNC-1.0
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import * as c from '../src/index.js';
import * as n from '../src/node.js';
import v from '../vectors/contact-v1.json' with { type: 'json' };

function pem(seed: string) {
  const key = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'base64url')]);
  return crypto.createPrivateKey({ key, format: 'der', type: 'pkcs8' }).export({ format: 'pem', type: 'pkcs8' }).toString();
}

const a = pem(v.initiatorSeed);
const j = pem(v.joinerSeed);
const pair = v.pairInitiator.fields as c.ContactPairFields;
const ring = v.ring.fields as c.ContactRingFields;
const accept = v.accept.fields as c.ContactAcceptFields;
const proof = v.proof.fields;
const { origin, initiatorPk, joinerPk } = pair;

it('pins legacy fixture bytes at c9713797', () => {
  const hash = (name: string) => crypto.hash('sha256', readFileSync(new URL('../vectors/' + name, import.meta.url)));
  expect(hash('ttlroom-v1.json')).toBe('0d365306ff8863c41fd9d44bfaf4419646e8277f87ade96c95d41dd2273f56a0');
  expect(hash('door-v1.json')).toBe('7ff58abd8ae10b5f46c4f7812b71a184a107d665e8e7ca8ea2b74d7581df5b01');
});

it('derives directional bearers and rejects malformed tokens and digests', () => {
  for (const { m, r, d, v: verifier } of [v.toInitiator, v.toJoiner]) {
    expect(n.deriveContactRoute(origin, m)).toBe(d);
    expect(n.deriveContactRingVerifier(origin, d, r)).toBe(verifier);
    expect(n.equalContactDigests(d, d)).toBe(true);
    expect(n.equalContactDigests(d, verifier)).toBe(false);
    expect(n.equalContactDigests('', '')).toBe(false);
    for (const bad of ['', m + '=', r + '\n', m.slice(5), m.slice(0, -1) + 'B', r.slice(0, -1) + 'B']) {
      expect(() => n.deriveContactRoute(origin, bad)).toThrow();
      expect(() => n.deriveContactRingVerifier(origin, d, bad)).toThrow();
    }
    expect(c.isValidContactRouteToken(r)).toBe(false);
    expect(c.isValidContactRingToken(m)).toBe(false);
  }
  expect(c.isValidContactRouteToken(c.generateContactRouteToken())).toBe(true);
  expect(c.isValidContactRingToken(c.generateContactRingToken())).toBe(true);
});

it('accepts only a bare canonical pairing code', () => {
  expect(c.formatContactPairingCode(v.pairing)).toBe(v.code);
  expect(c.parseContactPairingCode(v.code)).toEqual(v.pairing);
  for (const field of Object.keys(v.pairing) as (keyof typeof v.pairing)[]) {
    for (const suffix of ['\n', '\0', '\x7f']) {
      const bad = { ...v.pairing, [field]: v.pairing[field] + suffix };
      expect(() => c.formatContactPairingCode(bad)).toThrow();
      expect(() => c.parseContactPairingCode(v.code.replace(v.pairing[field], bad[field]))).toThrow();
    }
  }
  for (const s of ['https://', 'ttlroom:', '?', '#', ' ', '\n', '\0', '\t', '\x7f', '.', '=']) {
    expect(() => c.parseContactPairingCode(s + v.code)).toThrow();
    expect(() => c.parseContactPairingCode(v.code + s)).toThrow();
  }
});

it('requires all 64 SAS bits', () => {
  expect(c.formatSasFingerprint(Buffer.from(pair.transcriptHash, 'base64url')).replaceAll(' ', '')).toBe(v.sas);
  expect(n.verifyContactSas(v.sas, v.sas.toLowerCase())).toBe(true);
  for (const s of [v.sas.slice(0, 8), v.sas.slice(1), v.sas + '0', v.sas.slice(0, 8) + '-0000000',
    v.sas + '\n', v.sas + '\0', v.sas.slice(0, 15) + (v.sas.endsWith('0') ? '1' : '0')]) {
    expect(n.verifyContactSas(v.sas, s)).toBe(false);
    expect(n.verifyContactSas(s, v.sas)).toBe(false);
  }
});

function check<T extends object>(fields: T, vector: { preimage: string; hash: string; sig: string },
  encode: (fields: T) => Uint8Array, sign: (key: string, fields: T) => string,
  verify: (pk: string, fields: T, sig: string) => boolean, key: string, pk: string) {
  const bytes = encode(fields);
  expect(Buffer.from(bytes).toString()).toBe(vector.preimage);
  expect(n.contactHash(bytes)).toBe(vector.hash);
  expect(sign(key, fields)).toBe(vector.sig);
  expect(verify(pk, fields, vector.sig)).toBe(true);
  expect(verify(pk === initiatorPk ? joinerPk : initiatorPk, fields, vector.sig)).toBe(false);
  expect(verify(pk, fields, n.signDoor(key, Buffer.from('other-' + vector.preimage)))).toBe(false);
  for (const [name, value] of Object.entries(fields)) {
    if (typeof value !== 'string') continue;
    for (const suffix of ['\n', '\0', '\x7f', '=']) {
      if (name === 'origin' && suffix === '=') continue;
      const bad = { ...fields, [name]: value + suffix };
      expect(() => encode(bad)).toThrow();
      expect(verify(pk, bad, vector.sig)).toBe(false);
    }
  }
}

it('binds PAIR to both directions, role and role key', () => {
  check(pair, v.pairInitiator, c.contactPairPreimage, n.signContactPair, n.verifyContactPair, a, initiatorPk);
  const other = v.pairJoiner.fields as c.ContactPairFields;
  check(other, v.pairJoiner, c.contactPairPreimage, n.signContactPair, n.verifyContactPair, j, joinerPk);
  expect(other).toEqual({ ...pair, role: 'joiner' });
  expect(n.verifyContactPair(initiatorPk, other, n.signContactPair(a, other))).toBe(false);
  expect(n.verifyContactPair(initiatorPk, { ...pair, toJoinerV: pair.toInitiatorV }, v.pairInitiator.sig)).toBe(false);
});

it('binds RING to origin and checks both inclusive clock boundaries', () => {
  check(ring, v.ring, c.contactRingPreimage, n.signContactRing, n.verifyContactRing, a, initiatorPk);
  expect(ring.d).toBe(v.toJoiner.d);
  expect(pair.toInitiatorD).toBe(v.toInitiator.d);
  expect(pair.toInitiatorV).toBe(v.toInitiator.v);
  expect(pair.toJoinerD).toBe(v.toJoiner.d);
  expect(pair.toJoinerV).toBe(v.toJoiner.v);
  expect(n.verifyContactRing(initiatorPk, { ...ring, origin: 'https://other.example' }, v.ring.sig)).toBe(false);
  for (const delta of [-120001, -120000, 120000, 120001]) {
    expect(c.isContactRingFresh(ring.issuedAtMs + delta, ring.issuedAtMs)).toBe(Math.abs(delta) <= 120000);
  }
  for (const issuedAtMs of [-1, 0.5, 2 ** 53, NaN]) expect(() => c.contactRingPreimage({ ...ring, issuedAtMs })).toThrow();
  expect(() => c.contactRingPreimage({ ...ring, ttlSeconds: 600 as c.ContactTtl })).toThrow();
});

it('rejects even correctly signed TTL increases and invalid limits', () => {
  expect(accept.ringHash).toBe(v.ring.hash);
  check(accept, v.accept, c.contactAcceptPreimage, n.signContactAccept,
    (pk, f, sig) => n.verifyContactAccept(pk, f, sig, ring.ttlSeconds), j, joinerPk);
  const longer = { ...accept, effectiveTtlSeconds: 3600 } as const;
  expect(n.verifyContactAccept(joinerPk, longer, n.signContactAccept(j, longer), ring.ttlSeconds)).toBe(false);
  expect(n.verifyContactAccept(joinerPk, accept, v.accept.sig, 1000)).toBe(false);
  for (const change of [{ effectiveTtlSeconds: 600 }, { maxTurns: 80 }, { maxEnvelopeBytes: 16384 }]) {
    expect(() => c.contactAcceptPreimage({ ...accept, ...change } as c.ContactAcceptFields)).toThrow();
  }
});

it('requires canonical 64-byte PROOF signatures', () => {
  expect(proof.acceptHash).toBe(v.accept.hash);
  check(proof, v.proof, c.contactProofPreimage, n.signContactProof, n.verifyContactProof, a, initiatorPk);
  const { sig } = v.proof;
  const alias = sig.slice(0, -1) + 'BRhx'['AQgw'.indexOf(sig.at(-1)!)];
  expect(Buffer.from(alias, 'base64url')).toEqual(Buffer.from(sig, 'base64url'));
  for (const bad of [alias, sig + '==', sig.slice(1), sig + 'A', sig + '\n']) {
    expect(n.verifyContactProof(initiatorPk, proof, bad)).toBe(false);
  }
});
