import crypto from 'node:crypto';
import * as contact from './contact.js';
import { zeroBytes } from './bytes.js';
import {
  decodeDoorSignature, doorPolicyBytes, isValidDoorBytes32, isValidDoorHostToken, isValidDoorOrigin, type DoorDescriptor,
} from './door.js';
import { GCM_TAG_BYTE_LENGTH } from './e2ee.js';
import { PQ_ML_KEM_768_EK_BYTES, PQ_X25519_PUBLIC_KEY_BYTES } from './pq.js';
import type { CryptoProvider } from './provider.js';
import { PqCryptoError } from './errors.js';

export { PqCryptoError, type PqCryptoErrorCode } from './errors.js';


/**
 * Node 24 native SPKI DER prefixes for raw public-key interop with
 * `@noble/post-quantum` / WebCrypto (`ttlroom-pq-v1` spec §2).
 */
export const ML_KEM_768_SPKI_PREFIX = Buffer.from(
  '308204b2300b0609608648016503040402038204a100',
  'hex',
);
export const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

export function extractRawMlKem768PublicKey(publicKey: crypto.KeyObject): Buffer {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const expectedLen = ML_KEM_768_SPKI_PREFIX.byteLength + PQ_ML_KEM_768_EK_BYTES;
  if (
    spki.byteLength !== expectedLen ||
    !spki.subarray(0, ML_KEM_768_SPKI_PREFIX.byteLength).equals(ML_KEM_768_SPKI_PREFIX)
  ) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Unexpected ML-KEM-768 SPKI DER structure');
  }
  return Buffer.from(spki.subarray(ML_KEM_768_SPKI_PREFIX.byteLength));
}

export function importRawMlKem768PublicKey(rawPk: Uint8Array): crypto.KeyObject {
  if (rawPk.byteLength !== PQ_ML_KEM_768_EK_BYTES) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `Invalid ML-KEM-768 public key length: expected ${PQ_ML_KEM_768_EK_BYTES} bytes`,
    );
  }
  const spki = Buffer.concat([ML_KEM_768_SPKI_PREFIX, rawPk]);
  try {
    return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid ML-KEM-768 public key bytes');
  } finally {
    zeroBytes(spki);
  }
}

export function extractRawX25519PublicKey(publicKey: crypto.KeyObject): Buffer {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const expectedLen = X25519_SPKI_PREFIX.byteLength + PQ_X25519_PUBLIC_KEY_BYTES;
  if (
    spki.byteLength !== expectedLen ||
    !spki.subarray(0, X25519_SPKI_PREFIX.byteLength).equals(X25519_SPKI_PREFIX)
  ) {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Unexpected X25519 SPKI DER structure');
  }
  return Buffer.from(spki.subarray(X25519_SPKI_PREFIX.byteLength));
}

export function importRawX25519PublicKey(rawPk: Uint8Array): crypto.KeyObject {
  if (rawPk.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError(
      'PQ_INVALID_BUNDLE',
      `Invalid X25519 public key length: expected ${PQ_X25519_PUBLIC_KEY_BYTES} bytes`,
    );
  }
  const spki = Buffer.concat([X25519_SPKI_PREFIX, rawPk]);
  try {
    return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    throw new PqCryptoError('PQ_INVALID_BUNDLE', 'Invalid X25519 public key bytes');
  } finally {
    zeroBytes(spki);
  }
}

export const nodeCrypto = {
  randomBytes: crypto.randomBytes,
  sha256(input) {
    return crypto.createHash('sha256').update(input).digest();
  },
  hkdfSha256(ikm, salt, info, length) {
    return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, length));
  },
  encryptAesGcm(key, iv, aad, plaintext) {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_BYTE_LENGTH });
    cipher.setAAD(aad);
    return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  },
  decryptAesGcm(key, iv, aad, ciphertext) {
    if (ciphertext.byteLength < GCM_TAG_BYTE_LENGTH) throw new Error('Missing GCM authentication tag');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_BYTE_LENGTH });
    decipher.setAAD(aad);
    decipher.setAuthTag(ciphertext.subarray(-GCM_TAG_BYTE_LENGTH));
    const unauthenticated = decipher.update(ciphertext.subarray(0, -GCM_TAG_BYTE_LENGTH));
    let final: Buffer | undefined;
    try {
      final = decipher.final();
      return Buffer.concat([unauthenticated, final]);
    } finally {
      zeroBytes(unauthenticated, final);
    }
  },
  generateKemKeyPair() {
    return crypto.generateKeyPairSync('ml-kem-768');
  },
  generateX25519KeyPair() {
    return crypto.generateKeyPairSync('x25519');
  },
  encapsulate: crypto.encapsulate,
  decapsulate: crypto.decapsulate,
  diffieHellman: crypto.diffieHellman,
} satisfies CryptoProvider<Buffer<ArrayBuffer>> & Record<string, unknown>;

const ed25519SpkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');

export function extractRawEd25519PublicKey(publicKey: crypto.KeyObject): Buffer {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (spki.length !== ed25519SpkiPrefix.length + 32 ||
      !spki.subarray(0, ed25519SpkiPrefix.length).equals(ed25519SpkiPrefix)) {
    throw new Error('Unexpected Ed25519 SPKI DER structure');
  }
  return Buffer.from(spki.subarray(ed25519SpkiPrefix.length));
}

export function generateDoorKeyPair(): { privateKeyPem: string; pk: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    pk: extractRawEd25519PublicKey(publicKey).toString('base64url'),
  };
}

export function signDoor(privateKeyPem: string, preimage: Uint8Array): string {
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Expected Ed25519 private key');
  return crypto.sign(null, preimage, privateKey).toString('base64url');
}

export function verifyDoor(pk: string, preimage: Uint8Array, sig: string): boolean {
  const decoded = decodeDoorSignature(pk, sig);
  if (!decoded) return false;
  const publicKey = crypto.createPublicKey({
    key: Buffer.concat([ed25519SpkiPrefix, decoded.publicKey]), format: 'der', type: 'spki',
  });
  return crypto.verify(null, preimage, publicKey, decoded.signature);
}

export function doorPolicyHashSync(descriptor: DoorDescriptor): string {
  return nodeCrypto.sha256(doorPolicyBytes(descriptor)).toString('base64url');
}

export function doorHostTokenSha256Hex(token: string): string {
  if (!isValidDoorHostToken(token)) throw new Error('Invalid door host token');
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export * from './contact.js';

export function contactHash(bytes: Uint8Array): string {
  return nodeCrypto.sha256(bytes).toString('base64url');
}

export function deriveContactRoute(origin: string, m: string) {
  if (!isValidDoorOrigin(origin) || !contact.isValidContactRouteToken(m)) throw new Error('Invalid contact route');
  return contactHash(Buffer.from(['ttlroom-contact-route-v1', origin, m].join('\n')));
}

export function deriveContactRingVerifier(origin: string, d: string, r: string) {
  if (!isValidDoorOrigin(origin) || !isValidDoorBytes32(d) || !contact.isValidContactRingToken(r)) {
    throw new Error('Invalid contact ring verifier');
  }
  return contactHash(Buffer.from(['ttlroom-contact-ring-v1', origin, d, r].join('\n')));
}

export function equalContactDigests(a: string, b: string) {
  return isValidDoorBytes32(a) && isValidDoorBytes32(b) && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function verifyContactSas(expected: string, entered: string) {
  const full = (s: string) => typeof s === 'string' && /^[a-fA-F0-9]{16}$/.test(s);
  return full(expected) && full(entered) &&
    crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(entered, 'hex'));
}

function contactSignatures<T>(encode: (fields: T) => Uint8Array) {
  return {
    sign: (privateKeyPem: string, fields: T) => signDoor(privateKeyPem, encode(fields)),
    verify(pk: string, fields: T, sig: string) {
      try {
        return verifyDoor(pk, encode(fields), sig);
      } catch {
        return false;
      }
    },
  };
}

const pair = contactSignatures(contact.contactPairPreimage);
export const signContactPair = pair.sign;
export function verifyContactPair(pk: string, fields: contact.ContactPairFields, sig: string) {
  return pair.verify(pk, fields, sig) && pk === (fields.role === 'initiator' ? fields.initiatorPk : fields.joinerPk);
}

export const { sign: signContactRing, verify: verifyContactRing } = contactSignatures(contact.contactRingPreimage);
const accept = contactSignatures(contact.contactAcceptPreimage);
export const signContactAccept = accept.sign;
export function verifyContactAccept(pk: string, fields: contact.ContactAcceptFields, sig: string,
  requestedTtlSeconds: number) {
  return contact.isContactTtl(requestedTtlSeconds) && accept.verify(pk, fields, sig) &&
    fields.effectiveTtlSeconds <= requestedTtlSeconds;
}

export const { sign: signContactProof, verify: verifyContactProof } = contactSignatures(contact.contactProofPreimage);
