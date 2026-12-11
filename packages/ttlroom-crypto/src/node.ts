import crypto from 'node:crypto';
import { zeroBytes } from './bytes.js';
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
