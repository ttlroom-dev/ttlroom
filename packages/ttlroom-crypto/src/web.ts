import { isAllZeroBytes, zeroBytes } from './bytes.js';
import { decodeDoorSignature } from './door.js';
import { GCM_TAG_BYTE_LENGTH, KEY_BYTE_LENGTH } from './e2ee.js';
import { PQ_SHARED_SECRET_BYTES, PQ_X25519_PUBLIC_KEY_BYTES } from './pq.js';
import type { CryptoProvider } from './provider.js';
import { PqCryptoError } from './errors.js';

export { PqCryptoError, type PqCryptoErrorCode } from './errors.js';


function getCrypto(): Crypto {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is unavailable in this environment');
  }
  return globalThis.crypto;
}

function toArrayBufferView(bytes: Uint8Array): { bytes: Uint8Array<ArrayBuffer>; copied: boolean } {
  if (bytes.buffer instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength), copied: false };
  }
  return { bytes: Uint8Array.from(bytes), copied: true };
}

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number,
  assertActive?: () => void,
): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = getCrypto().subtle;
  const ikmView = Uint8Array.from(ikm);
  const saltView = Uint8Array.from(salt);
  const infoView = Uint8Array.from(info);
  try {
    const baseKey = await subtle.importKey('raw', ikmView, 'HKDF', false, ['deriveBits']);
    assertActive?.();
    const bits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltView,
        info: infoView,
      },
      baseKey,
      lengthBytes * 8,
    );
    const derived = new Uint8Array(bits);
    try {
      assertActive?.();
      return derived;
    } catch (err) {
      zeroBytes(derived);
      throw err;
    }
  } finally {
    zeroBytes(ikmView);
    zeroBytes(saltView);
    zeroBytes(infoView);
  }
}

async function generateX25519KeyPair(assertActive?: () => void): Promise<{
  privateKey: CryptoKey;
  publicKeyRaw: Uint8Array<ArrayBuffer>;
}> {
  const subtle = getCrypto().subtle;
  const kp = (await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits'])) as CryptoKeyPair;
  assertActive?.();
  const rawBuf = await subtle.exportKey('raw', kp.publicKey);
  assertActive?.();
  const publicKeyRaw = new Uint8Array(rawBuf);
  if (publicKeyRaw.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError('PQ_INVALID_ENCODING', 'Exported X25519 public key must be 32 bytes');
  }
  return { privateKey: kp.privateKey, publicKeyRaw };
}

async function deriveX25519SharedSecret(
  privateKey: CryptoKey,
  peerPublicKeyRaw: Uint8Array,
  assertActive?: () => void,
): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = getCrypto().subtle;
  const peerKeyView = Uint8Array.from(peerPublicKeyRaw);
  let peerCryptoKey: CryptoKey;
  try {
    peerCryptoKey = await subtle.importKey('raw', peerKeyView, { name: 'X25519' }, false, []);
  } catch (err) {
    throw new PqCryptoError(
      'PQ_INVALID_ENCODING',
      `Invalid X25519 public key: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  assertActive?.();
  let bits: ArrayBuffer;
  try {
    bits = await subtle.deriveBits({ name: 'X25519', public: peerCryptoKey }, privateKey, 256);
  } catch {
    throw new PqCryptoError(
      'PQ_X25519_LOW_ORDER',
      'X25519 key agreement failed (low-order or invalid peer public key)',
    );
  }
  const ss = new Uint8Array(bits);
  try {
    assertActive?.();
  } catch (err) {
    zeroBytes(ss);
    throw err;
  }
  if (ss.byteLength !== PQ_SHARED_SECRET_BYTES || isAllZeroBytes(ss)) {
    zeroBytes(ss);
    throw new PqCryptoError(
      'PQ_X25519_LOW_ORDER',
      'X25519 shared secret is all-zero (RFC 7748 contributory check failed)',
    );
  }
  return ss;
}

async function aesGcm(
  operation: 'encrypt' | 'decrypt',
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  input: Uint8Array,
  assertActive?: () => void,
): Promise<Uint8Array<ArrayBuffer>> {
  if (key.byteLength !== KEY_BYTE_LENGTH) throw new Error('AES-256-GCM requires a 32-byte key');
  const subtle = getCrypto().subtle;
  const keyView = toArrayBufferView(key);
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await subtle.importKey('raw', keyView.bytes, 'AES-GCM', false, [operation]);
  } finally {
    if (keyView.copied) zeroBytes(keyView.bytes);
  }
  assertActive?.();
  const inputView = toArrayBufferView(input);
  try {
    const result = await subtle[operation]({
      name: 'AES-GCM',
      iv: toArrayBufferView(iv).bytes,
      additionalData: toArrayBufferView(aad).bytes,
      tagLength: GCM_TAG_BYTE_LENGTH * 8,
    }, cryptoKey, inputView.bytes);
    return new Uint8Array(result);
  } finally {
    if (inputView.copied) zeroBytes(inputView.bytes);
  }
}

export const webCrypto = {
  randomBytes(length) {
    return getCrypto().getRandomValues(new Uint8Array(length));
  },
  async sha256(input) {
    const view = toArrayBufferView(input);
    try {
      return new Uint8Array(await getCrypto().subtle.digest('SHA-256', view.bytes));
    } finally {
      if (view.copied) zeroBytes(view.bytes);
    }
  },
  hkdfSha256,
  encryptAesGcm(key, iv, aad, plaintext, assertActive?: () => void) {
    return aesGcm('encrypt', key, iv, aad, plaintext, assertActive);
  },
  decryptAesGcm(key, iv, aad, ciphertext, assertActive?: () => void) {
    return aesGcm('decrypt', key, iv, aad, ciphertext, assertActive);
  },
  generateX25519KeyPair,
  deriveX25519SharedSecret,
} satisfies CryptoProvider<Promise<Uint8Array<ArrayBuffer>>> & Record<string, unknown>;

/** The browser application supplies its ML-KEM implementation (e.g. noble). */
export interface MlKem768 {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array, message?: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export function createWebPqProvider(kem: MlKem768) {
  return { ...webCrypto, kem };
}

export async function verifyDoor(pk: string, preimage: Uint8Array, sig: string): Promise<boolean> {
  const decoded = decodeDoorSignature(pk, sig);
  if (!decoded) return false;
  const subtle = getCrypto().subtle;
  try {
    const key = await subtle.importKey('raw', decoded.publicKey, 'Ed25519', false, ['verify']);
    return await subtle.verify('Ed25519', key, decoded.signature, toArrayBufferView(preimage).bytes);
  } catch (error) {
    if (error instanceof Error && error.name === 'DataError') return false;
    throw error;
  }
}

/** RFC 8032 §7.1, test 2. Some engines reject empty messages even when they verify door signatures. */
export async function supportsWebCryptoEd25519(): Promise<boolean> {
  try {
    return await verifyDoor(
      'PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw',
      new Uint8Array([0x72]),
      'kqAJqfDUyrhyDoILX2QlQKKye1QWUD-Ps3YiI-vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA',
    );
  } catch {
    return false;
  }
}
