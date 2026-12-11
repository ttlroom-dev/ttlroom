/** Runtime primitives; the Node adapter is synchronous, the Web adapter asynchronous. */
export interface CryptoProvider<Result extends Uint8Array<ArrayBuffer> | Promise<Uint8Array<ArrayBuffer>>> {
  randomBytes(length: number): Uint8Array<ArrayBuffer>;
  sha256(input: Uint8Array): Result;
  hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number,
    assertActive?: () => void): Result;
  encryptAesGcm(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, plaintext: Uint8Array,
    assertActive?: () => void): Result;
  /** The input ends with a 16-byte tag. Never return unauthenticated plaintext. */
  decryptAesGcm(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array,
    assertActive?: () => void): Result;
}
