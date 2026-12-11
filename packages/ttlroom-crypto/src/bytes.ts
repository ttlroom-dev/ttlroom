const B64U_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64U_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64U_ALPHABET.length; i += 1) {
  B64U_LOOKUP[B64U_ALPHABET.charCodeAt(i)] = i;
}

const BASE64URL_STRICT_RE = /^[A-Za-z0-9_-]+$/;

export function bytesToBase64Url(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) {
    return '';
  }

  let out = '';
  let i = 0;
  while (i + 2 < len) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64U_ALPHABET[(n >>> 18) & 63]! +
      B64U_ALPHABET[(n >>> 12) & 63]! +
      B64U_ALPHABET[(n >>> 6) & 63]! +
      B64U_ALPHABET[n & 63]!;
    i += 3;
  }

  const remaining = len - i;
  if (remaining === 1) {
    const n = bytes[i]! << 16;
    out += B64U_ALPHABET[(n >>> 18) & 63]! + B64U_ALPHABET[(n >>> 12) & 63]!;
  } else if (remaining === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      B64U_ALPHABET[(n >>> 18) & 63]! +
      B64U_ALPHABET[(n >>> 12) & 63]! +
      B64U_ALPHABET[(n >>> 6) & 63]!;
  }

  return out;
}

function decodeBase64UrlChar(str: string, index: number): number {
  const code = str.charCodeAt(index);
  if (code >= 128) {
    throw new Error(`Invalid base64url character at index ${index}`);
  }
  const value = B64U_LOOKUP[code];
  if (value === undefined || value < 0) {
    throw new Error(`Invalid base64url character at index ${index}`);
  }
  return value;
}

/**
 * Strictly decodes canonical unpadded base64url.
 * Rejects whitespace, `=` padding, non-base64url characters, and non-canonical trailing bits
 * by verifying that canonical re-encoding matches the original input byte-for-byte.
 */
export function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== 'string') {
    throw new Error('Base64url input must be a string');
  }
  if (input.length === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  if (input.length % 4 === 1) {
    throw new Error('Invalid base64url string length');
  }
  if (!BASE64URL_STRICT_RE.test(input)) {
    throw new Error('Invalid base64url characters (whitespace, padding, or non-base64url)');
  }

  const outputLen = Math.floor((input.length * 3) / 4);
  const out = new Uint8Array(new ArrayBuffer(outputLen));
  let outIdx = 0;

  let i = 0;
  while (i < input.length) {
    const remaining = input.length - i;
    const c0 = decodeBase64UrlChar(input, i);
    const c1 = decodeBase64UrlChar(input, i + 1);

    if (remaining === 2) {
      out[outIdx++] = (c0 << 2) | (c1 >>> 4);
      break;
    }

    const c2 = decodeBase64UrlChar(input, i + 2);
    if (remaining === 3) {
      out[outIdx++] = (c0 << 2) | (c1 >>> 4);
      out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
      break;
    }

    const c3 = decodeBase64UrlChar(input, i + 3);
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
    out[outIdx++] = ((c2 & 0x03) << 6) | c3;
    i += 4;
  }

  if (bytesToBase64Url(out) !== input) {
    zeroBytes(out);
    throw new Error('Non-canonical base64url encoding (unused trailing bits must be zero)');
  }

  return out;
}

/**
 * Decodes a non-empty canonical unpadded base64url string, returning null on any failure.
 */
export function decodeBase64UrlStrict(input: string): Uint8Array<ArrayBuffer> | null {
  if (typeof input !== 'string' || input.length === 0) {
    return null;
  }
  try {
    return base64UrlToBytes(input);
  } catch {
    return null;
  }
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** Overwrite caller-owned byte views in place. */
export function zeroBytes(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const bytes of buffers) bytes?.fill(0);
}

/** Compares all bytes of equal-length inputs without an early exit. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function isAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}
