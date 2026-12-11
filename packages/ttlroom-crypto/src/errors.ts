export type PqCryptoErrorCode =
  | 'PQ_HOST_PIN_MISMATCH'
  | 'PQ_INVALID_BUNDLE'
  | 'PQ_TRANSCRIPT_MISMATCH'
  | 'PQ_LOW_ORDER_X25519'
  | 'PQ_RATCHET_REPLAY'
  | 'PQ_RATCHET_OUT_OF_ORDER'
  | 'PQ_RATCHET_LIMIT_EXCEEDED'
  | 'MESSAGE_BYTES_EXCEEDED'
  | 'PAYLOAD_TOO_LARGE'
  | 'PQ_DECRYPT_FAILED'
  | 'PQ_X25519_LOW_ORDER'
  | 'PQ_INVALID_ENCODING'
  | 'PQ_INVALID_SUITE'
  | 'PQ_HANDSHAKE_CONSUMED'
  | 'PQ_RATCHET_OUT_OF_RANGE'
  | 'PQ_SESSION_WIPED';

export class PqCryptoError extends Error {
  constructor(readonly code: PqCryptoErrorCode, message: string) {
    super(message);
    this.name = 'PqCryptoError';
  }
}
