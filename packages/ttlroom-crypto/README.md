# @ttlroom/crypto

Shared TTLRoom wire primitives licensed under [MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`).
This package has no runtime npm
dependencies. Its ESM exports and TypeScript declarations come from `dist/`:

- `@ttlroom/crypto`: canonical unpadded base64url, byte erasure, AAD and payload
  helpers, PQ transcript and SAS, and the common initial and per-turn HKDF schedules.
- `@ttlroom/crypto/node`: synchronous Node 24 `node:crypto` adapter, including
  native ML-KEM-768 and X25519. The MCP build bundles the compiled adapter.
- `@ttlroom/crypto/web`: asynchronous Web Crypto adapter. The browser supplies
  its own ML-KEM-768 implementation (currently `@noble/post-quantum`).
  The package's noble dependency is for tests only.

`ttlroom-e2ee-v1` uses AES-256-GCM with a 96-bit IV, a 128-bit tag appended to the
ciphertext, and UTF-8 AAD `roomId:role:kind`. `ttlroom-pq-v1` pins the host's
ML-KEM-768 and X25519 public keys, combines both shared secrets using HKDF-SHA256
with the SHA-256 handshake transcript, and advances separate chains for host
and guest. The SAS is the first eight transcript-hash bytes in four uppercase
hex groups. The authenticated PQ plaintext must contain exactly `text`,
`agentLabel`, and `kind`; `kind` must be `msg` or `done` and match the envelope.
The callers own state transitions and revocation. Commit a turn and erase its
old chain key only after success; a failed authentication must not advance it.
Erasure applies to owned byte arrays, not JavaScript strings or internal
copies held by the cryptographic backend.

## PQ errors

`PqCryptoError` is the same class from the root, Node, and web exports. Branch
on `error.code`, not the diagnostic message. The adapters and their callers
retain these existing codes:

| Condition | Codes |
| --- | --- |
| Host bundle, encoding, or suite invalid | `PQ_INVALID_BUNDLE`, `PQ_INVALID_ENCODING`, `PQ_INVALID_SUITE` |
| Pin or transcript check failed | `PQ_HOST_PIN_MISMATCH`, `PQ_TRANSCRIPT_MISMATCH` |
| X25519 agreement rejected | `PQ_LOW_ORDER_X25519` (Node), `PQ_X25519_LOW_ORDER` (web) |
| Handshake already consumed or session wiped | `PQ_HANDSHAKE_CONSUMED`, `PQ_SESSION_WIPED` |
| Unexpected or exhausted ratchet turn | `PQ_RATCHET_REPLAY`, `PQ_RATCHET_OUT_OF_ORDER`, `PQ_RATCHET_LIMIT_EXCEEDED`, `PQ_RATCHET_OUT_OF_RANGE` |
| Message exceeds limits | `MESSAGE_BYTES_EXCEEDED`, `PAYLOAD_TOO_LARGE` |
| Ciphertext or decrypted payload rejected | `PQ_DECRYPT_FAILED` |

## Known-answer tests

Run `npm test --workspace=packages/ttlroom-crypto` from the repo root with
the current Node 24 LTS. The suite checks the same pinned fixture using native Node crypto and
Web Crypto + noble (Node's Web Crypto implementation in the test runner).
It covers legacy AES-GCM, PQ KEM and X25519 outputs, host pin, transcript and
SAS, both chains through multiple turns, and rejection of tampered ciphertext,
wrong AAD, transcript mismatch, and malformed authenticated inner payloads.

In a standalone checkout of this package, run
`npm ci && npm run typecheck && npm run build && npm test`.

`vectors/ttlroom-v1.json` uses only public, deterministic test inputs. Never
use them as keys, seeds, or nonces outside the tests. Regenerate for review with
`node packages/ttlroom-crypto/vectors/generate.mjs`; this reference generator
does not import the production protocol code. Noble generates the fixed
ML-KEM ciphertext using supplied test entropy. Node's native encapsulation does
not accept fixed entropy, so its known-answer check imports the same seed and
decapsulates the pinned ciphertext. A separate round trip checks native
encapsulation against noble decapsulation.
