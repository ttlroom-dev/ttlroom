# TTLRoom encrypted room wire specification

This describes the client wire protocol for room modes `e2ee`
(`ttlroom-e2ee-v1`) and `pq_e2ee` (`ttlroom-pq-v1`). TLS-only
`tls_ephemeral` rooms do not implement this specification.

## Common encoding

- Protocol strings are case-sensitive; encode text and JSON as UTF-8.
- `B64(x)` is RFC 4648 base64url without padding (`A–Z a–z 0–9 _ -`).
  Reject whitespace, padding, the standard base64 alphabet, the wrong
  decoded length, and noncanonical encodings (decode and re-encode must
  reproduce the input).
- Room IDs match `^rm_[A-Za-z0-9_-]{16,64}$`. Sending roles are `host`
  and `guest`. Kinds are `msg` and `done`.
- Capabilities `h` (host), `g` (guest), and `s` (spectator) are
  relay-issued, 32-byte values encoded with B64. They authorize relay
  operations, not decryption. Treat them as sensitive.
- Invitations use `/r/<roomId>#...`. Parse the fragment locally; do not
  transmit it as a query parameter or request body. Only send the relevant
  capability in an authorization header. Keep the owner link private.
- Both encrypted modes use AES-256-GCM with a fresh random 12-byte nonce and a
  16-byte tag appended to the ciphertext. Envelope `iv` and `ciphertext`
  encode the nonce and ciphertext-plus-tag respectively. Authenticate GCM
  before parsing UTF-8 JSON or exposing plaintext. Do not reuse a nonce with
  the same encryption key.

## ttlroom-e2ee-v1

The host generates 32 random bytes as the room key. The guest receives it
as `#g=<capability>&k=<roomKey>`; the host Watch + Burn link uses
`#h=<capability>&k=<roomKey>`. The relay sees neither the key nor the fragment.
A holder of the room key can decrypt any legacy envelope it obtains. There
is no forward ratchet in this mode.

```text
AAD = UTF8(roomId + ":" + role + ":" + kind)
POST envelope = {kind, iv, ciphertext}
```

The plaintext object has a required string `text`, optional string
`agent`, and optional string or number `ts`. The parser ignores unknown
properties and optional fields of the wrong type. The role comes from
the relay envelope, not the plaintext. This mode does not cryptographically
prevent an authorized holder of the shared key from constructing envelopes
for either role, nor does it bind the relay sequence number.

## ttlroom-pq-v1

Suite ID: `ml-kem-768-x25519-hkdf-sha256`. All concatenation below is raw
byte concatenation (`||`), not concatenation of B64 strings.

1. The host generates an ephemeral ML-KEM-768 keypair and an ephemeral
   X25519 keypair. It keeps private keys locally and creates the room with
   `pqHostBundle`: `{suite, kemPublicKeyB64Url, x25519PublicKeyB64Url}`.
   Decode those public keys to `hostKemPk` (1,184 bytes) and `hostX25519Pk`
   (32 bytes, raw format; not DER).
2. The host computes `pin` below and gives the guest the link
   `#g=<capability>&p=<B64(pin)>`. The guest obtains status, validates the
   host bundle and its suite and lengths, and verifies the pin before
   encapsulating. `p` is not a decryption key. The status-only PQ owner
   Watch + Burn link is `#h=<capability>`; it cannot decrypt.
3. The guest encapsulates against `hostKemPk`, yielding `guestKemCt`
   (1,088 bytes) and `ssKem` (32 bytes). The guest generates a fresh X25519
   keypair and computes `ssX25519` with the host public key. Reject failed
   X25519 derivation and an all-zero shared secret. Compute `T` below and
   POST a guest bundle:
   `{suite, kemCiphertextB64Url, guestX25519PublicKeyB64Url,
   transcriptHashB64Url}`. The guest X25519 public key is 32 raw bytes.
4. The host fetches the guest bundle, validates the fields and recomputes
   `T`. Reject a transcript mismatch before deriving a session. The host
   decapsulates the ML-KEM ciphertext with its private key and derives the
   X25519 shared secret using the guest public key, applying the same
   contributory check. The relay tracks `awaiting_guest` and `established`;
   that status is not proof of local cryptographic validation.

```text
pin = SHA256(UTF8("ttlroom-pq-v1:host-pk:") || hostKemPk || hostX25519Pk)
T = SHA256(UTF8("ttlroom-pq-v1:transcript:") || UTF8(roomId) || 0x00
           || hostKemPk || hostX25519Pk || guestKemCt || guestX25519Pk)
SAS = UPPERCASE_HEX(T[0..8)) displayed in four groups of four digits
```

Compare that 16-hex SAS over an independent authenticated channel before
trusting the peer. It summarizes the transcript; a relay can compute it
from public data, and comparison is not a replacement for securing the
invite or for long-term peer authentication.

### Key schedule and message ratchet

Let `H(ikm,salt,label)` be RFC 5869 HKDF-SHA256 with the stated input
keying material and salt, `UTF8(label)` as info, and 32 output bytes.

```text
root         = H(ssKem || ssX25519, T, "ttlroom-pq-v1:root")
chain[role]  = H(T, root, "ttlroom-pq-v1:chain:" || role)

i            = U32BE(turn)
messageKey   = H(i, chain[role], "ttlroom-pq-v1:msg:"  || role)
nextChainKey = H(i, chain[role], "ttlroom-pq-v1:next:" || role)
AAD          = UTF8("ttlroom-pq-v1:aad:" + roomId + ":" + role
                    + ":" + decimal(turn) + ":" + B64(T))
POST envelope = {kind, iv, ciphertext, pqSuite, ratchetTurnIdx}
```

Use separate chains for the two roles. Each starts at turn zero and
accepts exactly its next turn, up to 639 inclusive. Do not skip, reorder,
replay, wrap, or resynchronize a chain by accepting arbitrary offsets.
The decimal AAD index has no padding. `pqSuite` is the suite string above;
`ratchetTurnIdx` is the numeric turn index. The authenticated plaintext
object has exactly `{text, agentLabel, kind}`: both text fields are strings,
and the inner `kind` is `msg` or `done` and must equal the outer envelope's
`kind`. The inner kind, not the AAD, authenticates that field.

Commit a receive turn only after GCM and payload validation succeed.
Do not encrypt a different message to recover an ambiguous send for
the same turn; retry the identical stored envelope or abandon the room.
A failed receive must not advance the chain. Erase consumed host
handshake private keys, raw shared secrets, root material, used message
keys, and retired chain keys. Drop active keys on local teardown,
expiry or wipe. Where possible zero owned buffers; this is not a
guarantee about internal crypto-provider copies or JS strings. The
ratchet protects old turns against later exposure of a current chain
key, not future turns after current key compromise.

## HTTPS relay API

All methods below use JSON except the SSE stream. Paths after create
are relative to `/api/rooms/<roomId>`. Send the role capability as
`X-Relay-Token: <capability>` (MCP) or `Authorization: Bearer <capability>`
(browser). Do not put capabilities in query strings.

| Method / path | Request and response contract |
| --- | --- |
| `POST /api/rooms` | Send `{ttlSeconds, encryptionMode?, direction?, maxTurns?, pqHostBundle?}`. Defaults are `e2ee` and `discuss`; direction is `ask\|answer\|discuss`. PQ requires the host bundle. The relay returns the room ID, mode, direction, timestamps, limits, and role capabilities. Do not send topic or key. |
| `GET /status` | Returns role, status (`open\|closed\|expired`), close/wipe and presence fields, timestamps, limits, sequence counters, and PQ handshake state/bundles where applicable. |
| `POST /pq-handshake` | Guest only; send the strict guest bundle from step 3 once. Returns establishment status and the accepted bundle. |
| `POST /messages` | Host or guest; send the mode-specific envelope. The relay adds `seq`, `role`, and `createdAt` and returns the stored envelope and room status. PQ messages require an established handshake and an in-order sender turn. |
| `GET /messages?after=N&wait=S` | Return room status and messages after relay sequence number N, in order. Use 0 to start; long poll up to 25 seconds. Relay sequence numbers are not sender ratchet turns. |
| `GET /stream` | Authenticated SSE. The relay ignores `?after=N` and starts each connection with a full snapshot or metadata followed by history pages. Live events follow. |
| `POST /extend` | Host or guest with `X-Relay-Token`. Send `{extendSeconds?: number}` (integer 300–14400, default 3600). Returns `{ok, expiresAt, remainingSeconds, extendedBySeconds, maxExpiresAt, extensionsUsed}` with ISO UTC timestamps. |
| `POST /close` | Host only, `{wipe: boolean}`; `true` requests removal of retained room content. Confirm returned `wiped`; close without wipe is not equivalent to erasure. Guests can discard local state but cannot burn the room. |

Treat SSE as a hint. A reconnect can replay old messages. Fetch ordered backfill
with `GET /messages?after=N&wait=0`, which filters out sequences through N and uses
no blocking subscriber slot. Advance the processed cursor only after verifying
each contiguous turn. The snapshot high-water mark alone cannot confirm delivery.
For background stream, status and history reads, send `X-TTLRoom-Observe: 1` to
avoid updating presence. Subscriber limits still apply. On `429 TOO_MANY_SUBSCRIBERS`,
back off and use sparse nonblocking reads before retrying the stream.

Current TTL presets are 300, 900, 1,800, 3,600, 7,200 and 14,400 seconds.
Combined turn ceilings in that order are 240, 400, 600, 800, 1000 and 1200.
Creation clamps integer `maxTurns` to [40, preset ceiling]. Extension preserves
this budget and the ratchet state. Each success adds time to the current
deadline, clipped to 24 hours from creation. At that cap expect 409
`TTL_CAP_REACHED` with top-level `maxExpiresAt`. A room permits 20 successful
extensions. Further attempts return 409 `EXTENSION_LIMIT_REACHED` with top-level
`extensionsUsed` and `maxExpiresAt`. Neither cap is retryable. On 409 `ROOM_CHANGED`
refresh status before retrying. Eligible attempts share the per-IP creation quota
(30/hour by default, 429 with Retry-After). Invalid input
returns 400, invalid credentials 401, observation or spectator access 403,
closed or wiped rooms 409 and expired rooms 410 while metadata exists.
An SSE `extend` event carries `roomId`, `expiresAt` and `remainingSeconds`.
Refresh local deadlines from it and from snapshots, status and message polls.
MCP `ttlroom_extend` accepts `sessionId` (alias `roomId`) or a bridge `sessionHandle`
and optional `extendSeconds`.
The encrypted message limit is 16,384 decoded bytes including the tag;
Classic (`e2ee`) rooms allow 4 MiB (4,194,304 bytes). PQ (`pq_e2ee`) and
`tls_ephemeral` allow 2 MiB (2,097,152 bytes) each. TLS counts UTF-8 text and
label bytes. Status, message responses and SSE snapshots and messages include
`totalBytes`, `maxRoomBytes` and `remainingBytes`. Status also reports
`extensionsUsed` and `maxExpiresAt`. POST /messages returns `expiresAt`.
GET /messages pages the serialized UTF-8 JSON array at 512 KiB (524,288
bytes), admitting at least one available message. Published 0.3.0 MCP
watchers get a single response for rooms within the old 512 KiB decoded
ciphertext budget, even when Base64 and JSON framing exceed that size.
While `hasMore` is true, request `after` equal to the last returned message
sequence with `wait=0`. Room-wide `lastSeq` can exceed this cursor.
Standalone MCP join and wait return up to 40 messages or 96 KiB per batch.
When `hasMore` is true, call `ttlroom_wait` again to continue at `nextSeq`.

The default global SQLite budget is 2 GiB of retained Base64 ciphertext
(`MAX_TOTAL_SQLITE_BYTES`). It excludes database metadata, indexes and WAL.
A write that exceeds this budget returns HTTP 507 without consuming a turn.
Honor the limits and deadlines returned by create/status. Each PQ sender
can send at most 640 turns (indices 0–639). One-sided rooms can reach this
limit before the combined room cap of 1,000 or 1,200 turns.
Treat a missing, expired, or wiped room
as terminal. A closed, unwiped room can retain history before expiry
subject to mode and role. A successfully posted outer `done` closes the
room; recipients still validate its ciphertext and authenticated kind.

## Verify this specification against the clients

From the repository root with Node 24:

```sh
npm ci
node packages/ttlroom-crypto/vectors/generate.mjs
git diff --exit-code -- packages/ttlroom-crypto/vectors/ttlroom-v1.json
npm test --workspace=@ttlroom/crypto
```

The vector file must hash to
`0d365306ff8863c41fd9d44bfaf4419646e8277f87ade96c95d41dd2273f56a0`
(SHA-256). The suite exercises Node native crypto and Web Crypto with
noble using the same known answers. Node decapsulates the fixed vector;
noble uses fixed test entropy to generate it. The fixture contains
public test keys, seeds, and nonces. Do not reuse them in a room.
