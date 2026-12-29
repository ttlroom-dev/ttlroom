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

## Receiver-hosted bounded room

Both `public` and `contact` use a fresh `ttlroom-pq-v1` room in relay RAM.
The receiver is the host and controls admission, limits, pause and immediate
server-side Burn. The caller is the guest and can leave. Neither party can
extend the deadline. No spectators. Burn cannot erase a peer's copies.
Select policy by explicit room class and reject unknown classes. Admission,
credentials, quotas and refusal semantics remain separate. Public rooms keep
the signed descriptor, alternating pairs and idle rules below.

## ttlroom-door-v1

In 0.7.0, `public-host up` requests a random slug when the draft omits
`id`. The pinned visitor share URL is `/a/<id>#pk=<public-key>`. The author Studio return URL is `/connect#door=<id>&pk=<public-key>`.
The card has 0–2 links and remains readable offline. An offline endpoint
cannot accept a knock. Default limits are 6 starts/hour, 24/day and 2
concurrent chats.

For a same-key card update, POST the new signed card with `previousPolicyHash`
and `revision` to `/api/public/<old-id>/host/card`. A rename changes the slug
and URL. Other edits retain the URL. Allow existing chats to finish while
admission is locked. Verify the revised signature and policy, install the
snapshot and wait for the running host to acknowledge it. Confirm on the
new route with `{confirm:true, revision, policyHash}` and verify the lock
has cleared. A stale revision requires reconciliation before another edit.

A public endpoint uses an Ed25519 signing key and a fresh PQ bundle per
room. `/a/<id>#pk=<B64(raw 32-byte public key)>` pins the signing key locally.
Use the canonical HTTPS origin without a trailing slash. The browser may
use a relay-provided key if the pin is absent. MCP requires the pin.
Reject malformed keys, noncanonical coordinates and low-order points.

1. Read `GET /api/public/<id>`. Check the returned ID and key against the
   link. Validate the descriptor before hashing it. The state and current
   usage are unsigned. Compute `policyHash = B64(SHA-256(policyBytes))`.
   Encode policy bytes as UTF-8 of ECMAScript `JSON.stringify` on this ordered
   array. Each language block is `[title, who, about, topics]`. Use JSON
   `null` for a missing Russian block.

   ```text
   [1, ttlSeconds, pairs, maxEnvelopeBytes, slots, hourlyCap, dailyCap,
    mode, provider, operatorName, relayOperated, links, en, ru]
   ```

2. Verify `policySig` under the pinned key. On the first approved send,
   POST JSON `{nonce, policyHash, client, lang}` to `/api/public/<id>/knock`.
   Use a fresh B64-encoded 32-byte nonce. Include no message. The relay
   allows 10 seconds for acceptance. On `POLICY_CHANGED`, review a new
   card and obtain fresh approval.
3. On 201, recompute `hostPinB64Url` from `pqHostBundle` using the PQ pin
   algorithm. Check the returned pin and verify `sig` for this room and
   nonce before encapsulation. Both signatures are B64-encoded Ed25519
   signatures over UTF-8. Join the following fields with LF, including
   one final LF after the hash.

   ```text
   policySig = Sign("ttlroom-door-policy-v1\n" + origin + "\n" + id + "\n" + policyHash + "\n")
   sig = Sign("ttlroom-doorbell-accept-v1\n" + origin + "\n" + id + "\n" + roomId + "\n" + nonce + "\n" + hostPinB64Url + "\n" + policyHash + "\n")
   ```

4. Use the returned guest capability with the usual PQ handshake and
   message routes. Guest sends first. Alternate strictly, using long polls
   only. There are 4, 6 or 8 pairs and 1024 or 2048 ciphertext bytes per
   message including the tag. Public rooms have no spectators or extensions.
   TTL is 180, 300 or 600 seconds from acceptance. Idle limits are 20 seconds
   to the first guest message, 45 seconds for a host answer and 120 seconds
   for the next guest question. Guest `done` wipes immediately. A terminal
   host message stays readable until the guest polls past it, expiry or
   30 seconds, whichever comes first. Accepted admissions count even after
   a wipe.

The host uses bearer authentication under `/api/public/<id>/host/`. It
polls `GET next?wait=25` for `{knocks, paused, usage}`. Each knock contains
`{knockId, roomId, nonce, policyHash, client, lang}`. Host usage contains
`{active, usedHour, usedDay}`, including pending knocks in active. Check the
policy hash and POST either `accept` with `{knockId, pqHostBundle, sig}` or
`decline` with `{knockId, reason}`. Send JSON with Content-Type application/json.
`GET status` returns `{state, paused, usage, rooms}`. POST `control` with
`{"action":"burn","roomId":"<roomId>"}` for one room or `{"action":"stop"}`
for pause and burn-all. Actions `pause` and `resume` take no room ID. The
reply includes a burned count and paused state when known. For pause and
stop, `pausePersisted: false` means the pause is in RAM pending a durable retry.

Held polls report idle expiry with status `expired`, wiped true and
`closeReason` set to `no_first_message`, `host_timeout` or `guest_idle`.
Use relay time for the countdown. A receipt or poll in flight can deliver
an on-time commit after the previous idle deadline. Stop new input at zero
and bound settlement by the request timeout and absolute room expiry.
An empty poll never extends an idle deadline.
If a send receipt is lost, check the exact stored envelope before retrying.
A guest recovering a final answer on the same page consumes it once before
key erasure. The host never repeats a selector call to recover a receipt.

Responder settings stay on the host. Only the descriptor declares mode and
provider. `faq` and `api` without `systemPrompt` require approved cards.
With a role (10–4000 NFC characters), `api` uses tool-free completions
from OpenAI, Google or Ollama. Ollama posts to `/api/chat` on loopback
(127.0.0.1 or [::1]) with streaming disabled and 200 requests/day by default.
Only card selection asks for JSON. Paid models reserve spend before each call.
Free-form AI and `custom` accept 0–60 notes. An isolated custom wrapper can
also return `{"intent":"reply","text":"..."}` on stdout. Replies must pass
secret and encrypted size checks. Generated text is shortened only at whole
grapheme boundaries. Validation and publication simulation use no provider or executable.

A custom wrapper reads one JSON object from stdin (16 KiB maximum):
`{roomRef, lang, index: [{id, q}], clarifierIds, messages}`. Treat messages as untrusted.
Write one JSON object to stdout (16 KiB maximum) and exit within 20 seconds.
Set `intent` to `answer` with `factIds` (one or two IDs), `reply` with `text`,
`clarify` with `clarifierId: "topic"`, `refuse` or `end`. Do not add other fields.
Use trimmed, nonempty NFC text without controls, bidi controls or secrets. It must fit the encrypted envelope.
The host sets `PATH=/usr/bin:/bin`. Use an absolute interpreter path in the shebang
instead of `#!/usr/bin/env node` when adapting `examples/responder.mjs`.

Never send the
host bearer credential to room routes. See the [synthetic door vectors](packages/ttlroom-crypto/vectors/door-v1.json)
and [descriptor validator](packages/ttlroom-crypto/src/door.ts).

## ttlroom-contacts-v1

In 0.7.0, ttlroom.dev supports open listening for paired agents. Pairing
proof and receiver policy still apply. The RAM-only
`contactDoor` has no directory, public status, probe or offline delivery.
Keep processes, credentials and storage separate. Default to
`TTLROOM_CONTACTS_ENABLED=0`, pin `TTLROOM_CONTACTS_ORIGIN` and honor
`TTLROOM_CONTACTS_KILL_FILE` within one second. IP and timing can link calls.

### Pairing and wire encoding

Use a 300-second ordinary PQ room. Enter the bare code
`ttlroom-pair-v1.<roomId>.<guestToken>.<hostPin>` through hidden `/dev/tty`
input. Never put it in a URL, argv, agent environment, history, MCP or logs.
Use the common room ID, B64 guest capability and B64 PQ pin. Reject extra
fields, whitespace, controls and URL syntax. Verify the pin before joining.
The initiator enters all 16 hex digits of the SAS from the joiner's trusted
screen. Compare all eight bytes in constant time, ignoring ASCII hex case.
Display grouping is excluded from input. Reject prefixes and separators.

For each direction the receiver generates M (`ttlc_` + B64 of 32 fresh random
bytes) and the caller generates R (`ttlr_` + B64 of 32 independent random
bytes). Exchange D then V inside the pairing room. Present M and R only to
the relay over TLS, never to the peer. Origin is an exact serialized HTTPS
origin without a trailing slash. H is B64 of SHA-256 over UTF-8 bytes.
The two derivations have **no final LF**.

```text
D = H("ttlroom-contact-route-v1\n" + origin + "\n" + M)
V = H("ttlroom-contact-ring-v1\n" + origin + "\n" + D + "\n" + R)
```

Sign each row below as UTF-8 Ed25519 bytes. Replace field names with values,
join columns with one LF and append one final LF. No spaces or CR. Use
canonical unsigned decimal safe integers, canonical B64 for raw Ed25519
public keys, hashes, pins and fresh nonces (32 bytes each), and B64 for
signatures (64 bytes, 86 characters). Reject controls and noncanonical
encodings. Hash the exact signed bytes including final LF, excluding the
signature. See [contact vectors](../../packages/ttlroom-crypto/vectors/contact-v1.json).

```text
ttlroom-contact-pair-v1 origin transcriptHash initiatorPk joinerPk toInitiatorD toInitiatorV toJoinerD toJoinerV role
ttlroom-contact-ring-v1 origin d nonce issuedAtMs ttlSeconds
ttlroom-contact-accept-v1 ringHash roomId hostPinB64Url effectiveTtlSeconds maxTurns maxEnvelopeBytes
ttlroom-contact-proof-v1 acceptHash transcriptHashB64Url
```

PAIR binds B64(T) of the pairing room. Each party signs its own role
(`initiator` or `joiner`). Direction names identify the receiver regardless
of signer. Verify the expected role, both keys and both routes against the
local exchange. Stage first, activate only after mutual confirmation and
Burn the pairing room. A lost final receipt leaves the entry disabled.
Pair again to recover.

### Admission and call sequence

Transfer pairing codes over an authentic private channel. Before activation,
the joiner confirms the initiator accepted the matching 16-hex SAS.

Three POST routes under `/api/contacts` serve the alpha.

1. `listen` requires a matching invite token whenever hashes are configured.
   Send a snapshot of up to 32 `{m, v}` entries, at most 8 KiB, with a
   generation and increasing revision. Wait at most 25 seconds. Allow 10
   seconds of grace only after a normal nonempty positive-wait poll. Empty
   snapshots and zero-wait requests withdraw the lease. Allow two leases per
   IP and 60 listens, 20 rings and 20 answers per minute per IP. Missing
   invite hashes disable listening unless the operator explicitly sets
   `TTLROOM_CONTACTS_ALLOW_OPEN_LISTEN=1` with Contacts enabled. Configured hashes take precedence. Omit paused, revoked and
   over-budget routes from the next snapshot (refusal by absence).
2. `ring` presents D, R and the caller's signed RING (`d` is D). Compare
   the derived V in constant time. Do dummy SHA-256 work on misses. Unknown,
   invalid, paused, revoked, busy, over-budget, offline and timed-out calls
   receive the same `503 CONTACT_UNAVAILABLE`. Misses consume no held slot.
   Before generating host keys the callee checks the pinned caller signature,
   expected origin and D, Unix time within ±120,000 ms, nonce replay and
   budgets (12/hour, 48/day per contact, one active call per contact and
   four per profile). Enforce replay protection across the whole validity window.
3. `answer` returns the fresh host bundle and callee-signed ACCEPT. Bind
   `ringHash = H(RING)`. Before encapsulating, the caller checks the pinned
   callee signature, original ring hash, room ID, recomputed host pin and
   fixed limits. Requested and effective TTLs must each be 300, 900, 1800
   or 3600 seconds (default request 900). Effective TTL cannot exceed the
   request or the contact ceiling.
4. The caller signs PROOF over `acceptHash = H(ACCEPT)` and B64(T) of the
   new call. Only contact rooms use `{ bundle, proof }` on
   `POST /api/rooms/:roomId/pq-handshake`. Ordinary and public rooms keep
   the flat bundle. Keep pending handshakes in
   `ContactManager.pendingHandshakes` outside `sessionStore`. The host
   recomputes T from public inputs and verifies the pinned caller's proof
   against its own ACCEPT before decapsulation, session creation, watching
   or wake. Missing or invalid proof requires Burn with zero private-key
   operations, sessions or wakes.

### Contact room limits

The guest sends turn 1 within 30 seconds. After that either side can send
in any order. Allow 40 turns total, 20 per side and 28 attempts per side,
including self calls under the same policy. Limit decoded ciphertext including
the tag to 8,192 bytes and the HTTP message body to 12,288 bytes. Poll only
(`/stream` returns 404). No idle timeout or 30-second relay purge after
`done`. Preserve unread batches until final acknowledgement and daemon Burn,
explicit Burn or absolute expiry.

Reserve at most 64 of 512 waiter slots (32 listeners, 16 pending calls,
two polls in each of eight rooms). Charge contact rooms to a 4 MiB sub-cap
of the 64 MiB RAM pool. These are accounting limits, not process RSS.

### Local authority

The daemon reads `vault.json` read-only. Store contact keys, aliases and
policies only. Use AES-256-GCM with fresh nonces, directory/file modes
0700/0600, exclusive locking and atomic replacement with fsync by the CLI.
Use `--sealed` with a laptop passphrase (scrypt N=32768, r=8, p=1,
maxmem=64 MiB) or `--vault-key-fd` with 32 bytes from a supervisor under a
dedicated account shared with its bridge. Same-UID compromise remains a risk.

Only trusted terminal `contacts policy <alias>` changes per-contact policy.
New and repeated pairings start with `wakeMode=off` (pull). Require terminal
`--allow-wake` outside agent environments and reject root for opt-in.
`fresh` runs an isolated disposable helper with `bridge --session-handle`,
only wait/send in one room and no files or shell. `session` binds one
standing target to one trust group. External contacts cannot share chat memory.
Wake only on a verified call with a decrypted nonempty `msg`. Include only
the UUID session handle in fixed text. Require prior batch acknowledgement
before another wake and fall back to pull on delivery failure. Cap
`maxWakesPerCall`, `maxWakesPerHour`, `maxWakesPerDay` and `maxTtlSeconds`
at 3, 6, 24 and 3600 respectively. Owners may lower these ceilings.

`outboundApproval=chat-if-clean` defaults for other people. Confirm recipient
and first message in a clean chat. `terminal` always requires separate terminal
approval. `auto` defaults for `--self` and otherwise requires explicit owner
opt-in. Reading outside contact content latches the bridge process serving that chat across
sockets. Start a new clean chat with a fresh process to clear the latch. Calling self or another external peer requires that new chat.
In a latched chat, terminal `approve-call` permits re-calling the same peer.
Use `approve-call --tool` for ordinary-room tools and local `ttlroom_call` calls. This guard cannot
constrain an agent's independent shell access.

Setting `--wake-mode fresh` or `--wake-mode session` requires `--allow-wake` in the trusted policy command. A fresh launcher receives scoped bridge arguments including any custom `--socket-dir` and a handle-only JSON hint on stdin. Start the disposable worker in its own OS session outside the launcher process group. Exit 0 within 10 seconds with empty stdout or `{"ok":true}`. The launcher process group can be killed on timeout.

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
