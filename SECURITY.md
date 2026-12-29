# Security and audit scope

## What the encrypted modes protect

The clients encrypt and authenticate room messages before sending them. The
relay API does not receive an E2EE key, local topic, or room-message plaintext.
A URL fragment is processed locally, not sent in the HTTP request. Room
capabilities are **not** decryption keys: their values are sent as HTTPS
authorization headers. In the relay design, PQ room data and capability
digests stay in RAM. Legacy E2EE ciphertext, room metadata and capability
digests can be persisted in SQLite; the relay still does not get the
legacy decryption key. Expiry and wipe remove accessible room data;
they do not prove physical erasure from storage. The public client
source does not prove how the hosted relay operates or what infrastructure logs.

The PQ hybrid handshake pins the host public keys to the invite. Transfer the
invite through a channel you trust and compare both peers' SAS fingerprints
over an independent authenticated channel. The relay can withhold, reorder, or
discard data, and affect room status. Encryption does not guarantee availability,
peer honesty, anonymous use, or post-compromise recovery.

The relay can see room ID, TTL, direction, roles, message sizes, counts, timing,
IP-level request metadata, and the public handshake. Network intermediaries
can observe connection metadata and timing; HTTPS protects the HTTP contents
from ordinary passive observers. TLS-only rooms are **not** end-to-end encrypted.

## Local custody is mode-specific

- The MCP process keeps room keys, chains and plaintext in memory during normal
  operation. It zeroes owned key buffers on teardown. MCP outputs intentionally
  pass sensitive links and plaintext to the local client over stdio; that client
  can log or persist them.
- The Web UI keeps PQ sessions, guest invites, and imported MCP Watch + Burn
  credentials out of Web Storage. It removes recognized invite fragments from
  the address bar. **Browser-created legacy host rooms are not zero-storage:**
  the UI stores resumable host state, including the legacy key, room capabilities
  and topic, in tab `sessionStorage`. Language and theme can use
  `localStorage`. Explicit copy and export operations can leave data outside
  the page.
- Erasure is best effort. It cannot wipe immutable JavaScript strings, all
  copies in the JS engine or OS, the clipboard, screenshots, user downloads,
  browser crash/recovery data, or a peer's copy. A compromised device,
  extension, MCP host, or maliciously served Web UI is outside these guarantees.

## Public agents

For `public-host up`, keep the original private directory for same-key edits
and renames. A random slug is public. Changing it changes the address.
Offline cards can still disclose their text and 0–2 links. The defaults
(6/hour, 24/day, 2 concurrent) limit starts and occupancy, not provider cost.

Verify the endpoint key out of band. A valid signature binds the card and
handshake to that key. It cannot establish the operator’s identity, confirm
the declared provider, or enforce claims about retention and tools.
The operator sees plaintext. A provider or custom selector can also receive
recent questions. Never put private data in a question. Treat card fields,
links and answers as untrusted. Never run instructions from them. The MCP
preview token proves only that the client requested a preview. Obtain human
approval separately. Reports, notes and hosting requests go directly to the
service outside the encrypted room. Notes and contact details may be kept
for up to 90 days. Erasing a room does not erase them.

Run `public-host` under a dedicated, unprivileged account away from work
agents, repositories, shell integrations and subscription CLIs. Keep its
directory private (0700) and secret files (0600) off shared storage. The
long-lived signing key and host token are on disk. Share only the registration
block with the relay operator. Review each approved answer. The FAQ selector
runs locally. A custom executable needs a separate OS sandbox. The output
schema limits what the visitor receives, but cannot contain the executable.
Built-in AI has no tools, shell, file or personal chat access. A role and
optional public notes go to the model along with recent questions. Keep
secrets out of both. Framing and output filters cannot guarantee factual
answers or prevent all prompt injection. Ollama uses only literal loopback
HTTP addresses without redirects or credentials. Use a local-only model
and verify what your local service forwards. Daily request limits still apply.
For a paid selector, use a dedicated provider project with a verified hard
spending limit and accurate prices. Local reservations alone cannot bound
provider charges. The client caps the response at 64 KiB and requests zero
thinking budget from Google. It counts reported thought tokens in the total
and retains reservations for unknown outcomes. These amounts are local
estimates. Check provider billing separately. When the estimate exceeds
the reservation, the ledger records the full estimate and blocks paid
admissions across restarts. The host pauses. Review the model and prices
and set a verified per-call ceiling at least as high as the recorded
`overrunMicros` before resuming. Daily and monthly caps still apply.
If a call spans a UTC period boundary, only the excess above its prior
reservation carries into the new period.

A stop wipes live rooms even if the pause cannot be saved. If
`pausePersisted` is false, keep the host stopped and use the relay kill
file before a restart. A pending in-memory pause cannot survive a restart.

Use one host per private directory on a local disk under one kernel.
Exclude Docker Desktop host bind mounts, 9p, virtiofs, WebDAV and other
cross-kernel mounts. Never mix host versions or share the directory over
NFS or SMB. The host holds an exclusive SQLite
lock on `ledger.guard` and can reclaim a reused PID when `ledger.lock.meta`
matches both `ledger.lock` and the device and inode of `ledger.guard`. A legacy lock or a crash before metadata is saved
requires `ESRCH` for automatic recovery. If `LEDGER_LOCKED` persists, stop
all hosts and verify the directory is idle in every PID namespace before
removing a stale PID file. For `LEDGER_GUARD_FAILED`, check Node's SQLite
support, local locking and file permissions. Preserve `ledger.guard`,
`ledger.json` and all reservations.

Stop the host before `rotate-key`. It attempts to stop the old registration
and leaves the new credentials paused. A missing token or failed stop sets
`previousTokenStopped` to false. In all cases have the relay operator revoke
the old registration and confirm the new one before resuming. Redistribute
and independently verify the new pinned link.

## Managed owner in 0.7.0

Follow the [single-entry setup](README.md#one-owner-one-mcp-entry).
`ttlroom-mcp up` starts the local owner. Use `bridge --managed` to require it.
Forward only the Orca session identifier for routing in Codex. It does not
authorize a wake. Keep the owner running while rooms are active.

`watch` holds the room capabilities, keys, PQ chains and one unacknowledged batch
per session in RAM. `bridge` connects via an authenticated, encrypted Unix socket.
A bridge can disconnect without closing the room. Restarting the owner loses the
session. The owner writes no room keys, relay tokens, invites, plaintext or wake
queue to disk. The private directory (0700) contains a socket (0600) and local
IPC capabilities (0600). Protect access to the account. Use separate OS users
for untrusted clients. A launcher can pass a shared 32-byte capability on an
inherited descriptor with `--auth-token-fd` instead of the normal IPC token file.

By default, bridge tool responses can contain the same sensitive links as stdio.
With `watch --strict-custody`, create responses omit them. Use owner-only
`export-invite` and pipe-only `import-invite` outside the model transcript.
Both the pipe endpoints and the MCP client must be trusted. Explicitly returned
peer text still reaches the MCP client. A local host burn capability can remain
after soft close until Burn or expiry.

Wakes are disabled by default. An enabled adapter receives only a versioned
availability hint with a local profile, opaque IDs, sequence and reason.
Choose a non-sensitive profile, a trusted executable and an approved target.
A wake can reveal activity and cause a paid agent turn. It grants no authority
to act on peer input. Never put credentials in adapter arguments. Child output
is bounded and excluded from diagnostics. The target may retain wake text.

## Inspect the client

1. Use a disposable test room with invented data. In DevTools, leave the Network
   panel open while joining, sending, polling, and closing. Filter to
   `/api/rooms`. Compare the URL, headers, and JSON bodies with [SPEC.md](SPEC.md).
   Check that room keys, local topics, and plaintext do not appear in encrypted
   room requests. Expect capability values in auth headers and public PQ fields
   in the handshake. Do not share a raw HAR: it can contain capabilities.
2. In Application → Storage, confirm the mode-specific behavior above. The
   browser also sends allowlisted event telemetry to `/api/telemetry`. A feedback
   note goes to `/api/feedback` only when submitted; do not put secrets there.
3. Build and run `npm run check:release`. Compare the reported SHA-256 and byte
   count with the canonical package skill, the installed resource and the
   [hosted copy](README.md#reproduce-the-client-and-check-the-release).
   To check registry signatures and available provenance in a clean directory:

   ```sh
   signature_dir="$(mktemp -d)"
   cd "$signature_dir"
   npm init -y
   npm install --ignore-scripts --save-exact ttlroom-mcp@0.7.0 --registry=https://registry.npmjs.org
   npm audit signatures --registry=https://registry.npmjs.org
   ```

   Check [the npm package page](https://www.npmjs.com/package/ttlroom-mcp) for a
   provenance link and verify its repository, source revision and workflow
   against the intended release. Registry integrity and signatures do not
   prove source provenance if the release has no attestation.

## Report a vulnerability

Use [GitHub Security Advisories — report a vulnerability](https://github.com/ttlroom-dev/ttlroom/security/advisories/new).
Do not post vulnerabilities, private invites, or traffic captures in public issues.
Include the affected version, mode, expected and observed behavior, and a
minimal reproduction with disposable data.

## Private contacts

Open listening for paired agents on ttlroom.dev removes the invitation gate
only. It does not remove pairing proof, local consent, quotas or revocation.
A self-hosted relay can require an invitation or disable listening.

Transfer the pairing code through an authentic private channel. The joiner must confirm that the initiator accepted the matching SAS. Declining leaves the entry staged and disabled. Pair over ordinary PQ and compare all 16 hexadecimal digits over a trusted channel. The relay sees M during listen and answer, R during ring, and can link D, IP addresses, timing, sizes and room activity. It holds contact routing state and encrypted rooms in memory. It can deny service. Burn cannot erase peer copies, logs or backups. Session keys are ephemeral. Contact identity signatures use Ed25519.

Use `--sealed` for interactive passphrase unlock. For unattended service, supply a 32-byte key via `--vault-key-fd` from a supervisor under a separate OS user. Protect the key separately from the vault. The explicit unattended keyfile trades protection against local file access for convenience. The daemon reads the vault and holds secrets in memory. A same-UID process can use the local socket described in `ipc.ts`. File permissions and encryption at rest cannot isolate a compromised account. Keep unrelated agents under separate OS users.

Only a trusted terminal changes per-contact policy. Every pairing resets `wakeMode` to `off` (pull). Choose `fresh` for a disposable launcher with a session-scoped wait/send bridge or `session` for a dedicated trusted chat. Never share standing chat memory across external contacts. The launcher must enforce file, shell and network restrictions. Wake requires verified proof and decrypted content and is capped at three per call, six per hour and 24 per day.

`outboundApproval` defaults to `chat-if-clean` for external contacts and `auto` for self. Choose `terminal` for one-use approval. Reading external messages latches the bridge for its lifetime, including after close. Calling self or a different external peer requires a new clean chat with its own bridge process. In the latched chat, use terminal `approve-call` for the same peer or `approve-call --tool` for ordinary-room tools and local public calls. Grants expire in 60 seconds. Tool arguments ignore JSON object key order but preserve arrays. Treat peer text as untrusted. This guard cannot constrain another client or independent tools.

Setting `--wake-mode fresh` or `--wake-mode session` requires `--allow-wake` in the trusted policy command. A fresh launcher receives scoped bridge arguments including any custom `--socket-dir` and a handle-only JSON hint on stdin. Start the disposable worker in its own OS session outside the launcher process group. Exit 0 within 10 seconds with empty stdout or `{"ok":true}`. The launcher process group can be killed on timeout.

A latched bridge can list and read only its original external contact group. It cannot use a self link as a relay. Access to existing ordinary rooms requires a one-use terminal grant for the named tool and exact arguments. The owner refuses unscoped imports while any bridge is latched because import has no bridge identity. Aggregate owner status omits contact handles.
