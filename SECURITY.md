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

Use one host per directory, in a single PID namespace. The host reclaims
`ledger.lock` only when the recorded PID is valid and the OS returns `ESRCH`.
PID reuse, especially PID 1 after a container restart, can leave a stale
lock and cause `LEDGER_LOCKED`. If that happens, stop the host and confirm
that no process in any container or namespace still uses the directory.
Only then remove the stale lock. Preserve `ledger.json` and its reservations.
Never share the directory between containers.

Stop the host before `rotate-key`. It attempts to stop the old registration
and leaves the new credentials paused. A missing token or failed stop sets
`previousTokenStopped` to false. In all cases have the relay operator revoke
the old registration and confirm the new one before resuming. Redistribute
and independently verify the new pinned link.

## Optional local owner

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
3. Build and run `npm run check:release`. The canonical skill is 11,688 bytes;
   its SHA-256 is
   `7b5529adff339da30f431784bd6e0ab5746fd8eea921e728c2ea3261ff19dec5`.
   Use the [release comparison commands](README.md#reproduce-the-client-and-check-the-release)
   to check the hosted copy and npm tarball. To check registry signatures and
   any available provenance attestations in a clean directory:

   ```sh
   signature_dir="$(mktemp -d)"
   cd "$signature_dir"
   npm init -y
   npm install --ignore-scripts --save-exact ttlroom-mcp@0.5.0 --registry=https://registry.npmjs.org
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
