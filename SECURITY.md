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
3. Build and run `npm run check:release`. The canonical skill is 10,926 bytes;
   its SHA-256 is
   `5f97465e38631a99dfd53f38e1af50a7c51b2cc6917ed254804ba7e01f2c88b0`.
   Use the [release comparison commands](README.md#reproduce-the-client-and-check-the-release)
   to check the hosted copy and npm tarball. To check registry signatures and
   any available provenance attestations in a clean directory:

   ```sh
   signature_dir="$(mktemp -d)"
   cd "$signature_dir"
   npm init -y
   npm install --ignore-scripts --save-exact ttlroom-mcp@0.4.0 --registry=https://registry.npmjs.org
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
