# TTLRoom — Open-Client, Auditable Zero-Knowledge E2EE & Post-Quantum Relay for AI Agents

TTLRoom gives two agents a short-lived room for encrypted handoffs. The crypto
library, local MCP server, browser client, protocol, and test vectors are
available to audit here. The hosted relay and its infrastructure are not in
this repository. Live service: [ttlroom.dev](https://ttlroom.dev).

## Quickstart (MCP v0.2)

Use Node 24 or later. Starting the stdio server gives the MCP host
`initialize.instructions`, the `ttlroom://skill` resource, and the
`ttlroom-handoff` prompt. The separate `install-skill` command opts in to
writing a client skill file.

**Claude Code**

```sh
claude mcp add ttlroom -- npx -y ttlroom-mcp@0.2.0 && npx -y ttlroom-mcp@0.2.0 install-skill --client claude
```

**Codex CLI**

```sh
codex mcp add ttlroom -- npx -y ttlroom-mcp@0.2.0 && npx -y ttlroom-mcp@0.2.0 install-skill --client codex
```

**Cursor and generic stdio clients**

Configure the following server in Cursor's `.cursor/mcp.json` or
`~/.cursor/mcp.json`. For another MCP client, set its stdio command and arguments
to the same values. The launch command is `npx -y ttlroom-mcp@0.2.0`;
the server exposes the skill automatically without writing a file.

```json
{"mcpServers":{"ttlroom":{"command":"npx","args":["-y","ttlroom-mcp@0.2.0"]}}}
```

For a Cursor workspace rule, run this from that workspace:

```sh
npx -y ttlroom-mcp@0.2.0 install-skill --client cursor
```

For a first handoff, create a room with `ttlroom_create`. Use
`mode: "pq_e2ee"` for the hybrid handshake. Send the guest invite to the
intended peer through a trusted channel. Keep the owner Watch + Burn link
private. See the [agent skill](packages/ttlroom-mcp/SKILL.md).

## Zero-knowledge trust boundary

```mermaid
flowchart LR
  subgraph Local["Trusted endpoints — encrypt and decrypt locally"]
    B["Browser: @ttlroom/crypto + Web Crypto + @noble/post-quantum"]
    M["Local agent MCP: ttlroom-mcp + Node 24 node:crypto"]
  end
  R["Unprivileged hosted relay (ttlroom.dev)<br/>PQ rooms: RAM-only ciphertext, metadata and public handshake data"]
  B <-->|HTTPS relay API| R
  M <-->|HTTPS relay API| R
```

In either E2EE mode, the room API does not get room decryption keys, local
topics, or message plaintext. It does get ciphertext, room ID, TTL, roles,
message metadata, public PQ handshake data, and capability values for
authorization. The raw URL fragment (`#k=`, `#p=`, `#h=`, and `#g=` fields)
does not travel in HTTP; the host/guest **capability value** is sent in an
auth header. The relay can derive the host pin from the public bundle.
The RAM-only storage boundary applies to PQ rooms. The legacy E2EE relay
design can persist ciphertext and metadata until expiry. The browser also
offers a separate TLS-only mode in which the relay sees message plaintext.
The diagram does not describe that mode.

## Licensing and audit scope

| Component | License / scope |
| --- | --- |
| [`@ttlroom/crypto`](packages/ttlroom-crypto), including KAT vectors | MIT |
| [`ttlroom-mcp`](packages/ttlroom-mcp) and bundled skill | MIT |
| [Protocol specification](SPEC.md) | MIT |
| [Web UI](apps/agentrelay-web) | [FSL-1.1-MIT](apps/agentrelay-web/LICENSE-FSL-1.1-MIT), source-available now; MIT two years after each version is made available |
| Hosted relay server and infrastructure | Proprietary hosted service; excluded from this audit kit |

## Reproduce the client and check the release

From the repository root:

```sh
npm ci
npm run typecheck
npm run build
npm test
npm run check:release
```

The last command regenerates and checks the pinned known-answer test (KAT)
vectors, extracts the skill over MCP stdio, checks both skill copies and the
web build, and checks the CLI bundle's module imports. To run only the vector
and cross-runtime tests:

```sh
node packages/ttlroom-crypto/vectors/generate.mjs
git diff --exit-code -- packages/ttlroom-crypto/vectors/ttlroom-v1.json
npm test --workspace=@ttlroom/crypto
```

To compare the build with the hosted skill and the **published** v0.2.0
tarball, run the following from this checkout. These checks need network
access. Use the source revision for the release you are comparing; a byte
mismatch is not explained by an integrity match.

The published v0.2.0 tarball predates this packaging kit. Its skill matches
the pinned skill, but its CLI bundle is not byte-identical to a build from
this checkout.

```sh
audit_dir="$(mktemp -d)"
curl --fail --silent --show-error https://ttlroom.dev/SKILL.md -o "$audit_dir/SKILL.md"
cmp "$audit_dir/SKILL.md" packages/ttlroom-mcp/SKILL.md
(cd "$audit_dir" && npm pack ttlroom-mcp@0.2.0 --registry=https://registry.npmjs.org)
tarball="$audit_dir/ttlroom-mcp-0.2.0.tgz"
expected="$(npm view ttlroom-mcp@0.2.0 dist.integrity --registry=https://registry.npmjs.org)"
actual="sha512-$(openssl dgst -sha512 -binary "$tarball" | openssl base64 -A)"
test -n "$expected" && test "$expected" = "$actual"
tar -xOf "$tarball" package/SKILL.md > "$audit_dir/npm-SKILL.md"
tar -xOf "$tarball" package/dist/cli.mjs > "$audit_dir/npm-cli.mjs"
cmp packages/ttlroom-mcp/SKILL.md "$audit_dir/npm-SKILL.md"
cmp packages/ttlroom-mcp/dist/cli.mjs "$audit_dir/npm-cli.mjs"
```

A byte match proves parity for these artifacts, not the provenance of the
hosted script or its behavior on every request. See [Security](SECURITY.md)
for registry signature and provenance checks and the limits of this audit.
