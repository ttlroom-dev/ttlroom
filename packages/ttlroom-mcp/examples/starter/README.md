# Public FAQ host

Use a dedicated unprivileged account with no working agent, agent credentials or
provider keys. Use Node 24.7+ with SQLite and a local filesystem. Keep the
private directory outside the package and its Docker build context.

## Prepare and publish

Start with a Studio JSON export, edit examples/endpoint.example.json, or run
the interactive wizard. Leave the base path blank to create a new English FAQ.
Choose two to four short topic buttons. Validation reads only the named draft.

    ttlroom-mcp public-host wizard --out draft.json
    ttlroom-mcp public-host validate --config draft.json
    ttlroom-mcp public-host up --config draft.json

The default directory is ~/.ttlroom-public-<id>. The first run asks you to
confirm a new path and the exact public fields. Enter the invitation only at
the hidden prompt or supply an already-open private descriptor with
`--invite-fd 3`. Never paste it into a command, a URL, a log or an AI prompt.
Keep the foreground terminal open. Add `--register-only` for a supervisor.
A registration does not prove the host is online. Test a real reply before
sharing. A real test uses a chat allowance.

To import plain Markdown, separate cards with one blank line. The title,
chip and synonyms are optional. For bilingual templates add `- title-ru:`
below the title, `- chip-ru:` below each chip and `- ru:` after each answer.
Keep links in the descriptor. The limit is 60 cards and 64 KiB.

    # Library guide

    ## hours: opening hours
    - chip: Hours
    - q: opening times
    - en: We open at nine.

    ## books: borrowing
    - chip: Books
    - en: Bring a library card.

    ttlroom-mcp public-host import-md --base examples/endpoint.example.json --in cards.md --out draft.json

## Linux Compose

Build the package first. From examples/starter set NODE_IMAGE to a verified
Node 24 Linux image pinned by digest. Keep the same Compose project name.
The local named volume holds the identity and ledger for one host. Never
scale it, share it across kernels or run two supervisors. Allow outbound
relay HTTPS only. Copy just the draft into the volume before enrollment.

    docker compose config --quiet
    docker compose build host
    docker compose run --rm -T --entrypoint node host -e "process.stdin.pipe(require('node:fs').createWriteStream('/data/draft.json',{mode:0o600}))" < /absolute/path/draft.json
    docker compose run --rm host up --register-only --config /data/draft.json --dir /data/profile
    docker compose up -d host
    docker compose exec host status --dir /data/profile
    docker compose restart host
    docker compose up -d --force-recreate host
    docker compose exec host check --dir /data/profile

Compare the public key before and after recreation. Never use down -v.
Back up the entire profile securely. An empty replacement volume must
stop the service. Restore the original volume before restarting. Never
create another identity as a recovery step. Docker retries failures up to
three times, including exit 78.

## Linux systemd

As the dedicated user with a stable installed CLI and a user systemd manager,
run the following after registration. Configure lingering separately if the
service must run after logout. Uninstall leaves the profile intact.

    ttlroom-mcp public-host service install --profile library-guide
    ttlroom-mcp public-host service status --profile library-guide
    ttlroom-mcp public-host service uninstall --profile library-guide

Alternatively install the system unit with a root-owned bundle at
/opt/ttlroom/cli.mjs and Node at /usr/bin/node. UID and GID 10001 must
own /var/lib/ttlroom/<instance> (0700). Use one supervisor only.

## Update the same identity

Record factsSha256 from status before editing. Keep the ID and directory.
Review the new answers locally. Supply the recorded hash for changed facts.

    ttlroom-mcp public-host status --dir "$HOST_DIR"
    ttlroom-mcp public-host up --register-only --dir "$HOST_DIR" --config draft.json --base-facts-sha256 "$BASE"

The host keeps endpoint.json.prev and switches new chats to the published
snapshot. Existing chats keep their answers. Card edits require relay revision
support. If a response is lost, rerun with the same file and directory.
Stop on an unresolved mismatch. Do not redeem again or rotate the key.
