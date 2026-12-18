# memos-rs

Rust port of [Memos](https://github.com/usememos/memos) **v26.11.3**: a
self-hosted Markdown memo server with a REST API, SQLite storage and an
OpenAPI-driven MCP endpoint.

- Crate: `memos-rs` 26.11.3 · binary: `memos`
- Upstream pinned: `usememos/memos` tag `v26.11.3` (MIT)
- Spec: [`docs/SPEC.md`](docs/SPEC.md) · Parity notes: [`PARITY.md`](PARITY.md)

## What works

- **CLI** (checked against the pinned Go oracle):
  - `--help`/`-h`/`help`, `config --help`, `config validate --help`,
    `version --help`, `version`/`--version`/`-V` (prints `26.11.3`).
  - Flags and `MEMOS_*` environment variables: `--addr`, `--port` (default
    8081), `--data`, `--demo`, `--driver`, `--dsn`, `--instance-url`,
    `--log-level`, `--rate-limit`, `--unix-sock`, `--config-dir`,
    `--config-apply`, `--trusted-proxies`, `--webhook-private-network-allowlist`.
  - `config validate`, `config state`, `config plan`, `config apply` for an
    empty configuration directory (SQLite database creation and state record).
  - Unknown flags, unknown commands and missing config directories match the
    oracle's messages and exit codes.
- **Server**: Axum on `127.0.0.1:<port>` (or `--addr`), `/healthz` returns
  `Service ready.`, startup banner matches the oracle, SQLite schema is the
  upstream `LATEST.sql` (schema version `26.11.1`).
- **Auth**: first user becomes `ADMIN`; bcrypt passwords; JWT HS256 access
  tokens (15 min, kid `v1`, `auth_hash` bound to the password hash); refresh
  tokens (30 days) stored per user and rotated on `/api/auth/refresh`; the
  `Grpc-Metadata-Set-Cookie` refresh cookie; sign-out revocation; bearer and
  cookie authentication; personal access token prefix parsing helpers.
- **API** (JSON camelCase, proto-style error objects
  `{"code":N,"message":"...","details":[]}`):
  - Instance profile, settings get/patch/batchGet, stats, configuration stub.
  - Users list/get/create/update/delete, user settings get/list/update, memo
    views list.
  - Memos list/create/get/update/delete with `memoId`, `updateMask`, CEL-style
    `filter` subset, `orderBy`, protobuf page tokens, archived state, comments
    (`parent`), pinning, visibility, spaces, tags, properties and snippets.
  - Memo attachments, relations, reactions and share links
    (`/api/shares/{token}/memo`); shared memos filter relations and comment
    counts by what the caller can read.
  - Attachments create/list/get/update/delete/batchDelete with local storage
    under `<data>/assets`, file serving at `/file/attachments/{uid}/{filename}`
    (single byte ranges, private cache headers, auth check) and protojson-style
    base64 error messages.
  - Spaces create/list/get/update/delete and members list (REST), plus member
    get/update/delete core used by MCP.
- **MCP**: `POST /mcp` and `/api/mcp` with the oracle's 34-tool catalog
  (`assets/mcp-tools.json`), exact tool names, input schemas, `ttlMs` cache
  hint, Origin allowlist, Accept-header check, JSON-RPC errors, compact JSON
  result text + `structuredContent`, and `isError` tool errors with the
  oracle's `"<status> <reason>: <message>"` text.
- **Markdown extraction**: tags (nested `#a/b/c`), task lists, code, links,
  inline images, H1 title and 160-rune snippets.

## Build and test

```bash
cargo test                                                    # unit + CLI tests
ORACLE_BIN=/path/to/memos scripts/run-parity.sh               # differential matrix
ORACLE_BIN=/path/to/memos.exe python tests/fixtures/parity_check.py
scripts/fetch-oracle.sh                                       # build Go v26.11.3 oracle
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo build --release
```

`scripts/fetch-oracle.sh` needs Go 1.24+ and git. The parity matrix starts
both binaries on fresh data directories and compares 129 checks: 18 CLI cases
plus 111 HTTP/MCP observations covering auth, users, settings, memos, filters,
pagination, attachments, files, relations, reactions, shares, spaces and MCP
calls. The matrix skips nothing; see `PARITY.md` for the features that are not
implemented at all.

## Limits

- SQLite only. MySQL/PostgreSQL are rejected at startup.
- OAuth/SSO/identity providers, webhooks, rate limiting, S3/object storage and
  declarative configuration files are not implemented.
- The CEL filter is a subset and only top-level memo fields are supported.
- No `unsafe` code. See [`PARITY.md`](PARITY.md) for the full list of gaps.
