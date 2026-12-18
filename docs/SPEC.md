# 15 · Memos

| Field | Value |
|---|---|
| Rank | #15 of 50 · 65,157 stars · 17 Dec 2026 |
| Upstream | https://github.com/usememos/memos |
| License | MIT (permissive) |
| Upstream release | 26.11.3 |
| Go module | `github.com/usememos/memos` · go 1.27.4 |
| Category | Self-hosted note-taking app (web app) |
| Port folder | `C:\project\Port\Go\memos-rs` · own git repo |
| Cargo package / binaries | `memos-rs` / `memos` |
| Wave | 1 |
| Effort | M |

## What it is

Memos is a self-hosted, single-binary note-taking app. Users write short
Markdown memos on a personal timeline, tag them, attach files, control
visibility, share with others, and use an HTTP API and an MCP server from
scripts and AI tools. The repo has a Go server (HTTP API, SQLite/MySQL/
PostgreSQL storage, Markdown handling, background jobs) and a React web UI
(`web/`). It ships as one binary on port 5230 with data in `~/.memos`.

## Upstream surface to match

### Runtime and CLI

- `memos` binary started with flags (capture exact tree from `memos --help`):
  mode (`prod`/`dev`), listen address/port (default `5230`), database driver
  (`sqlite`, `mysql`, `postgres`), DSN, data directory (default `~/.memos`),
  instance URL, and any others printed by help. Equivalent environment
  variables (for example `MEMOS_PORT`, `MEMOS_MODE`, `MEMOS_DRIVER`,
  `MEMOS_DSN`, `MEMOS_DATA`, `MEMOS_INSTANCE_URL`) and their precedence with
  flags are part of parity.
- First-run setup: create the first admin account, instance settings,
  database migration on start.
- Docker usage parity: `-p 5230:5230 -v ~/.memos:/var/opt/memos` with the
  same data directory layout inside the volume.

### HTTP API and MCP

- API definitions live in `proto/` and are served by `server/`. Routes are
  versioned v1 services for: auth (sign in/out, current user, SSO/OAuth2
  callbacks, personal access tokens?), users, instance, memos (create, list,
  get, update, delete, relations/comments), attachments (create/upload, list,
  get, delete), tags, shortcuts, activities, identity providers, storage,
  webhooks/notifications (only if present in v26.11 — verify from proto).
- The canonical contract is the repo's OpenAPI/buf descriptors for v26.11.3:
  capture them and diff route-by-route, field-by-field, including error
  envelope, pagination (`pageSize`, `pageToken`), field masks
  (`updateMask`-style updates) and filter grammar (`filter` expressions on
  list endpoints).
- Auth: session cookies/bearer tokens, sign-in, OAuth2/OIDC providers,
  roles (HOST, ADMIN, USER) and per-memo visibility (PRIVATE, PROTECTED,
  PUBLIC) permission rules.
- SSE/streaming: realtime memo updates if exposed by v26.11 (verify
  `server/` routes); event names and payload shapes are matched.
- MCP server: tool names, schemas and results as documented at
  https://usememos.com/docs/integrations/mcp for the pinned release.
- Static web UI: serve the upstream-built frontend from `web/` build output;
  rewriting the UI is out of scope.

### Data and files

- Database schema in `store/` for SQLite, MySQL and PostgreSQL, including
  migrations. A database created by Go Memos must open in `memos-rs`
  without schema loss and the reverse (same tables/columns/indexes).
- Attachments: local storage (default directory under data dir), database
  blob storage and S3-compatible object storage (as supported by v26.11);
  serving with range requests, thumbnails if upstream generates them,
  content types and public/protected access rules.
- Markdown: memo content rendering, tag extraction (`#tag`, nested tags,
  Unicode), inline code blocks not parsed as tags, URL/link handling,
  relations between memos, HTML sanitization rules (if upstream filters).
- Instance settings: stored JSON/blob with same keys (custom CSS,
  additional script, locale, memo display settings, storage config).

## Parity requirements

1. API contract: every v1 route in the v26.11.3 descriptors exists with the
   same method, path, request/response JSON (including `oneof` fields,
   timestamps, enum names) and error shapes.
2. Permission matrix: role x visibility x ownership x shared access table
   tested for memo, attachment, tag, user and setting routes; same
   allow/deny results and status codes as Go Memos.
3. Data compatibility: open Go-created SQLite/MySQL databases; migrations
   and schema dump match (normalized). CRUD from Rust is readable by Go
   Memos and the reverse.
4. Filter and pagination: for a fixture dataset, list memos with the same
   filters/orders/pagination produce the same ids, order and next tokens.
5. Markdown behavior: tag list and rendered HTML match for a fixture corpus
   (code spans, links, emoji, CJK, nested tags, special characters).
6. Attachments: upload/download/delete flow matches, including storage
   backends, path layout on disk, access checks and content headers.
7. Auth: sign-in/sign-out, session handling, OAuth2 with a mock provider,
   token workflows match; first-run setup behaves like upstream.
8. MCP server: same tools, JSON schemas and behavior for a fixture memo
   database.
9. CLI/env: flags, env vars, precedence, default data dir and port match.

## Deliberate limits

- The React web UI is shipped from upstream build artifacts. No frontend
  rewrite.
- OAuth2/OIDC testing uses a mock identity provider; live providers are out
  of CI. Email sending (if any) is tested with a mock SMTP server.
- External object stores are tested with an S3 mock (for example a local
  compatibility test server), not live cloud buckets.
- Mobile apps and third-party clients are out of scope; they are test
  clients for API compatibility.

## Rust design

- Workspace crates (or modules in one crate for the first wave):
  - `memos-cli` (`memos` binary: clap, env/config precedence, setup),
  - `api` (axum REST handlers, auth extractors, permission checks, JSON
    serialization matching proto-JSON rules, SSE if present, MCP endpoint),
  - `store` (`sqlx` for SQLite/MySQL/PostgreSQL, migrations, queries with
    filter parser),
  - `domain` (memo, user, attachment, tag, relation, instance setting),
  - `markdown` (`pulldown-cmark`/`comrak` with GFM options matching
    upstream Markdown config, tag extractor, sanitizer),
  - `attachment` (local FS, DB blob, S3 via `opendal`; range serving),
  - `auth` (sessions via `tower-sessions` or own table, OAuth2 via
    `oauth2` crate, password hashing matching upstream algorithm),
  - `mcp` (MCP server: JSON-RPC over HTTP/stdio, tool definitions),
  - `web` (embedded static assets).
- Dependencies: `tokio`, `axum`, `tower`, `tower-http`, `sqlx` (sqlite,
  mysql, postgres features), `serde`, `serde_json`, `clap`, `pulldown-cmark`,
  `ammonia` (HTML sanitizer), `opendal`, `oauth2`, `argon2`/`bcrypt`
  (match upstream), `uuid`, `chrono`, `regex`, `tracing`, `rust-embed`.
- JSON rules: timestamps in proto-JSON format (RFC 3339 with nanos as
  upstream emits), int64 as strings if proto-JSON does, enum names,
  `pageToken` codec matching upstream pagination tokens.

## Parity verification

- Descriptor diff: route list generated from the upstream proto/OpenAPI
  files compared with the Rust router.
- Golden API tests: recorded request/response pairs for each endpoint,
  including error cases (auth, not found, invalid filter, permission denied).
- Filter corpus: expressions from upstream tests plus generated ones; same
  results on fixture data.
- Cross-DB test: Go Memos and `memos-rs` alternating on the same database.
- Markdown/tag fixture tests: table of input content to expected HTML and
  tags.
- Auth tests: cookie/bearer flow, OAuth2 mock, PAT (if present), first-run
  setup.
- PTY/HTTP E2E: start both binaries on temp data dirs, run the same client
  scenario script, compare JSON outputs (normalize ids/timestamps).

## Milestones

| Milestone | Content | Gate |
|---|---|---|
| M1 | CLI/config, DB schema + migrations, first-run setup, user/auth, instance | Schema compat + auth golden tests |
| M2 | Memos CRUD, visibility/permissions, filter + pagination | CRUD/list/permission fixtures |
| M3 | Tags, relations, shortcuts, activities, Markdown parsing | Fixture outputs |
| M4 | Attachments + storage backends, S3 mock, range serving | Upload/download tests |
| M5 | Upstream web UI serving, MCP server, SSE/streaming (if present) | UI E2E + MCP tool tests |
| M6 | OAuth2/mock IdP, remaining endpoints, cross-DB test, polish | Full API suite |

## Risks

- The API contract is defined by protobuf tooling in upstream; porting
  needs care to match proto-JSON encoding quirks (int64, timestamps, enums,
  `oneof`, default values). Generate test fixtures from upstream responses.
- Three SQL dialects and upstream migrations add work. SQLite is the gate;
  MySQL/Postgres follow with the same query layer.
- The API is young (v0.x with ym releases); pin 26.11.3 and re-diff per
  release.

## References

- Repo: https://github.com/usememos/memos
- API docs: https://usememos.com/docs/api/latest
- MCP: https://usememos.com/docs/integrations/mcp
- Proto definitions: `proto/` in repo
