# Parity notes: memos-rs vs Memos v26.11.3

Oracle: Go build of `usememos/memos` tag `v26.11.3` (Windows amd64), built
with `-X .../version.Version=26.11.3 -X .../version.Commit=v26.11.3`.
Differential matrix: `tests/fixtures/parity_check.py` (run by
`scripts/run-parity.sh`).

## Exact matches (verified against the oracle binary)

The matrix runs both servers on fresh data directories and compares 129
checks: **18 CLI checks** and **111 server observations**. All 129 match.

| Area | Checks |
|---|---|
| CLI | `--version`, `-V`, `version`, `--help`, `-h`, `help`, `help version`, `version --help`, `config --help`, `config`, `help config validate`, `config validate --help`, validate missing/empty dir, unknown flag, unknown command, `config --unknown`, `config state` with missing data (18) |
| Health/profile | `/healthz` status, content type, body and cache headers; instance profile before/after setup; access mode (18 CLI + server below) |
| Users/auth | invalid/empty user create, duplicate/invalid names, admin + second user, wrong password, sign-in body/cookie attributes, `/api/auth/me` with/without/bad token, refresh, sign-out, refresh after sign-out |
| Instance settings | `GENERAL`, `ACCESS`, `TAGS`, admin `STORAGE`, batchGet |
| Memos | create with `memoId`, duplicate error, comments (`parent`), get/list/missing, visibility access, default order, `pageSize` + protobuf `nextPageToken`, `orderBy`, filters (`pinned`, `content.contains`, `tags.exists`, `"work" in tags`, `visibility`, `parent == null`, `name in`, `has_link`, syntax error text), PATCH with masks, invalid visibility error, archive + `state=ARCHIVED` |
| Attachments | create/list/get, invalid base64 protojson message with line/column, bad-base64 column from raw body, set memo attachments, list memo attachments, memo JSON attachment, authenticated file download headers/body, anonymous 401, missing file 404 JSON shape, other user's attachment list |
| Relations | PATCH replace, validation keeps old relations, list with snippets, both memo sides, missing related memo error |
| Reactions | upsert idempotency, list, delete, list after |
| Shares | create with `expireTime`, list, anonymous shared memo (filtered relations and readable comment count), delete, get after delete (`not found`) |
| Spaces | create/get/update/list, non-member 404, members list (`spaceMembers`, no state field), SPACE memo create/read/filter, missing space error |
| MCP | bad Accept 400 text, bad Origin 403, initialize result, full 34-tool `tools/list` result (schemas, `ttlMs`, `cacheScope`), `auth_get_current_user`, `memo_get_memo`, `memo_list_memos`, `memo_create_memo`, `memo_update_memo`, missing memo error text, unknown tool `-32602`, missing/unknown/typed argument errors, `attachment_get_attachment`, `memo_delete_memo`, anonymous tool 401 result, notification 202, ping |

Normalization in the matrix: timestamps, JWTs, share tokens and instance
secret keys are replaced with placeholders; embedded JSON strings in MCP
result text are parsed and normalized the same way. Everything else is
compared structurally, including error messages and headers.

## Deliberate deviations and approximations

| Area | Upstream | memos-rs | Why |
|---|---|---|---|
| SQLite schema | Upstream migrations | Same `LATEST.sql` schema, schema version `26.11.1`, payload version 3 | Single snapshot migration only |
| CEL compiler errors | Full CEL parser diagnostics | EOF diagnostic matches the oracle; other syntax/semantic errors use the same `invalid filter: failed to compile filter: ERROR: <input>:L:C: ...` shape with a simplified message | The CEL grammar is not embedded |
| Filter language | Full CEL with all memo fields and functions | Fields: `name`, `creator`, `content`, `created_ts`, `updated_ts`, `pinned`, `visibility`, `space`, `parent`, `tags`, `has_*`, `content_size`-style fields limited to the documented subset; operators `== != < <= > >= && || ! in`, `now`, `duration`, `size`, `contains`, `startsWith`, `endsWith`, `tags.exists` | Hand-written parser/evaluator |
| Markdown payload | Goldmark AST extraction | Line/character parser for tags, links, code, task lists, inline images, H1 title and snippets | No Markdown AST crate in the dependency set |
| Base64 error column for MCP calls | Protojson column from the serialized request | REST calls compute the exact line/column from the raw body; MCP calls use line 1, column 1 because only the parsed JSON is available | Tool arguments are decoded before reaching the core |
| Startup logging | Init/rebuild log lines on first boot | Prints the same banner; does not print migration/payload-rebuild info lines | Cosmetic |
| Server error logging | slog text handler | Same `time=... level=ERROR msg="memos failed" error="..."` format for config commands; root flag errors use the oracle's `YYYY/MM/DD HH:MM:SS ERROR` line | Matched for tested cases |

## Not implemented

- **Databases**: MySQL and PostgreSQL (`--driver` rejects anything but sqlite).
- **Auth**: OAuth/OIDC, identity providers, linked identities, SSO, personal
  access token creation/management (token hash helper exists; no route).
  Password sign-in, refresh rotation, cookies and admin bootstrap are present.
- **Declarative configuration**: configuration files under `--config-dir` are
  not parsed or applied. `config validate/state/plan/apply` only support empty
  configuration directories. Non-empty directories return a clear error.
- **Webhooks, inbox, notifications, AI providers**: settings JSON round-trips
  defaults, but no delivery logic.
- **Spaces**: invitations (`space_*_invitation` MCP tools return a 501 tool
  error), member CRUD over REST (runtime core exists; REST exposes list only),
  and space metadata exposure rules are simplified.
- **Memo views**: list only (`MEMO_VIEWS` user setting read); create/get/update/
  delete are not routed.
- **Users**: list pagination ignores `pageToken`; user stats endpoint is
  simplified; batchGet ignores access-mode nuances.
- **Attachments**: local storage only (no S3/object storage); `listAttachments`
  ignores `filter`, `orderBy`, `pageSize` and `pageToken`; chunked upload and
  link metadata are not implemented. File serving supports single byte ranges
  only.
- **Memos**: `showDeleted` and search features beyond the filter subset;
  auto-link metadata; full Unicode/CJK snippet edge cases; comment list API
  beyond memo relations; `ListMemoShares` pagination.
- **Rate limiting, trusted proxies, private webhook allowlist**: flags are
  parsed but not enforced.
- **Unix sockets**: rejected with a clear error on this build.
- **Shell completions**: `completion bash|zsh|fish|powershell` prints a short
  placeholder script.
- **Demo mode**: `--demo` selects `memos_demo.db` and logs demo mode, but the
  upstream demo seed/reset behavior is not ported.

## Test evidence

- `cargo test`: 5 library unit tests (Markdown extraction, filter evaluation,
  compile errors) + 4 CLI integration tests (version flags, help assets,
  unknown flag/command, config validate).
- Differential matrix: 129/129 checks match the Go oracle on Windows
  (`python tests/fixtures/parity_check.py`, exit 0).
- `cargo fmt --check`: clean.
- `cargo clippy --all-targets -- -D warnings`: clean.
- `cargo build --release`: builds `memos` without `unsafe`.

## Known gaps that keep this below 10/10

- Full CEL grammar and exact compiler diagnostics are not ported.
- Declarative configuration files, OAuth/IDP, invitations, memo view CRUD,
  webhook delivery, S3 storage, rate limiting and full events/demo mode are
  not implemented.
- Only SQLite is supported.
- MCP tool surface covers the 34 curated tools, but invitation tools return a
  501 tool error and `attachment_list_attachments` ignores paging/filter args.
