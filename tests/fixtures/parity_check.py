#!/usr/bin/env python3
"""Differential parity check: memos-rs against the Memos 26.11.3 Go oracle.

Usage:
    python tests/fixtures/parity_check.py

Environment:
    ORACLE_BIN     path to the Go oracle binary (default ../.research/oracle/memos.exe)
    MEMOS_RS_BIN   path to the Rust binary (default target/debug/memos.exe)
    KEEP_TMP=1     keep temporary data directories
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE_BIN = Path(os.environ.get("ORACLE_BIN", ROOT.parent / ".research" / "oracle" / "memos.exe")).resolve()
RS_BIN = Path(os.environ.get("MEMOS_RS_BIN", ROOT / "target" / "debug" / "memos.exe")).resolve()

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
TS_LOG_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ")
SLOG_TIME_RE = re.compile(r"time=\S+ level=")
SHARE_NAME_RE = re.compile(r"/shares/[^/\"]+$")


def normalize_headers(headers):
    out = {}
    for k in ("content-type", "cache-control", "content-disposition"):
        if k in headers:
            out[k] = headers[k]
    if "grpc-metadata-set-cookie" in headers:
        v = headers["grpc-metadata-set-cookie"]
        v = re.sub(r"memos_refresh=[^;]+", "memos_refresh=<jwt>", v)
        v = re.sub(r"Expires=[^;]+", "Expires=<date>", v)
        out["set-cookie"] = v
    return out


def norm(obj, key=None):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("createTime", "updateTime", "expireTime", "accessTokenExpireTime", "generatedTime"):
                out[k] = "<time>"
            elif k in ("accessToken", "secretKey"):
                out[k] = "<token>"
            elif k in ("sizeBytes", "localStorageBytes"):
                out[k] = "<n>"
            else:
                out[k] = norm(v, k)
        return out
    if isinstance(obj, list):
        return [norm(x) for x in obj]
    if isinstance(obj, str):
        if ISO_RE.match(obj):
            return "<time>"
        if SHARE_NAME_RE.search(obj):
            return SHARE_NAME_RE.sub("/shares/<share>", obj)
        if obj.startswith("{") and obj.endswith("}"):
            try:
                return norm(json.loads(obj), key)
            except Exception:
                return obj
        # Protobuf deliberately varies the space after "proto:" per build
        # (U+00A0 or U+0020). Normalize the prefix before comparison.
        if obj.startswith("proto:\u00a0"):
            return "proto: " + obj[len("proto:\u00a0"):]
        return obj
    return obj


def norm_cli(text, replacements):
    for needle, repl in replacements:
        text = text.replace(needle, repl)
        text = text.replace(needle.replace("/", "\\"), repl)
    text = text.replace("\\\\?\\", "")
    text = TS_LOG_RE.sub("<ts> ", text)
    text = SLOG_TIME_RE.sub("time=<t> level=", text)
    return text.replace("\r\n", "\n")


def run_cli(binary, args, replacements):
    try:
        proc = subprocess.run([str(binary)] + args, capture_output=True, text=True, timeout=30)
        return {
            "code": proc.returncode,
            "stdout": norm_cli(proc.stdout, replacements),
            "stderr": norm_cli(proc.stderr, replacements),
        }
    except Exception as exc:  # pragma: no cover
        return {"code": -1, "stdout": "", "stderr": f"<error {exc}>"}


def cli_scenario(binary, tmp):
    empty = tmp / "empty-cfg"
    missing = tmp / "missing-cfg"
    data_missing = tmp / "no-data"
    empty.mkdir(parents=True, exist_ok=True)
    repl = [(str(tmp), "<TMP>"), (str(tmp).replace("\\", "\\\\"), "<TMP>")]
    out = {}
    cases = [
        ("version", ["--version"]),
        ("version_short", ["-V"]),
        ("version_cmd", ["version"]),
        ("help_long", ["--help"]),
        ("help_short", ["-h"]),
        ("help_cmd", ["help"]),
        ("help_version", ["help", "version"]),
        ("version_help", ["version", "--help"]),
        ("config_help", ["config", "--help"]),
        ("config_bare", ["config"]),
        ("help_config_validate", ["help", "config", "validate"]),
        ("config_validate_help", ["config", "validate", "--help"]),
        ("validate_missing", ["config", "validate", "--config-dir", str(missing)]),
        ("validate_empty", ["config", "validate", "--config-dir", str(empty)]),
        ("unknown_flag", ["--nope"]),
        ("unknown_cmd", ["bogus"]),
        ("config_unknown_flag", ["config", "--nope"]),
        ("config_state_no_data", ["config", "state", "--config-dir", str(empty), "--data", str(data_missing)]),
    ]
    for name, args in cases:
        out[name] = run_cli(binary, args, repl)
    return out


def http(base, method, path, body=None, headers=None, raw_body=False):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = resp.status
            raw = resp.read()
            rh = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        status = err.code
        raw = err.read()
        rh = {k.lower(): v for k, v in err.headers.items()}
    result = {"status": status, "headers": normalize_headers(rh)}
    text = raw.decode("utf-8", errors="replace")
    if raw_body:
        result["text"] = text
        return result
    ctype = rh.get("content-type", "")
    if "json" in ctype:
        try:
            result["json"] = json.loads(text)
        except Exception:
            result["text"] = text
    elif text:
        result["text"] = text
    return result


def r(base, method, path, body=None, headers=None):
    """Request and normalize the result for comparison."""
    res = http(base, method, path, body=body, headers=headers)
    return norm(res)


def mcp_call(base, token, method, params=None, rid=1, accept="application/json, text/event-stream", origin=None, host_header=None):
    headers = {"Accept": accept, "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if origin:
        headers["Origin"] = origin
    payload = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        payload["params"] = params
    res = http(base, "POST", "/mcp", body=payload, headers=headers)
    if host_header:
        pass
    return norm(res)


def scenario(base, token_box):
    obs = {}
    obs["health"] = http(base, "GET", "/healthz", raw_body=True)
    obs["profile_anon_before"] = r(base, "GET", "/api/instance/profile")
    obs["users_create_empty"] = r(base, "POST", "/api/users", {})
    obs["users_create_badname"] = r(base, "POST", "/api/users", {"username": "-bad", "password": "secret123"})
    obs["users_create_admin"] = r(base, "POST", "/api/users", {"username": "admin", "password": "secret123", "email": "admin@example.com"})
    obs["profile_anon_after"] = r(base, "GET", "/api/instance/profile")
    obs["signin_bad"] = r(base, "POST", "/api/auth/signin", {"passwordCredentials": {"username": "admin", "password": "wrong"}})
    signin = http(base, "POST", "/api/auth/signin", body={"passwordCredentials": {"username": "admin", "password": "secret123"}})
    token = signin.get("json", {}).get("accessToken", "")
    token_box["admin"] = token
    obs["signin_ok"] = norm(signin)
    auth = {"Authorization": "Bearer " + token}
    obs["auth_me"] = r(base, "GET", "/api/auth/me", headers=auth)
    obs["auth_me_anon"] = r(base, "GET", "/api/auth/me")
    obs["auth_me_badtoken"] = r(base, "GET", "/api/auth/me", headers={"Authorization": "Bearer not.a.jwt"})
    obs["users_list"] = r(base, "GET", "/api/users", headers=auth)
    obs["users_get_admin"] = r(base, "GET", "/api/users/admin", headers=auth)
    obs["users_get_missing"] = r(base, "GET", "/api/users/nobody", headers=auth)
    obs["users_create_alice"] = r(base, "POST", "/api/users", {"username": "alice", "password": "alicepass1"})
    alice_signin = http(base, "POST", "/api/auth/signin", body={"passwordCredentials": {"username": "alice", "password": "alicepass1"}})
    alice = alice_signin.get("json", {}).get("accessToken", "")
    token_box["alice"] = alice
    alice_auth = {"Authorization": "Bearer " + alice}

    # instance settings
    obs["setting_general"] = r(base, "GET", "/api/instance/settings/GENERAL")
    obs["setting_access"] = r(base, "GET", "/api/instance/settings/ACCESS")
    obs["setting_general_auth"] = r(base, "GET", "/api/instance/settings/GENERAL", headers=auth)
    obs["settings_batch"] = r(base, "POST", "/api/instance/settings:batchGet", {"names": ["instance/settings/GENERAL", "instance/settings/ACCESS", "instance/settings/TAGS"]}, headers=auth)
    obs["setting_tags_admin"] = r(base, "GET", "/api/instance/settings/TAGS", headers=auth)
    obs["setting_storage_admin"] = r(base, "GET", "/api/instance/settings/STORAGE", headers=auth)

    # memos
    m1_body = {"content": "Hello #world #work/project https://example.com task Heading\n\n**bold** and `code`", "visibility": "PUBLIC", "createTime": "2026-01-02T03:04:05Z"}
    obs["memo_create_m1"] = r(base, "POST", "/api/memos?memoId=m1", m1_body, headers=auth)
    obs["memo_create_m2"] = r(base, "POST", "/api/memos?memoId=m2", {"content": "second #new", "visibility": "PROTECTED", "createTime": "2026-01-02T03:04:06Z"}, headers=auth)
    obs["memo_create_m3"] = r(base, "POST", "/api/memos?memoId=m3", {"content": "third private #new", "visibility": "PRIVATE", "createTime": "2026-01-02T03:04:07Z"}, headers=auth)
    obs["memo_create_m4"] = r(base, "POST", "/api/memos?memoId=m4", {"content": "fourth #misc", "visibility": "PRIVATE", "pinned": True, "createTime": "2026-01-02T03:04:08Z"}, headers=auth)
    obs["memo_create_dup"] = r(base, "POST", "/api/memos?memoId=m1", {"content": "dup"}, headers=auth)
    obs["memo_create_comment"] = r(base, "POST", "/api/memos?memoId=c1", {"content": "a comment", "parent": "memos/m1", "visibility": "PUBLIC", "createTime": "2026-01-02T03:04:09Z"}, headers=auth)
    obs["memo_get_m1"] = r(base, "GET", "/api/memos/m1", headers=auth)
    obs["memo_get_missing"] = r(base, "GET", "/api/memos/nope", headers=auth)
    obs["memo_get_m3_alice"] = r(base, "GET", "/api/memos/m3", headers=alice_auth)
    obs["memo_list_anon_private"] = r(base, "GET", "/api/memos")
    obs["memo_list_admin"] = r(base, "GET", "/api/memos", headers=auth)
    obs["memo_list_alice"] = r(base, "GET", "/api/memos", headers=alice_auth)
    obs["memo_list_page1"] = r(base, "GET", "/api/memos?pageSize=2", headers=auth)
    tok = ""
    p1 = http(base, "GET", "/api/memos?pageSize=2", headers=auth)
    tok = p1.get("json", {}).get("nextPageToken", "")
    obs["memo_list_page2"] = r(base, "GET", "/api/memos?pageToken=" + urllib.parse.quote(tok), headers=auth)
    obs["memo_list_filter_pinned"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote("pinned == true"), headers=auth)
    obs["memo_list_filter_content"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('content.contains("Hello")'), headers=auth)
    obs["memo_list_filter_tags_exists"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('tags.exists(t, t == "new")'), headers=auth)
    obs["memo_list_filter_in_tags"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('"work" in tags'), headers=auth)
    obs["memo_list_filter_public"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('visibility == "PUBLIC"'), headers=auth)
    obs["memo_list_filter_parent_null"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote("parent == null"), headers=auth)
    obs["memo_list_filter_name_in"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('name in ["memos/m1", "memos/m2"]'), headers=auth)
    obs["memo_list_filter_has_link"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote("has_link"), headers=auth)
    obs["memo_list_filter_bad"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote("pinned =="), headers=auth)
    obs["memo_list_order"] = r(base, "GET", "/api/memos?orderBy=" + urllib.parse.quote("pinned desc,create_time asc"), headers=auth)

    obs["memo_update_m1"] = r(base, "PATCH", "/api/memos/m1?updateMask=content,visibility,pinned", {"content": "Updated #fresh #work/project https://example.com", "visibility": "PROTECTED", "pinned": True}, headers=auth)
    obs["memo_get_m1_updated"] = r(base, "GET", "/api/memos/m1", headers=auth)
    obs["memo_update_m2_pin"] = r(base, "PATCH", "/api/memos/m2?updateMask=pinned", {"pinned": True}, headers=auth)
    obs["memo_list_filter_pinned2"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote("pinned == true"), headers=auth)
    obs["memo_update_m3_alice"] = r(base, "PATCH", "/api/memos/m3?updateMask=content", {"content": "hacked"}, headers=alice_auth)
    obs["memo_update_m1_invisibility"] = r(base, "PATCH", "/api/memos/m1?updateMask=visibility", {"visibility": "BOGUS"}, headers=auth)
    obs["memo_get_comment"] = r(base, "GET", "/api/memos/c1", headers=auth)
    obs["memo_archive_m4"] = r(base, "PATCH", "/api/memos/m4?updateMask=state", {"state": "ARCHIVED"}, headers=auth)
    obs["memo_list_archived"] = r(base, "GET", "/api/memos?state=ARCHIVED", headers=auth)

    # attachments
    att_content = base64.b64encode(b"hello attachment\n").decode()
    obs["att_create"] = r(base, "POST", "/api/attachments?attachmentId=att1", {"filename": "hello.txt", "type": "text/plain", "content": att_content}, headers=auth)
    obs["att_create_bad_b64"] = r(base, "POST", "/api/attachments?attachmentId=attbad", {"filename": "x.txt", "type": "text/plain", "content": "!!!notbase64"}, headers=auth)
    obs["att_get"] = r(base, "GET", "/api/attachments/att1", headers=auth)
    obs["att_list"] = r(base, "GET", "/api/attachments", headers=auth)
    obs["att_list_alice"] = r(base, "GET", "/api/attachments", headers=alice_auth)
    obs["memo_set_attachments"] = r(base, "PATCH", "/api/memos/m1/attachments", {"attachments": [{"name": "attachments/att1"}]}, headers=auth)
    obs["memo_list_attachments"] = r(base, "GET", "/api/memos/m1/attachments", headers=auth)
    obs["memo_get_m1_att"] = r(base, "GET", "/api/memos/m1", headers=auth)
    obs["file_auth"] = http(base, "GET", "/file/attachments/att1/hello.txt", headers=auth, raw_body=True)
    obs["file_anon"] = r(base, "GET", "/file/attachments/att1/hello.txt")
    obs["file_missing"] = r(base, "GET", "/file/attachments/nope/hello.txt", headers=auth)

    # relations
    obs["relations_set"] = r(base, "PATCH", "/api/memos/m2/relations", {"relations": [{"memo": {"name": "memos/m2"}, "relatedMemo": {"name": "memos/m1"}, "type": "REFERENCE"}]}, headers=auth)
    obs["relations_list"] = r(base, "GET", "/api/memos/m2/relations", headers=auth)
    obs["memo_get_m2_rel"] = r(base, "GET", "/api/memos/m2", headers=auth)
    obs["memo_get_m1_rel"] = r(base, "GET", "/api/memos/m1", headers=auth)
    obs["relations_set_missing"] = r(base, "PATCH", "/api/memos/m2/relations", {"relations": [{"memo": {"name": "memos/m2"}, "relatedMemo": {"name": "memos/nope"}, "type": "REFERENCE"}]}, headers=auth)

    # reactions
    obs["reaction_upsert"] = r(base, "POST", "/api/memos/m1/reactions", {"reaction": {"reactionType": "THUMBS_UP"}}, headers=auth)
    obs["reaction_list"] = r(base, "GET", "/api/memos/m1/reactions", headers=auth)
    reaction_id = ""
    rr = http(base, "POST", "/api/memos/m1/reactions", body={"reaction": {"reactionType": "THUMBS_UP"}}, headers=auth)
    rname = rr.get("json", {}).get("name", "")
    if "/" in rname:
        reaction_id = rname.rsplit("/", 1)[-1]
    obs["reaction_delete"] = r(base, "DELETE", "/api/memos/m1/reactions/" + reaction_id, headers=auth)
    obs["reaction_list_after"] = r(base, "GET", "/api/memos/m1/reactions", headers=auth)

    # shares
    share = http(base, "POST", "/api/memos/m1/shares", body={"expireTime": "2030-01-01T00:00:00Z"}, headers=auth)
    obs["share_create"] = norm(share)
    share_name = share.get("json", {}).get("name", "")
    share_token = share_name.rsplit("/", 1)[-1] if share_name else ""
    obs["share_list"] = r(base, "GET", "/api/memos/m1/shares", headers=auth)
    obs["share_get_anon"] = r(base, "GET", "/api/shares/" + share_token + "/memo")
    obs["share_delete"] = r(base, "DELETE", "/api/memos/m1/shares/" + share_token, headers=auth)
    obs["share_get_after_delete"] = r(base, "GET", "/api/shares/" + share_token + "/memo")

    # spaces
    obs["space_create"] = r(base, "POST", "/api/spaces?spaceId=team", {"title": "Team", "description": "Team space"}, headers=auth)
    obs["space_get"] = r(base, "GET", "/api/spaces/team", headers=auth)
    obs["space_update"] = r(base, "PATCH", "/api/spaces/team?updateMask=description", {"description": "New description"}, headers=auth)
    obs["space_list"] = r(base, "GET", "/api/spaces", headers=auth)
    obs["space_get_alice"] = r(base, "GET", "/api/spaces/team", headers=alice_auth)
    obs["space_members"] = r(base, "GET", "/api/spaces/team/members", headers=auth)
    obs["memo_create_space"] = r(base, "POST", "/api/memos?memoId=m6", {"content": "space memo", "visibility": "SPACE", "space": "spaces/team", "createTime": "2026-01-02T03:04:10Z"}, headers=auth)
    obs["memo_get_space_alice"] = r(base, "GET", "/api/memos/m6", headers=alice_auth)
    obs["memo_create_space_nospace"] = r(base, "POST", "/api/memos", {"content": "bad", "visibility": "SPACE"}, headers=auth)
    obs["memo_filter_space"] = r(base, "GET", "/api/memos?filter=" + urllib.parse.quote('space == "spaces/team"'), headers=auth)

    # MCP
    obs["mcp_bad_accept"] = r(base, "POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, headers={"Accept": "application/json", "Content-Type": "application/json"})
    obs["mcp_bad_origin"] = http(base, "POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "initialize"}, headers={"Accept": "application/json, text/event-stream", "Origin": "http://evil.example", "Content-Type": "application/json"}, raw_body=True)
    obs["mcp_init"] = mcp_call(base, token, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "parity", "version": "1"}})
    obs["mcp_tools_list"] = mcp_call(base, token, "tools/list", {})
    obs["mcp_whoami"] = mcp_call(base, token, "tools/call", {"name": "auth_get_current_user", "arguments": {}})
    obs["mcp_get_memo"] = mcp_call(base, token, "tools/call", {"name": "memo_get_memo", "arguments": {"memo": "memos/m1"}})
    obs["mcp_list_memos"] = mcp_call(base, token, "tools/call", {"name": "memo_list_memos", "arguments": {"pageSize": 2}})
    obs["mcp_create_memo"] = mcp_call(base, token, "tools/call", {"name": "memo_create_memo", "arguments": {"memoId": "mcp1", "body": {"content": "from mcp #mcp"}}})
    obs["mcp_update_memo"] = mcp_call(base, token, "tools/call", {"name": "memo_update_memo", "arguments": {"memo": "memos/mcp1", "updateMask": "content", "body": {"content": "mcp updated"}}})
    obs["mcp_get_missing"] = mcp_call(base, token, "tools/call", {"name": "memo_get_memo", "arguments": {"memo": "memos/nope"}})
    obs["mcp_unknown_tool"] = mcp_call(base, token, "tools/call", {"name": "list_memos", "arguments": {}})
    obs["mcp_missing_arg"] = mcp_call(base, token, "tools/call", {"name": "memo_get_memo", "arguments": {}})
    obs["mcp_unknown_arg"] = mcp_call(base, token, "tools/call", {"name": "memo_get_memo", "arguments": {"memo": "memos/m1", "bogus": 1}})
    obs["mcp_bad_type"] = mcp_call(base, token, "tools/call", {"name": "memo_list_memos", "arguments": {"pageSize": "two"}})
    obs["mcp_attachment_get"] = mcp_call(base, token, "tools/call", {"name": "attachment_get_attachment", "arguments": {"attachment": "attachments/att1"}})
    obs["mcp_delete_memo"] = mcp_call(base, token, "tools/call", {"name": "memo_delete_memo", "arguments": {"memo": "memos/mcp1"}})
    obs["mcp_anon_whoami"] = mcp_call(base, "", "tools/call", {"name": "auth_get_current_user", "arguments": {}})
    obs["mcp_notification"] = r(base, "POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json", "Authorization": "Bearer " + token})
    obs["mcp_ping"] = mcp_call(base, token, "ping", {})

    # refresh + signout
    cookie = None
    sc = signin.get("headers", {}).get("grpc-metadata-set-cookie", "")
    mm = re.search(r"memos_refresh=([^;]+)", sc)
    if mm:
        cookie = "memos_refresh=" + mm.group(1)
    obs["auth_refresh"] = r(base, "POST", "/api/auth/refresh", headers={"Cookie": cookie or ""})
    obs["auth_signout"] = r(base, "POST", "/api/auth/signout", headers={"Authorization": "Bearer " + token, "Cookie": cookie or ""})
    obs["auth_refresh_after_signout"] = r(base, "POST", "/api/auth/refresh", headers={"Cookie": cookie or ""})
    return obs


def diff(a, b, path="", out=None):
    if out is None:
        out = []
    if type(a) != type(b):
        out.append(f"{path or '.'}: type {type(a).__name__} != {type(b).__name__}: oracle={a!r:.160} rs={b!r:.160}")
        return out
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append(f"{path}.{k}: missing in oracle (rs={b[k]!r:.160})")
            elif k not in b:
                out.append(f"{path}.{k}: missing in rs (oracle={a[k]!r:.160})")
            else:
                diff(a[k], b[k], f"{path}.{k}", out)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append(f"{path}: list length {len(a)} != {len(b)}")
        for i in range(min(len(a), len(b))):
            diff(a[i], b[i], f"{path}[{i}]", out)
    elif a != b:
        out.append(f"{path or '.'}: {a!r:.200} != {b!r:.200}")
    return out


def wait_ready(base, proc, log_path, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            log = Path(log_path).read_text(encoding="utf-8", errors="replace") if Path(log_path).exists() else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {log[:1000]}")
        try:
            with urllib.request.urlopen(base + "/healthz", timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError(f"server on {base} did not become ready")


def start_server(binary, data_dir, port, log_path, extra=None):
    args = [str(binary), "--data", str(data_dir), "--port", str(port)]
    if extra:
        args.extend(extra)
    log = open(log_path, "wb")
    proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, cwd=str(ROOT))
    base = f"http://127.0.0.1:{port}"
    try:
        wait_ready(base, proc, log_path)
    except Exception:
        proc.terminate()
        raise
    return proc, base, log


def main():
    if not ORACLE_BIN.exists():
        print(f"FAIL: oracle binary not found: {ORACLE_BIN}")
        return 2
    if not RS_BIN.exists():
        print(f"FAIL: memos-rs binary not found: {RS_BIN} (run cargo build)")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="memos-parity-"))
    procs = []
    logs = []
    try:
        oracle_dir = tmp / "oracle"
        rs_dir = tmp / "rs"
        oracle_dir.mkdir()
        rs_dir.mkdir()
        oracle_data = oracle_dir / "data"
        rs_data = rs_dir / "data"
        oracle_data.mkdir()
        rs_data.mkdir()
        oracle_proc, oracle_base, oracle_log = start_server(ORACLE_BIN, oracle_data, 18111, oracle_dir / "server.log")
        procs.append(oracle_proc)
        logs.append(oracle_log)
        rs_proc, rs_base, rs_log = start_server(RS_BIN, rs_data, 18112, rs_dir / "server.log")
        procs.append(rs_proc)
        logs.append(rs_log)

        oracle_obs = {"cli": cli_scenario(ORACLE_BIN, oracle_dir)}
        rs_obs = {"cli": cli_scenario(RS_BIN, rs_dir)}
        tok_o, tok_r = {}, {}
        oracle_obs["server"] = scenario(oracle_base, tok_o)
        rs_obs["server"] = scenario(rs_base, tok_r)

        failures = 0
        all_diffs = []
        for section in ("cli", "server"):
            keys = sorted(set(oracle_obs[section]) | set(rs_obs[section]))
            section_fail = 0
            for key in keys:
                if key not in oracle_obs[section]:
                    print(f"  DIFF {section}.{key}: missing in oracle")
                    section_fail += 1
                    continue
                if key not in rs_obs[section]:
                    print(f"  DIFF {section}.{key}: missing in rs")
                    section_fail += 1
                    continue
                d = diff(oracle_obs[section][key], rs_obs[section][key], f"{section}.{key}")
                if d:
                    section_fail += 1
                    all_diffs.append((f"{section}.{key}", d))
            print(f"[{section}] {len(keys) - section_fail}/{len(keys)} checks match")
            failures += section_fail
        if failures:
            print(f"\n{failures} mismatching checks:")
            for name, d in all_diffs:
                print(f"\n--- {name} ({len(d)} diffs)")
                for line in d[:12]:
                    print("  " + line)
                if len(d) > 12:
                    print(f"  ... {len(d) - 12} more")
            if os.environ.get("DUMP_JSON"):
                (tmp / "oracle.json").write_text(json.dumps(oracle_obs, ensure_ascii=False, indent=2), encoding="utf-8")
                (tmp / "rs.json").write_text(json.dumps(rs_obs, ensure_ascii=False, indent=2), encoding="utf-8")
                print(f"\nfull observations written to {tmp}")
            return 1
        print("\nAll differential checks match.")
        return 0
    finally:
        for proc in procs:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for log in logs:
            try:
                log.close()
            except Exception:
                pass
        if os.environ.get("KEEP_TMP"):
            print(f"kept temp dir: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
