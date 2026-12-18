use crate::api::{self, ApiError};
use crate::db::User;
use crate::memos_api::{self, ListParams};
use crate::AppState;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::collections::HashMap;

const TOOLS_JSON: &str = include_str!("../assets/mcp-tools.json");

fn tools_catalog() -> Vec<Value> {
    serde_json::from_str::<Vec<Value>>(TOOLS_JSON).unwrap_or_default()
}

fn plain_error(status: StatusCode, text: &str) -> Response {
    let mut resp = (status, format!("{text}\n")).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    resp
}

fn accepted_response() -> Response {
    let mut resp = StatusCode::ACCEPTED.into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    resp
}

fn mcp_json(status: StatusCode, value: Value) -> Response {
    let mut resp = (status, axum::Json(value)).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp
}

fn host_of(url: &str) -> String {
    let trimmed = url.trim();
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    host.to_ascii_lowercase()
}

fn scheme_of(url: &str) -> String {
    url.trim()
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default()
}

fn origin_allowed(host_header: &str, origin: &str, instance_url: &str) -> bool {
    if origin.is_empty() {
        return true;
    }
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if scheme.is_empty() {
        return false;
    }
    let origin_host = rest.split('/').next().unwrap_or("");
    if origin_host.is_empty() {
        return false;
    }
    if origin_host.eq_ignore_ascii_case(host_header) {
        return true;
    }
    if instance_url.is_empty() {
        return false;
    }
    scheme_of(origin).eq_ignore_ascii_case(&scheme_of(instance_url))
        && origin_host.eq_ignore_ascii_case(&host_of(instance_url))
}

fn json_rpc_result(id: Value, result: Value) -> Response {
    mcp_json(
        StatusCode::OK,
        json!({"jsonrpc": "2.0", "id": id, "result": result}),
    )
}

fn json_rpc_error(id: Value, code: i32, message: impl Into<String>) -> Response {
    mcp_json(
        StatusCode::OK,
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}}),
    )
}

pub async fn handle_mcp(
    State(state): State<AppState>,
    Extension(api::CurrentUser(viewer)): Extension<api::CurrentUser>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !origin_allowed(&host, &origin, &state.config.instance_url) {
        let mut resp = StatusCode::FORBIDDEN.into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store, must-revalidate"),
        );
        return resp;
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !accept.contains("application/json") || !accept.contains("text/event-stream") {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "Accept must contain both 'application/json' and 'text/event-stream'",
        );
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return mcp_json(
                StatusCode::BAD_REQUEST,
                json!({"jsonrpc": "2.0", "id": Value::Null, "error": {"code": -32700, "message": format!("failed to decode request: {e}")}}),
            );
        }
    };
    let Some(obj) = request.as_object() else {
        return json_rpc_error(Value::Null, -32600, "invalid request");
    };
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let id = obj.get("id").cloned();
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    let is_notification =
        !obj.contains_key("id") || id.as_ref().map(Value::is_null).unwrap_or(true);
    match method {
        "notifications/initialized" | "notifications/cancelled" => accepted_response(),
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-06-18");
            let version = if requested.starts_with("202") {
                requested
            } else {
                "2025-06-18"
            };
            let result = json!({
                "capabilities": {"tools": {}},
                "protocolVersion": version,
                "serverInfo": {"name": "memos", "version": crate::VERSION},
            });
            if is_notification {
                accepted_response()
            } else {
                json_rpc_result(id.unwrap_or(Value::Null), result)
            }
        }
        "ping" => {
            if is_notification {
                accepted_response()
            } else {
                json_rpc_result(id.unwrap_or(Value::Null), json!({}))
            }
        }
        "tools/list" => {
            if is_notification {
                return accepted_response();
            }
            let result = json!({
                "tools": tools_catalog(),
                "ttlMs": 86400000,
                "cacheScope": "public",
            });
            json_rpc_result(id.unwrap_or(Value::Null), result)
        }
        "tools/call" => {
            if is_notification {
                return accepted_response();
            }
            let rid = id.unwrap_or(Value::Null);
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return json_rpc_error(rid, -32602, "missing tool name");
            };
            let catalog = tools_catalog();
            let Some(tool) = catalog
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
            else {
                return json_rpc_error(rid, -32602, format!("unknown tool \"{name}\""));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                let result =
                    tool_error_result("failed to decode MCP tool arguments: invalid arguments");
                return json_rpc_result(rid, result);
            }
            let args = arguments.as_object().unwrap();
            let schema = tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Err(msg) = validate_arguments(&schema, args) {
                return json_rpc_result(rid, tool_error_result(&msg));
            }
            let meta = tool.get("_meta").cloned().unwrap_or_else(|| json!({}));
            let http_method = meta.get("method").and_then(Value::as_str).unwrap_or("");
            let path = meta.get("path").and_then(Value::as_str).unwrap_or("");
            let body_arg = args.get("body").cloned().unwrap_or_else(|| json!({}));
            match execute_tool(
                &state,
                viewer.as_ref(),
                http_method,
                path,
                name,
                args,
                &body_arg,
            ) {
                Ok(value) => {
                    let structured = normalize_structured(value);
                    let text =
                        serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
                    json_rpc_result(
                        rid,
                        json!({
                            "content": [{"type": "text", "text": text}],
                            "structuredContent": structured,
                        }),
                    )
                }
                Err(e) => {
                    let status_text = format!(
                        "{} {}",
                        e.status.as_u16(),
                        e.status.canonical_reason().unwrap_or("").trim()
                    );
                    let msg = format!("{}: {}", status_text.trim(), e.message);
                    json_rpc_result(rid, tool_error_result(&msg))
                }
            }
        }
        other => {
            if is_notification {
                return accepted_response();
            }
            json_rpc_error(
                id.unwrap_or(Value::Null),
                -32601,
                format!("unknown method {other:?}"),
            )
        }
    }
}

fn tool_error_result(message: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": message}],
        "isError": true,
    })
}

fn normalize_structured(value: Value) -> Value {
    match value {
        Value::Null => json!({"ok": true}),
        Value::Object(_) => value,
        Value::Array(_) => json!({"result": value}),
        other => json!({"result": other}),
    }
}

// ---------- argument validation ----------

fn resolve_ref<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(name) = r.strip_prefix("#/$defs/") {
            if let Some(def) = root.get("$defs").and_then(|d| d.get(name)) {
                return def;
            }
        }
    }
    schema
}

fn schema_types(schema: &Value) -> Vec<String> {
    match schema.get("type") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn type_matches(t: &str, value: &Value) -> bool {
    match t {
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false)
        }
        "number" => value.is_number(),
        "object" => value.is_object(),
        "string" => value.is_string(),
        "null" => value.is_null(),
        _ => true,
    }
}

fn validate_schema(root: &Value, schema: &Value, path: &str, value: &Value) -> Result<(), String> {
    let schema = resolve_ref(root, schema);
    if let Some(list) = schema.get("allOf").and_then(Value::as_array) {
        for sub in list {
            validate_schema(root, sub, path, value)?;
        }
    }
    if value.is_null() {
        return Ok(());
    }
    let mut types = schema_types(schema);
    if types.is_empty() && schema.get("properties").is_some() {
        types.push("object".to_string());
    }
    if !types.is_empty() && !types.iter().any(|t| type_matches(t, value)) {
        return Err(format!("argument \"{path}\" must be {}", types[0]));
    }
    if let Some(obj) = value.as_object() {
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for req in required.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(req) || obj.get(req).map(Value::is_null).unwrap_or(true) {
                        let child = if path == "argument" {
                            req.to_string()
                        } else {
                            format!("{path}.{req}")
                        };
                        return Err(format!("missing required argument \"{child}\""));
                    }
                }
            }
            if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
                for key in obj.keys() {
                    if !props.contains_key(key) {
                        let child = if path == "argument" {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        return Err(format!("unknown argument \"{child}\""));
                    }
                }
            }
            for (key, val) in obj {
                if let Some(child_schema) = props.get(key) {
                    let child = if path == "argument" {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    validate_schema(root, child_schema, &child, val)?;
                }
            }
            if let Some(min) = schema.get("minProperties").and_then(Value::as_u64) {
                if (obj.len() as u64) < min {
                    return Err(format!(
                        "MCP tool arguments do not match input schema: property count at root must be >= {min}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_arguments(schema: &Value, args: &serde_json::Map<String, Value>) -> Result<(), String> {
    let value = Value::Object(args.clone());
    validate_schema(schema, schema, "argument", &value)
}

// ---------- path helpers ----------

fn path_placeholder_names(path: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let Some(end_rel) = rest[start..].find('}') else {
            break;
        };
        let end = start + end_rel;
        names.push(rest[start + 1..end].to_string());
        rest = &rest[end + 1..];
    }
    names
}

fn trim_resource_prefix(placeholder: &str, value: &str) -> String {
    match placeholder {
        "attachment" => value
            .strip_prefix("attachments/")
            .unwrap_or(value)
            .to_string(),
        "memo" => value.strip_prefix("memos/").unwrap_or(value).to_string(),
        "space" => value.strip_prefix("spaces/").unwrap_or(value).to_string(),
        "user" => value.strip_prefix("users/").unwrap_or(value).to_string(),
        "reaction" => value.rsplit('/').next().unwrap_or(value).to_string(),
        "member" => value.rsplit('/').next().unwrap_or(value).to_string(),
        "invitation" => value.rsplit('/').next().unwrap_or(value).to_string(),
        _ => value.to_string(),
    }
}

fn resolve_path(path: &str, args: &serde_json::Map<String, Value>) -> (String, Vec<String>) {
    let placeholders = path_placeholder_names(path);
    let mut resolved = path.to_string();
    for ph in &placeholders {
        let raw = match args.get(ph) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        };
        let id = trim_resource_prefix(ph, &raw);
        resolved = resolved.replace(&format!("{{{ph}}}"), &id);
    }
    (resolved, placeholders)
}

fn arg_string(args: &serde_json::Map<String, Value>, name: &str) -> String {
    match args.get(name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn arg_i32(args: &serde_json::Map<String, Value>, name: &str) -> i32 {
    match args.get(name) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) as i32,
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn mask_from_args(args: &serde_json::Map<String, Value>) -> Vec<String> {
    match args.get("updateMask") {
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn memo_name_from_path(resolved: &str) -> String {
    // resolved looks like /api/memos/{memo}[/...]
    resolved.to_string()
}

fn extract_path_ids(resolved: &str) -> HashMap<String, String> {
    // Extract ids from resolved path without needing the template.
    let mut out = HashMap::new();
    let segs: Vec<&str> = resolved.trim_matches('/').split('/').collect();
    if let Some(pos) = segs.iter().position(|s| *s == "memos") {
        if let Some(v) = segs.get(pos + 1) {
            out.insert("memo".to_string(), (*v).to_string());
        }
        if let Some(rpos) = segs.iter().position(|s| *s == "reactions") {
            if let Some(v) = segs.get(rpos + 1) {
                out.insert("reaction".to_string(), (*v).to_string());
            }
        }
    }
    if let Some(pos) = segs.iter().position(|s| *s == "attachments") {
        if let Some(v) = segs.get(pos + 1) {
            out.insert("attachment".to_string(), (*v).to_string());
        }
    }
    if let Some(pos) = segs.iter().position(|s| *s == "spaces") {
        if let Some(v) = segs.get(pos + 1) {
            out.insert("space".to_string(), (*v).to_string());
        }
        if let Some(mpos) = segs.iter().position(|s| *s == "members") {
            if let Some(v) = segs.get(mpos + 1) {
                out.insert("member".to_string(), (*v).to_string());
            }
        }
        if let Some(ipos) = segs.iter().position(|s| *s == "invitations") {
            if let Some(v) = segs.get(ipos + 1) {
                let trimmed = v.split(':').next().unwrap_or(v);
                out.insert("invitation".to_string(), trimmed.to_string());
            }
        }
    }
    if let Some(pos) = segs.iter().position(|s| *s == "users") {
        if let Some(v) = segs.get(pos + 1) {
            out.insert("user".to_string(), (*v).to_string());
        }
    }
    out
}

fn unsupported(message: &str) -> ApiError {
    ApiError::new(12, message)
}

#[allow(clippy::too_many_arguments)]
fn execute_tool(
    state: &AppState,
    viewer: Option<&User>,
    http_method: &str,
    path_template: &str,
    name: &str,
    args: &serde_json::Map<String, Value>,
    body: &Value,
) -> Result<Value, ApiError> {
    let (resolved, _placeholders) = resolve_path(path_template, args);
    let ids = extract_path_ids(&resolved);
    let memo_id = ids.get("memo").cloned().unwrap_or_default();
    let _ = memo_name_from_path(&resolved);
    match (http_method, path_template) {
        ("GET", "/api/auth/me") => {
            let Some(v) = viewer else {
                return Err(ApiError::unauthenticated("authentication required"));
            };
            Ok(json!({"user": api::user_json(v, Some(v))}))
        }
        ("GET", "/api/memos") => {
            let p = ListParams {
                page_size: arg_i32(args, "pageSize"),
                page_token: arg_string(args, "pageToken"),
                filter: arg_string(args, "filter").trim().to_string(),
                order_by: arg_string(args, "orderBy"),
                state: arg_string(args, "state"),
            };
            memos_api::list_memos_core(state, viewer, &p)
        }
        ("POST", "/api/memos") => {
            let memo_id = args.get("memoId").and_then(Value::as_str);
            memos_api::create_memo_core(state, viewer, body, memo_id)
        }
        ("GET", "/api/memos/{memo}") => {
            memos_api::get_memo_core(state, viewer, &format!("memos/{memo_id}"))
        }
        ("PATCH", "/api/memos/{memo}") => memos_api::update_memo_core(
            state,
            viewer,
            &format!("memos/{memo_id}"),
            body,
            mask_from_args(args),
        ),
        ("DELETE", "/api/memos/{memo}") => {
            memos_api::delete_memo_core(state, viewer, &format!("memos/{memo_id}"))
        }
        ("GET", "/api/memos/{memo}/attachments") => {
            memos_api::list_memo_attachments_core(state, viewer, &memo_id)
        }
        ("PATCH", "/api/memos/{memo}/attachments") => {
            memos_api::set_memo_attachments_core(state, viewer, &memo_id, body)
        }
        ("GET", "/api/memos/{memo}/relations") => {
            memos_api::list_memo_relations_core(state, viewer, &memo_id)
        }
        ("PATCH", "/api/memos/{memo}/relations") => {
            memos_api::set_memo_relations_core(state, viewer, &memo_id, body)
        }
        ("GET", "/api/memos/{memo}/reactions") => {
            memos_api::list_memo_reactions_core(state, viewer, &memo_id)
        }
        ("POST", "/api/memos/{memo}/reactions") => {
            memos_api::upsert_memo_reaction_core(state, viewer, &memo_id, body)
        }
        ("DELETE", "/api/memos/{memo}/reactions/{reaction}") => {
            let reaction = ids
                .get("reaction")
                .cloned()
                .unwrap_or_else(|| arg_string(args, "reaction"));
            memos_api::delete_memo_reaction_core(state, viewer, &memo_id, &reaction)
        }
        ("GET", "/api/attachments") => memos_api::list_attachments_core(state, viewer),
        ("POST", "/api/attachments") => {
            let aid = args.get("attachmentId").and_then(Value::as_str);
            memos_api::create_attachment_core(state, viewer, aid, body)
        }
        ("GET", "/api/attachments/{attachment}") => {
            let aid = ids.get("attachment").cloned().unwrap_or_default();
            memos_api::get_attachment_core(state, viewer, &aid)
        }
        ("DELETE", "/api/attachments/{attachment}") => {
            let aid = ids.get("attachment").cloned().unwrap_or_default();
            memos_api::delete_attachment_core(state, viewer, &aid)
        }
        ("GET", "/api/users/{user}/views") => {
            let user = ids.get("user").cloned().unwrap_or_default();
            memos_api::list_user_memo_views_core(state, viewer, &user)
        }
        ("GET", "/api/spaces") => memos_api::list_spaces_core(state, viewer),
        ("POST", "/api/spaces") => {
            let sid = args.get("spaceId").and_then(Value::as_str);
            memos_api::create_space_core(state, viewer, sid, body)
        }
        ("GET", "/api/spaces/{space}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            memos_api::get_space_core(state, viewer, &sid)
        }
        ("PATCH", "/api/spaces/{space}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            memos_api::update_space_core(state, viewer, &sid, mask_from_args(args), body)
        }
        ("DELETE", "/api/spaces/{space}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            memos_api::delete_space_core(state, viewer, &sid)
        }
        ("GET", "/api/spaces/{space}/members") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            memos_api::list_space_members_core(state, viewer, &sid)
        }
        ("GET", "/api/spaces/{space}/members/{member}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            let member = ids.get("member").cloned().unwrap_or_default();
            memos_api::get_space_member_core(state, viewer, &sid, &member)
        }
        ("PATCH", "/api/spaces/{space}/members/{member}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            let member = ids.get("member").cloned().unwrap_or_default();
            memos_api::update_space_member_core(
                state,
                viewer,
                &sid,
                &member,
                mask_from_args(args),
                body,
            )
        }
        ("DELETE", "/api/spaces/{space}/members/{member}") => {
            let sid = ids.get("space").cloned().unwrap_or_default();
            let member = ids.get("member").cloned().unwrap_or_default();
            memos_api::delete_space_member_core(state, viewer, &sid, &member)
        }
        (_, p) if p.contains("/invitations") || p.ends_with("/spaceInvitations") => Err(
            unsupported("space invitations are not supported by memos-rs"),
        ),
        _ => Err(unsupported(&format!(
            "tool {name} is not supported by memos-rs"
        ))),
    }
}
