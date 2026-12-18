use crate::api::{self, decode_page_token, encode_page_token, parse_body, ApiError, CurrentUser};
use crate::auth::{self, parse_rfc3339, rfc3339};
use crate::db::{self, AttachmentRow, MemoRow, SpaceRow, User};
use crate::filter::{CompiledFilter, FilterContext};
use crate::markdown;
use crate::AppState;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;

// ---------- helpers ----------

fn is_active_admin(viewer: Option<&User>) -> bool {
    viewer
        .map(|u| u.role == "ADMIN" && u.row_status == "NORMAL")
        .unwrap_or(false)
}

fn is_active_user(viewer: Option<&User>) -> bool {
    viewer.map(|u| u.row_status == "NORMAL").unwrap_or(false)
}

fn is_space_member(conn: &Connection, space_id: i64, user_id: i64) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM space_member WHERE space_id=?1 AND user_id=?2
         AND status='ACTIVE' AND role IN ('ADMIN','USER')",
        params![space_id, user_id],
        |row| row.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .unwrap_or(false)
}

fn space_role(conn: &Connection, space_id: i64, user_id: i64) -> String {
    conn.query_row(
        "SELECT role FROM space_member WHERE space_id=?1 AND user_id=?2 AND status='ACTIVE'",
        params![space_id, user_id],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_else(|| "ROLE_UNSPECIFIED".to_string())
}

fn get_username(conn: &Connection, user_id: i64) -> String {
    conn.query_row(
        "SELECT username FROM user WHERE id=?1",
        params![user_id],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_default()
}

pub fn parse_memo_name(name: &str) -> Result<String, ApiError> {
    name.strip_prefix("memos/")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiError::invalid(format!("invalid memo name {name:?}")))
}

fn parse_space_name(name: &str) -> Result<String, ApiError> {
    name.strip_prefix("spaces/")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiError::invalid(format!("invalid space name {name:?}")))
}

fn valid_uid(uid: &str) -> bool {
    let bytes = uid.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 36
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn generate_short_uid() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out = String::with_capacity(22);
    for _ in 0..22 {
        let b = rand::random::<u8>() as usize % ALPHABET.len();
        out.push(ALPHABET[b] as char);
    }
    out
}

fn generate_uid_or_validate(provided: Option<&str>) -> Result<String, ApiError> {
    let provided = provided.unwrap_or_default().trim();
    if provided.is_empty() {
        return Ok(generate_short_uid());
    }
    if !valid_uid(provided) {
        return Err(ApiError::invalid(
            "invalid UID: must be 1-36 characters, contain only letters, digits, or hyphens, and start and end with a letter or digit",
        ));
    }
    Ok(provided.to_string())
}

fn is_public(conn: &Connection) -> bool {
    db::is_public_instance(conn)
}

fn check_memo_read(
    conn: &Connection,
    memo: &MemoRow,
    viewer: Option<&User>,
    public_instance: bool,
    shared: bool,
) -> Result<(), ApiError> {
    let creator_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM user WHERE id=?1",
            params![memo.creator_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if creator_exists == 0 {
        return Err(ApiError::not_found("memo not found"));
    }
    if shared && memo.visibility != "SPACE" {
        return Ok(());
    }
    if is_active_admin(viewer) {
        return Ok(());
    }
    let viewer_active = is_active_user(viewer);
    let viewer_is_author =
        viewer_active && viewer.map(|v| v.id == memo.creator_id).unwrap_or(false);
    if memo.row_status == "ARCHIVED" && !viewer_is_author {
        return Err(ApiError::not_found("memo not found"));
    }
    match memo.visibility.as_str() {
        "PUBLIC" => {
            if public_instance || viewer_active {
                Ok(())
            } else {
                Err(ApiError::unauthenticated("user not authenticated"))
            }
        }
        "PROTECTED" => {
            if viewer_active {
                Ok(())
            } else {
                Err(ApiError::unauthenticated("user not authenticated"))
            }
        }
        "PRIVATE" => {
            if !viewer_active {
                Err(ApiError::unauthenticated("user not authenticated"))
            } else if !viewer_is_author {
                Err(ApiError::permission("permission denied"))
            } else {
                Ok(())
            }
        }
        "SPACE" => {
            if !viewer_active {
                return Err(ApiError::unauthenticated("user not authenticated"));
            }
            let Some(space_id) = memo.space_id else {
                return Err(ApiError::not_found("memo not found"));
            };
            if db::get_space_by_id(conn, space_id).is_none() {
                return Err(ApiError::not_found("memo not found"));
            }
            if is_space_member(conn, space_id, viewer.map(|v| v.id).unwrap_or(0)) {
                Ok(())
            } else {
                Err(ApiError::permission("permission denied"))
            }
        }
        _ => Err(ApiError::not_found("memo not found")),
    }
}

fn list_can_see(
    conn: &Connection,
    memo: &MemoRow,
    viewer: Option<&User>,
    public_instance: bool,
) -> bool {
    let creator_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM user WHERE id=?1",
            params![memo.creator_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if creator_exists == 0 {
        return false;
    }
    if memo.visibility == "SPACE" {
        let Some(sid) = memo.space_id else {
            return false;
        };
        if db::get_space_by_id(conn, sid).is_none() {
            return false;
        }
    }
    if memo.row_status != "NORMAL" {
        return false;
    }
    let active_viewer = viewer.filter(|u| u.row_status == "NORMAL");
    if active_viewer.is_none() {
        return public_instance && memo.visibility == "PUBLIC";
    }
    let v = active_viewer.unwrap();
    match memo.visibility.as_str() {
        "PUBLIC" | "PROTECTED" => true,
        "PRIVATE" => v.id == memo.creator_id,
        "SPACE" => memo
            .space_id
            .map(|sid| is_space_member(conn, sid, v.id))
            .unwrap_or(false),
        _ => false,
    }
}

fn user_setting_value(conn: &Connection, user_id: i64, key: &str) -> Value {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM user_setting WHERE user_id=?1 AND key=?2",
            params![user_id, key],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}))
}

fn refresh_rows_for_memo(conn: &Connection, memo: &MemoRow) -> (Vec<Value>, Vec<Value>) {
    // reactions with creator usernames, newest first (id order)
    let mut reactions = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT r.id, r.created_ts, r.creator_id, r.reaction_type FROM reaction r
         WHERE r.memo_id=?1 ORDER BY r.id",
    ) {
        if let Ok(rows) = stmt.query_map(params![memo.id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        }) {
            for (id, created_ts, creator_id, reaction_type) in rows.flatten() {
                let creator = get_username(conn, creator_id);
                reactions.push(json!({
                    "name": format!("memos/{}/reactions/{id}", memo.uid),
                    "creator": format!("users/{creator}"),
                    "reactionType": reaction_type,
                    "createTime": rfc3339(created_ts),
                }));
            }
        }
    }
    let attachments = attachments_for_memo_rows(conn, memo.id);
    (reactions, attachments)
}

fn attachments_for_memo_rows(conn: &Connection, memo_id: i64) -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT id, uid, creator_id, created_ts, updated_ts, filename, blob, type, size, memo_id, storage_type, payload, reference
         FROM attachment WHERE memo_id=?1 ORDER BY id",
    ) {
        if let Ok(rows) = stmt.query_map(params![memo_id], db::attachment_from_row) {
            for att in rows.flatten() {
                out.push(attachment_json(conn, &att));
            }
        }
    }
    out
}

fn relations_for_memo(
    conn: &Connection,
    memo: &MemoRow,
    include_snippets: bool,
    viewer: Option<&User>,
    public_instance: bool,
    shared: bool,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut relations = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT memo_id, related_memo_id FROM memo_relation
         WHERE type='REFERENCE' AND (memo_id=?1 OR related_memo_id=?1) ORDER BY rowid",
    ) {
        if let Ok(rows) = stmt.query_map(params![memo.id], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        }) {
            relations.extend(rows.flatten());
        }
    }
    let can_read = |candidate: &MemoRow| -> bool {
        if shared && candidate.id == memo.id {
            true
        } else {
            check_memo_read(conn, candidate, viewer, public_instance, false).is_ok()
        }
    };
    for (src_id, rel_id) in relations {
        let Some(src) = db::get_memo_by_id(conn, src_id) else {
            continue;
        };
        let Some(rel) = db::get_memo_by_id(conn, rel_id) else {
            continue;
        };
        if !can_read(&src) || !can_read(&rel) {
            continue;
        }
        let src_snippet = if include_snippets {
            markdown::snippet(&src.content)
        } else {
            String::new()
        };
        let rel_snippet = if include_snippets {
            markdown::snippet(&rel.content)
        } else {
            String::new()
        };
        out.push(json!({
            "memo": {"name": format!("memos/{}", src.uid), "snippet": src_snippet},
            "relatedMemo": {"name": format!("memos/{}", rel.uid), "snippet": rel_snippet},
            "type": "REFERENCE",
        }));
    }
    out
}

fn comment_count_readable(
    conn: &Connection,
    memo_id: i64,
    viewer: Option<&User>,
    public_instance: bool,
) -> i64 {
    let mut count = 0i64;
    let mut comment_uids: Vec<String> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT c.uid FROM memo_relation r JOIN memo c ON c.id = r.memo_id
         WHERE r.related_memo_id=?1 AND r.type='COMMENT' AND c.row_status='NORMAL'",
    ) {
        if let Ok(rows) = stmt.query_map(params![memo_id], |r| r.get::<_, String>(0)) {
            comment_uids.extend(rows.flatten());
        }
    }
    for uid in comment_uids {
        if let Some(comment) = db::get_memo_by_uid(conn, &uid) {
            if check_memo_read(conn, &comment, viewer, public_instance, false).is_ok() {
                count += 1;
            }
        }
    }
    count
}

fn property_from_payload(payload: &Value) -> Value {
    let p = payload.get("property");
    let b = |key: &str| {
        p.and_then(|x| x.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let title = p
        .and_then(|x| x.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    json!({
        "title": title,
        "hasLink": b("hasLink"),
        "hasCode": b("hasCode"),
        "hasTaskList": b("hasTaskList"),
        "hasIncompleteTasks": b("hasIncompleteTasks"),
        "hasInlineImage": b("hasInlineImage"),
    })
}

pub fn memo_json(
    conn: &Connection,
    memo: &MemoRow,
    viewer: Option<&User>,
    include_snippets: bool,
    shared: bool,
) -> Value {
    let (reactions, attachments) = refresh_rows_for_memo(conn, memo);
    let relations = relations_for_memo(
        conn,
        memo,
        include_snippets,
        viewer,
        is_public(conn),
        shared,
    );
    let tags: Vec<String> = memo
        .payload
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut obj = json!({
        "name": format!("memos/{}", memo.uid),
        "creator": format!("users/{}", memo.creator_username),
        "content": memo.content,
        "visibility": memo.visibility,
        "state": memo.row_status,
        "pinned": memo.pinned,
        "attachments": attachments,
        "relations": relations,
        "reactions": reactions,
        "tags": tags,
        "property": property_from_payload(&memo.payload),
        "snippet": markdown::snippet(&memo.content),
        "createTime": rfc3339(memo.created_ts),
        "updateTime": rfc3339(memo.updated_ts),
        "commentCount": comment_count_readable(conn, memo.id, viewer, is_public(conn)),
    });
    if let Some(location) = memo.payload.get("location") {
        if !location.is_null() {
            obj["location"] = location.clone();
        }
    }
    if let Some(parent_uid) = &memo.parent_uid {
        obj["parent"] = Value::String(format!("memos/{parent_uid}"));
    }
    if let Some(space_id) = memo.space_id {
        if let Some(space) = db::get_space_by_id(conn, space_id) {
            let can_see = is_active_admin(viewer)
                || viewer
                    .map(|v| v.id == memo.creator_id || is_space_member(conn, space_id, v.id))
                    .unwrap_or(false);
            if can_see {
                obj["space"] = Value::String(format!("spaces/{}", space.uid));
            }
        }
    }
    obj
}

pub fn attachment_json(conn: &Connection, att: &AttachmentRow) -> Value {
    let creator = get_username(conn, att.creator_id);
    let mut obj = json!({
        "name": format!("attachments/{}", att.uid),
        "creator": format!("users/{creator}"),
        "filename": att.filename,
        "type": att.mime_type,
        "content": "",
        "externalLink": "",
        "size": att.size.to_string(),
        "createTime": rfc3339(att.created_ts),
    });
    if let Some(memo_id) = att.memo_id {
        if let Some(memo) = db::get_memo_by_id(conn, memo_id) {
            obj["memo"] = Value::String(format!("memos/{}", memo.uid));
        }
    }
    obj
}

// ---------- list params ----------

#[derive(Clone, Debug, Default)]
pub struct ListParams {
    pub page_size: i32,
    pub page_token: String,
    pub filter: String,
    pub order_by: String,
    pub state: String,
}

fn list_params_from_query(query: &HashMap<String, String>) -> ListParams {
    let get = |names: &[&str]| -> String {
        for n in names {
            if let Some(v) = query.get(*n) {
                return v.clone();
            }
        }
        String::new()
    };
    ListParams {
        page_size: get(&["pageSize", "page_size"]).parse::<i32>().unwrap_or(0),
        page_token: get(&["pageToken", "page_token"]),
        filter: get(&["filter"]),
        order_by: get(&["orderBy", "order_by"]),
        state: get(&["state"]),
    }
}

pub fn list_memos_core(
    state: &AppState,
    viewer: Option<&User>,
    p: &ListParams,
) -> Result<Value, ApiError> {
    let conn = state.conn.lock().unwrap();
    let public_instance = is_public(&conn);
    if viewer.is_none() && !public_instance {
        return Err(ApiError::unauthenticated("user not authenticated"));
    }
    let compiled = if p.filter.trim().is_empty() {
        None
    } else {
        Some(CompiledFilter::compile(&p.filter).map_err(ApiError::invalid)?)
    };
    let archived = p.state.eq_ignore_ascii_case("ARCHIVED");
    let mut rows: Vec<MemoRow> = db::all_memos(&conn)
        .into_iter()
        .filter(|m| {
            if archived {
                m.row_status == "ARCHIVED" && viewer.map(|v| v.id == m.creator_id).unwrap_or(false)
            } else {
                m.row_status == "NORMAL" && list_can_see(&conn, m, viewer, public_instance)
            }
        })
        .collect();
    if archived && viewer.is_none() {
        return Ok(json!({"memos": [], "nextPageToken": ""}));
    }
    if let Some(filter) = &compiled {
        let now = auth::now_secs();
        let mut kept = Vec::new();
        for m in rows {
            let tags: Vec<String> = m
                .payload
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let has_attachments: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM attachment WHERE memo_id=?1",
                    params![m.id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let has_image_attachment: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM attachment WHERE memo_id=?1 AND type LIKE 'image/%'",
                    params![m.id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let space_name = m
                .space_id
                .and_then(|sid| db::get_space_by_id(&conn, sid))
                .map(|s| format!("spaces/{}", s.uid));
            let mut ctx = FilterContext {
                memo: &m,
                tags,
                has_attachments: has_attachments > 0,
                has_location: m
                    .payload
                    .get("location")
                    .map(|v| !v.is_null())
                    .unwrap_or(false),
                has_image_attachment: has_image_attachment > 0,
                space_name,
                now,
                vars: Vec::new(),
            };
            if filter.matches(&mut ctx).map_err(ApiError::invalid)? {
                kept.push(m);
            }
        }
        rows = kept;
    }
    // Ordering
    let specs: Vec<(String, bool)> = if p.order_by.trim().is_empty() {
        vec![("create_time".to_string(), true)]
    } else {
        let mut list = Vec::new();
        for part in p.order_by.split(',') {
            let mut iter = part.split_whitespace();
            let Some(field) = iter.next() else { continue };
            let dir = iter.next().unwrap_or("asc");
            let desc = match dir.to_ascii_lowercase().as_str() {
                "desc" => true,
                "asc" => false,
                _ => {
                    return Err(ApiError::invalid(format!(
                        "invalid order_by: invalid direction {dir:?}"
                    )))
                }
            };
            match field {
                "pinned" | "create_time" | "update_time" | "name" => {
                    list.push((field.to_string(), desc))
                }
                _ => {
                    return Err(ApiError::invalid(format!(
                        "invalid order_by: unsupported field {field:?}"
                    )))
                }
            }
        }
        if list.is_empty() {
            vec![("create_time".to_string(), true)]
        } else {
            list
        }
    };
    rows.sort_by(|a, b| {
        for (field, desc) in &specs {
            let ord = match field.as_str() {
                "pinned" => a.pinned.cmp(&b.pinned),
                "create_time" => a.created_ts.cmp(&b.created_ts),
                "update_time" => a.updated_ts.cmp(&b.updated_ts),
                "name" => format!("memos/{}", a.uid).cmp(&format!("memos/{}", b.uid)),
                _ => std::cmp::Ordering::Equal,
            };
            let ord = if *desc { ord.reverse() } else { ord };
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        b.id.cmp(&a.id)
    });
    let (limit, offset) = if !p.page_token.is_empty() {
        let (l, o) = decode_page_token(&p.page_token)?;
        (normalize_page_size(l as i32), o)
    } else {
        (normalize_page_size(p.page_size), 0usize)
    };
    let limit = limit.min(1000);
    let total = rows.len();
    let page: Vec<MemoRow> = rows.into_iter().skip(offset).take(limit).collect();
    let next = if total > offset + limit {
        encode_page_token(limit, offset + limit)
    } else {
        String::new()
    };
    let memos: Vec<Value> = page
        .iter()
        .map(|m| memo_json(&conn, m, viewer, false, false))
        .collect();
    Ok(json!({"memos": memos, "nextPageToken": next}))
}

fn normalize_page_size(size: i32) -> usize {
    if size <= 0 {
        50
    } else if size > 1000 {
        1000
    } else {
        size as usize
    }
}

pub fn get_memo_core(
    state: &AppState,
    viewer: Option<&User>,
    name: &str,
) -> Result<Value, ApiError> {
    let uid = parse_memo_name(name)?;
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    let public_instance = is_public(&conn);
    check_memo_read(&conn, &memo, viewer, public_instance, false)?;
    Ok(memo_json(&conn, &memo, viewer, true, false))
}

fn visibility_from_body(body: &Value, update: bool) -> Result<String, ApiError> {
    let value = body.get("visibility");
    let by_name = |s: &str| -> Option<&'static str> {
        match s {
            "PRIVATE" | "1" => Some("PRIVATE"),
            "PROTECTED" | "2" => Some("PROTECTED"),
            "PUBLIC" | "3" => Some("PUBLIC"),
            "SPACE" | "4" => Some("SPACE"),
            _ => None,
        }
    };
    let mapped = match value {
        Some(Value::String(s)) => by_name(s),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(1) => Some("PRIVATE"),
            Some(2) => Some("PROTECTED"),
            Some(3) => Some("PUBLIC"),
            Some(4) => Some("SPACE"),
            _ => None,
        },
        _ => None,
    };
    if update {
        return mapped
            .map(str::to_string)
            .ok_or_else(|| ApiError::invalid("visibility must be specified"));
    }
    Ok(mapped.unwrap_or("PRIVATE").to_string())
}

fn resolve_space_for_placement(
    conn: &Connection,
    space_name: &str,
    viewer: &User,
) -> Result<SpaceRow, ApiError> {
    let uid = parse_space_name(space_name)?;
    let Some(space) = db::get_space_by_uid(conn, &uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    if !is_active_admin(Some(viewer)) && !is_space_member(conn, space.id, viewer.id) {
        return Err(ApiError::not_found("space not found"));
    }
    Ok(space)
}

fn link_memo_attachments(
    conn: &Connection,
    memo_id: i64,
    viewer: &User,
    attachments: &[Value],
) -> Result<(), ApiError> {
    for item in attachments {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(uid) = name.strip_prefix("attachments/") else {
            return Err(ApiError::invalid(format!(
                "invalid attachment name {name:?}"
            )));
        };
        let Some(att) = db::get_attachment_by_uid(conn, uid) else {
            return Err(ApiError::not_found("attachment not found"));
        };
        if att.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
            return Err(ApiError::permission("permission denied"));
        }
        conn.execute(
            "UPDATE attachment SET memo_id=?1, updated_ts=?2 WHERE id=?3",
            params![memo_id, auth::now_secs(), att.id],
        )
        .map_err(|e| ApiError::internal(format!("failed to link attachment: {e}")))?;
    }
    Ok(())
}

fn set_relations_internal(
    conn: &Connection,
    memo: &MemoRow,
    viewer: &User,
    relations: &[Value],
) -> Result<(), ApiError> {
    let mut targets: Vec<i64> = Vec::new();
    for item in relations {
        let rel_type = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("REFERENCE");
        if rel_type != "REFERENCE" && rel_type != "1" {
            return Err(ApiError::invalid("invalid memo relation type"));
        }
        let target_name = item
            .get("relatedMemo")
            .or_else(|| item.get("related_memo"))
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::invalid("memo relation target is required"))?;
        let target_uid = parse_memo_name(target_name)?;
        let Some(target) = db::get_memo_by_uid(conn, &target_uid) else {
            return Err(ApiError::not_found("related memo not found"));
        };
        if target.id == memo.id {
            continue;
        }
        check_memo_read(conn, &target, Some(viewer), is_public(conn), false)?;
        targets.push(target.id);
    }
    conn.execute(
        "DELETE FROM memo_relation WHERE memo_id=?1 AND type='REFERENCE'",
        params![memo.id],
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    for target_id in targets {
        let _ = conn.execute(
            "INSERT OR IGNORE INTO memo_relation (memo_id, related_memo_id, type) VALUES (?1, ?2, 'REFERENCE')",
            params![memo.id, target_id],
        );
    }
    Ok(())
}

pub fn create_memo_core(
    state: &AppState,
    viewer: Option<&User>,
    body: &Value,
    memo_id: Option<&str>,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let body = body.get("memo").unwrap_or(body);
    let content = body
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if content.len() > 8192 {
        return Err(ApiError::invalid(
            "memo content exceeds the maximum length of 8192 bytes",
        ));
    }
    let visibility = visibility_from_body(body, false)?;
    let uid =
        generate_uid_or_validate(memo_id.or_else(|| body.get("memoId").and_then(Value::as_str)))?;
    if db::get_memo_by_uid(&conn, &uid).is_some() {
        return Err(ApiError::already_exists(format!(
            "memo with ID {uid:?} already exists"
        )));
    }
    let parent_uid = match body.get("parent").and_then(Value::as_str) {
        Some(name) if !name.is_empty() => {
            let p_uid = parse_memo_name(name)?;
            let Some(parent) = db::get_memo_by_uid(&conn, &p_uid) else {
                return Err(ApiError::not_found("parent memo not found"));
            };
            if parent.row_status != "NORMAL" {
                return Err(ApiError::invalid("parent memo is archived"));
            }
            check_memo_read(&conn, &parent, Some(viewer), is_public(&conn), false)?;
            if p_uid == uid {
                return Err(ApiError::invalid("a memo cannot comment on itself"));
            }
            Some(parent)
        }
        _ => None,
    };
    let space = match body.get("space").and_then(Value::as_str) {
        Some(name) if !name.is_empty() => Some(resolve_space_for_placement(&conn, name, viewer)?),
        _ => None,
    };
    if visibility == "SPACE" && space.is_none() {
        return Err(ApiError::invalid("SPACE visibility requires a space"));
    }
    let location = body.get("location").filter(|v| !v.is_null()).cloned();
    let payload = markdown::payload_for(&content, location.as_ref());
    let now = auth::now_secs();
    let created_ts = body
        .get("createTime")
        .or_else(|| body.get("create_time"))
        .and_then(Value::as_str)
        .and_then(parse_rfc3339)
        .unwrap_or(now);
    let updated_ts = now;
    conn.execute(
        "INSERT INTO memo (uid, creator_id, created_ts, updated_ts, row_status, content, visibility, pinned, payload, space_id)
         VALUES (?1, ?2, ?3, ?4, 'NORMAL', ?5, ?6, 0, ?7, ?8)",
        params![uid, viewer.id, created_ts, updated_ts, content, visibility, payload.to_string(), space.as_ref().map(|s| s.id)],
    )
    .map_err(|e| ApiError::internal(format!("failed to create memo: {e}")))?;
    let memo = db::get_memo_by_uid(&conn, &uid)
        .ok_or_else(|| ApiError::internal("failed to reload memo"))?;
    if let Some(parent) = parent_uid {
        conn.execute(
            "INSERT OR IGNORE INTO memo_relation (memo_id, related_memo_id, type) VALUES (?1, ?2, 'COMMENT')",
            params![memo.id, parent.id],
        )
        .ok();
    }
    if let Some(atts) = body.get("attachments").and_then(Value::as_array) {
        link_memo_attachments(&conn, memo.id, viewer, atts)?;
    }
    if let Some(rels) = body.get("relations").and_then(Value::as_array) {
        set_relations_internal(&conn, &memo, viewer, rels)?;
    }
    let memo = db::get_memo_by_uid(&conn, &uid).unwrap_or(memo);
    Ok(memo_json(&conn, &memo, Some(viewer), true, false))
}

pub fn update_memo_core(
    state: &AppState,
    viewer: Option<&User>,
    name: &str,
    body: &Value,
    mask: Vec<String>,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let uid = parse_memo_name(name)?;
    let conn = state.conn.lock().unwrap();
    let Some(mut memo) = db::get_memo_by_uid(&conn, &uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    let body = body.get("memo").unwrap_or(body);
    let mut update_mask = mask;
    if update_mask.is_empty() {
        if let Some(map) = body.as_object() {
            update_mask = map.keys().cloned().collect();
        }
    }
    let mut location = memo
        .payload
        .get("location")
        .filter(|v| !v.is_null())
        .cloned();
    let mut attachments_update: Option<Vec<Value>> = None;
    let mut relations_update: Option<Vec<Value>> = None;
    let mut explicit_update_time: Option<i64> = None;
    for field in &update_mask {
        match field.as_str() {
            "content" => {
                let content = body
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if content.len() > 8192 {
                    return Err(ApiError::invalid(
                        "memo content exceeds the maximum length of 8192 bytes",
                    ));
                }
                memo.content = content;
            }
            "visibility" => {
                memo.visibility = visibility_from_body(body, true)?;
            }
            "pinned" => {
                memo.pinned = body.get("pinned").and_then(Value::as_bool).unwrap_or(false);
            }
            "state" => {
                let raw = body
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("NORMAL");
                memo.row_status = match raw {
                    "ARCHIVED" | "2" => "ARCHIVED".to_string(),
                    _ => "NORMAL".to_string(),
                };
            }
            "space" => {
                let space_val = body.get("space");
                memo.space_id = match space_val {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if s.is_empty() => None,
                    Some(Value::String(s)) => {
                        Some(resolve_space_for_placement(&conn, s, viewer)?.id)
                    }
                    _ => return Err(ApiError::invalid("invalid space")),
                };
            }
            "create_time" | "createTime" => {
                if let Some(ts) = body
                    .get("createTime")
                    .or_else(|| body.get("create_time"))
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339)
                {
                    memo.created_ts = ts;
                }
            }
            "update_time" | "updateTime" => {
                if let Some(ts) = body
                    .get("updateTime")
                    .or_else(|| body.get("update_time"))
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339)
                {
                    explicit_update_time = Some(ts);
                }
            }
            "location" => {
                location = match body.get("location") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.clone()),
                };
            }
            "attachments" => {
                attachments_update = body.get("attachments").and_then(Value::as_array).cloned();
            }
            "relations" => {
                relations_update = body.get("relations").and_then(Value::as_array).cloned();
            }
            other => {
                return Err(ApiError::invalid(format!(
                    "invalid update mask field {other:?}"
                )))
            }
        }
    }
    if memo.visibility == "SPACE" && memo.space_id.is_none() {
        return Err(ApiError::invalid("space is required for SPACE visibility"));
    }
    let payload = markdown::payload_for(&memo.content, location.as_ref());
    memo.updated_ts = explicit_update_time.unwrap_or_else(auth::now_secs);
    conn.execute(
        "UPDATE memo SET content=?1, visibility=?2, pinned=?3, row_status=?4, payload=?5, space_id=?6,
                         created_ts=?7, updated_ts=?8 WHERE id=?9",
        params![
            memo.content, memo.visibility, if memo.pinned { 1 } else { 0 }, memo.row_status,
            payload.to_string(), memo.space_id, memo.created_ts, memo.updated_ts, memo.id
        ],
    )
    .map_err(|e| ApiError::internal(format!("failed to update memo: {e}")))?;
    if let Some(atts) = attachments_update {
        conn.execute(
            "UPDATE attachment SET memo_id=NULL WHERE memo_id=?1",
            params![memo.id],
        )
        .ok();
        link_memo_attachments(&conn, memo.id, viewer, &atts)?;
    }
    if let Some(rels) = relations_update {
        set_relations_internal(&conn, &memo, viewer, &rels)?;
    }
    let memo = db::get_memo_by_uid(&conn, &uid).unwrap_or(memo);
    Ok(memo_json(&conn, &memo, Some(viewer), true, false))
}

pub fn delete_memo_core(
    state: &AppState,
    viewer: Option<&User>,
    name: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let uid = parse_memo_name(name)?;
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    let mut to_delete = vec![memo.id];
    let mut idx = 0usize;
    while idx < to_delete.len() {
        let current = to_delete[idx];
        idx += 1;
        if let Ok(mut stmt) = conn.prepare(
            "SELECT memo_id FROM memo_relation WHERE related_memo_id=?1 AND type='COMMENT'",
        ) {
            if let Ok(rows) = stmt.query_map(params![current], |r| r.get::<_, i64>(0)) {
                for child in rows.flatten() {
                    if !to_delete.contains(&child) {
                        to_delete.push(child);
                    }
                }
            }
        }
    }
    for id in &to_delete {
        let _ = conn.execute(
            "DELETE FROM memo_relation WHERE memo_id=?1 OR related_memo_id=?1",
            params![id],
        );
        let _ = conn.execute("DELETE FROM reaction WHERE memo_id=?1", params![id]);
        let _ = conn.execute("DELETE FROM memo_share WHERE memo_id=?1", params![id]);
        let _ = conn.execute(
            "UPDATE attachment SET memo_id=NULL WHERE memo_id=?1",
            params![id],
        );
        let _ = conn.execute("DELETE FROM memo WHERE id=?1", params![id]);
    }
    Ok(json!({}))
}

// ---------- memo handlers ----------

pub async fn list_memos(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let p = list_params_from_query(&query);
    match list_memos_core(&state, viewer.as_ref(), &p) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn create_memo(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let memo_id = query
        .get("memoId")
        .or_else(|| query.get("memo_id"))
        .map(String::as_str);
    match create_memo_core(&state, viewer.as_ref(), &parsed, memo_id) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn get_memo(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    match get_memo_core(&state, viewer.as_ref(), &format!("memos/{uid}")) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn update_memo(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let mask_raw = query
        .get("updateMask")
        .or_else(|| query.get("update_mask"))
        .cloned()
        .unwrap_or_default();
    let mask: Vec<String> = mask_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    match update_memo_core(
        &state,
        viewer.as_ref(),
        &format!("memos/{uid}"),
        &parsed,
        mask,
    ) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn delete_memo(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    match delete_memo_core(&state, viewer.as_ref(), &format!("memos/{uid}")) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

// ---------- memo attachments / relations / reactions / shares ----------

fn require_memo(conn: &Connection, uid: &str, viewer: Option<&User>) -> Result<MemoRow, ApiError> {
    let Some(memo) = db::get_memo_by_uid(conn, uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    check_memo_read(conn, &memo, viewer, is_public(conn), false)?;
    Ok(memo)
}

pub async fn list_memo_attachments(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    match require_memo(&conn, &uid, viewer.as_ref()) {
        Ok(memo) => {
            let attachments = attachments_for_memo_rows(&conn, memo.id);
            api::ok_json(json!({"attachments": attachments, "nextPageToken": ""}))
        }
        Err(e) => e.into_response(),
    }
}

pub async fn set_memo_attachments(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    conn.execute(
        "UPDATE attachment SET memo_id=NULL WHERE memo_id=?1",
        params![memo.id],
    )
    .ok();
    let atts = parsed
        .get("attachments")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    match link_memo_attachments(&conn, memo.id, &viewer, &atts) {
        Ok(()) => api::ok_json(json!({})),
        Err(e) => e.into_response(),
    }
}

pub async fn list_memo_relations(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    match require_memo(&conn, &uid, viewer.as_ref()) {
        Ok(memo) => api::ok_json(json!({
            "relations": relations_for_memo(&conn, &memo, true, viewer.as_ref(), is_public(&conn), false),
            "nextPageToken": ""
        })),
        Err(e) => e.into_response(),
    }
}

pub async fn set_memo_relations(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    let rels = parsed
        .get("relations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    match set_relations_internal(&conn, &memo, &viewer, &rels) {
        Ok(()) => api::ok_json(json!({})),
        Err(e) => e.into_response(),
    }
}

pub async fn list_memo_reactions(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    match require_memo(&conn, &uid, viewer.as_ref()) {
        Ok(memo) => {
            let (reactions, _) = refresh_rows_for_memo(&conn, &memo);
            api::ok_json(json!({"reactions": reactions, "nextPageToken": ""}))
        }
        Err(e) => e.into_response(),
    }
}

fn reaction_json(
    conn: &Connection,
    memo_uid: &str,
    id: i64,
    created_ts: i64,
    creator_id: i64,
    reaction_type: &str,
) -> Value {
    let username = get_username(conn, creator_id);
    json!({
        "name": format!("memos/{memo_uid}/reactions/{id}"),
        "creator": format!("users/{username}"),
        "reactionType": reaction_type,
        "createTime": rfc3339(created_ts),
    })
}

pub async fn upsert_memo_reaction(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let memo = match require_memo(&conn, &uid, Some(&viewer)) {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let reaction_type = parsed
        .get("reaction")
        .and_then(|r| r.get("reactionType"))
        .and_then(Value::as_str)
        .or_else(|| parsed.get("reactionType").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string();
    if reaction_type.is_empty() {
        return ApiError::invalid("reaction type is required").into_response();
    }
    let now = auth::now_secs();
    let _ = conn.execute(
        "INSERT OR IGNORE INTO reaction (created_ts, creator_id, memo_id, reaction_type) VALUES (?1, ?2, ?3, ?4)",
        params![now, viewer.id, memo.id, reaction_type],
    );
    let row: Option<(i64, i64, i64, String)> = conn
        .query_row(
            "SELECT id, created_ts, creator_id, reaction_type FROM reaction
             WHERE creator_id=?1 AND memo_id=?2 AND reaction_type=?3",
            params![viewer.id, memo.id, reaction_type],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    match row {
        Some((id, created_ts, creator_id, rtype)) => api::ok_json(reaction_json(
            &conn, &memo.uid, id, created_ts, creator_id, &rtype,
        )),
        None => ApiError::internal("failed to upsert reaction").into_response(),
    }
}

pub async fn delete_memo_reaction(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path((uid, rid)): Path<(String, String)>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    let Ok(reaction_id) = rid.parse::<i64>() else {
        return ApiError::invalid("invalid reaction id").into_response();
    };
    let row: Option<i64> = conn
        .query_row(
            "SELECT creator_id FROM reaction WHERE id=?1 AND memo_id=?2",
            params![reaction_id, memo.id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    let Some(creator_id) = row else {
        return ApiError::not_found("reaction not found").into_response();
    };
    if creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    let _ = conn.execute("DELETE FROM reaction WHERE id=?1", params![reaction_id]);
    api::ok_json(json!({}))
}

fn share_json(share_uid: &str, memo_uid: &str, created_ts: i64, expires_ts: Option<i64>) -> Value {
    let mut obj = json!({
        "name": format!("memos/{memo_uid}/shares/{share_uid}"),
        "createTime": rfc3339(created_ts),
    });
    if let Some(exp) = expires_ts {
        obj["expireTime"] = Value::String(rfc3339(exp));
    }
    obj
}

pub async fn list_memo_shares(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    let mut shares = Vec::new();
    if let Ok(mut stmt) = conn
        .prepare("SELECT uid, created_ts, expires_ts FROM memo_share WHERE memo_id=?1 ORDER BY id")
    {
        if let Ok(rows) = stmt.query_map(params![memo.id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        }) {
            for (suid, cts, exp) in rows.flatten() {
                shares.push(share_json(&suid, &memo.uid, cts, exp));
            }
        }
    }
    api::ok_json(json!({"memoShares": shares}))
}

pub async fn create_memo_share(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    if memo.row_status != "NORMAL" || memo.visibility == "SPACE" {
        return ApiError::invalid("this memo cannot be shared").into_response();
    }
    let share_body = parsed.get("memoShare").unwrap_or(&parsed);
    let expires_ts = share_body
        .get("expireTime")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339);
    if let Some(exp) = expires_ts {
        if exp <= auth::now_secs() {
            return ApiError::invalid("expire_time must be in the future").into_response();
        }
    }
    let token = generate_short_uid();
    let now = auth::now_secs();
    if let Err(e) = conn.execute(
        "INSERT INTO memo_share (uid, memo_id, creator_id, created_ts, expires_ts) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![token, memo.id, viewer.id, now, expires_ts],
    ) {
        return ApiError::internal(format!("failed to create share: {e}")).into_response();
    }
    api::ok_json(share_json(&token, &memo.uid, now, expires_ts))
}

pub async fn delete_memo_share(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path((uid, token)): Path<(String, String)>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, &uid) else {
        return ApiError::not_found("memo not found").into_response();
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    let _ = conn.execute(
        "DELETE FROM memo_share WHERE uid=?1 AND memo_id=?2",
        params![token, memo.id],
    );
    api::ok_json(json!({}))
}

pub async fn get_shared_memo(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(token): Path<String>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    let share: Option<(i64, Option<i64>)> = conn
        .query_row(
            "SELECT memo_id, expires_ts FROM memo_share WHERE uid=?1",
            params![token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((memo_id, expires_ts)) = share else {
        return ApiError::not_found("not found").into_response();
    };
    if expires_ts.map(|e| e <= auth::now_secs()).unwrap_or(false) {
        return ApiError::not_found("not found").into_response();
    }
    let Some(memo) = db::get_memo_by_id(&conn, memo_id) else {
        return ApiError::not_found("not found").into_response();
    };
    if let Err(e) = check_memo_read(&conn, &memo, viewer.as_ref(), is_public(&conn), true) {
        return e.into_response();
    }
    api::ok_json(memo_json(&conn, &memo, viewer.as_ref(), true, true))
}

// ---------- attachments ----------

fn base64_error_message(content_b64: &str, raw: Option<&str>) -> String {
    let mut line = 1usize;
    let mut col = 1usize;
    if let Some(raw) = raw {
        if let Some(kpos) = raw.find("\"content\"") {
            let bytes = raw.as_bytes();
            let mut i = kpos + "\"content\"".len();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let prefix = &raw[..i.min(raw.len())];
            line = prefix.matches('\n').count() + 1;
            col = prefix
                .rsplit('\n')
                .next()
                .map(|s| s.chars().count())
                .unwrap_or(0)
                + 1;
        }
    }
    format!(
        "proto:\u{a0}(line {line}:{col}): invalid value for bytes field content: \"{content_b64}\""
    )
}

fn guess_mime(filename: &str) -> String {
    match filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "txt" => "text/plain",
        "md" => "text/markdown",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "text/javascript",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn create_attachment_core(
    state: &AppState,
    viewer: Option<&User>,
    attachment_id: Option<&str>,
    body: &Value,
) -> Result<Value, ApiError> {
    create_attachment_core_raw(state, viewer, attachment_id, body, None)
}

pub fn create_attachment_core_raw(
    state: &AppState,
    viewer: Option<&User>,
    attachment_id: Option<&str>,
    body: &Value,
    raw: Option<&str>,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let body = body.get("attachment").unwrap_or(body);
    let filename = body
        .get("filename")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if filename.is_empty() {
        return Err(ApiError::invalid("filename is required"));
    }
    let uid = generate_uid_or_validate(attachment_id)?;
    let mut mime_type = body
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if mime_type.is_empty() {
        mime_type = guess_mime(&filename);
    }
    let content_b64 = body.get("content").and_then(Value::as_str).unwrap_or("");
    let bytes = if content_b64.is_empty() {
        Vec::new()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(content_b64)
            .map_err(|_| ApiError::invalid(base64_error_message(content_b64, raw)))?
    };
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(ApiError::invalid(
            "attachment content exceeds the upload limit",
        ));
    }
    let conn = state.conn.lock().unwrap();
    if db::get_attachment_by_uid(&conn, &uid).is_some() {
        return Err(ApiError::already_exists(format!(
            "attachment {uid} already exists"
        )));
    }
    let memo_id = match body.get("memo").and_then(Value::as_str) {
        Some(name) if !name.is_empty() => {
            let m_uid = parse_memo_name(name)?;
            let Some(memo) = db::get_memo_by_uid(&conn, &m_uid) else {
                return Err(ApiError::not_found("memo not found"));
            };
            if memo.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
                return Err(ApiError::permission("permission denied"));
            }
            Some(memo.id)
        }
        _ => None,
    };
    let safe_name: String = filename
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == ':' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect();
    let assets_dir = state.data_dir.join("assets");
    std::fs::create_dir_all(&assets_dir)
        .map_err(|e| ApiError::internal(format!("failed to create assets directory: {e}")))?;
    let now = auth::now_secs();
    let stored_name = format!("{now}_{}_{}", uuid::Uuid::new_v4(), safe_name);
    let file_path = assets_dir.join(&stored_name);
    std::fs::write(&file_path, &bytes)
        .map_err(|e| ApiError::internal(format!("failed to store attachment: {e}")))?;
    let reference = file_path.to_string_lossy().replace('\\', "/");
    let size = bytes.len() as i64;
    conn.execute(
        "INSERT INTO attachment (uid, creator_id, created_ts, updated_ts, filename, blob, type, size, memo_id, storage_type, reference, payload)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, 'LOCAL', ?9, '{}')",
        params![uid, viewer.id, now, now, filename, mime_type, size, memo_id, reference],
    )
    .map_err(|e| ApiError::internal(format!("failed to create attachment: {e}")))?;
    let att = db::get_attachment_by_uid(&conn, &uid)
        .ok_or_else(|| ApiError::internal("failed to reload attachment"))?;
    Ok(attachment_json(&conn, &att))
}

pub fn list_attachments_core(state: &AppState, viewer: Option<&User>) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("authentication required"));
    };
    let conn = state.conn.lock().unwrap();
    let mut out = Vec::new();
    for att in db::list_attachments(&conn) {
        let visible = is_active_admin(Some(viewer))
            || att.creator_id == viewer.id
            || att
                .memo_id
                .and_then(|mid| db::get_memo_by_id(&conn, mid))
                .map(|memo| {
                    check_memo_read(&conn, &memo, Some(viewer), is_public(&conn), false).is_ok()
                })
                .unwrap_or(false);
        if visible {
            out.push(attachment_json(&conn, &att));
        }
    }
    Ok(json!({"attachments": out, "nextPageToken": ""}))
}

pub fn get_attachment_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let conn = state.conn.lock().unwrap();
    let Some(att) = db::get_attachment_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("attachment not found"));
    };
    if let Some(memo_id) = att.memo_id {
        if let Some(memo) = db::get_memo_by_id(&conn, memo_id) {
            check_memo_read(&conn, &memo, viewer, is_public(&conn), false)?;
            return Ok(attachment_json(&conn, &att));
        }
    }
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("authentication required"));
    };
    if att.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    Ok(attachment_json(&conn, &att))
}

pub async fn list_attachments(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
) -> Response {
    match list_attachments_core(&state, viewer.as_ref()) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn create_attachment(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let id = query
        .get("attachmentId")
        .or_else(|| query.get("attachment_id"))
        .map(String::as_str);
    let raw = std::str::from_utf8(&body).ok();
    match create_attachment_core_raw(&state, viewer.as_ref(), id, &parsed, raw) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn get_attachment(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    match get_attachment_core(&state, viewer.as_ref(), &uid) {
        Ok(v) => api::ok_json(v),
        Err(e) => e.into_response(),
    }
}

pub async fn update_attachment(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let Some(mut att) = db::get_attachment_by_uid(&conn, &uid) else {
        return ApiError::not_found("attachment not found").into_response();
    };
    if att.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    let body = parsed.get("attachment").unwrap_or(&parsed);
    if let Some(filename) = body.get("filename").and_then(Value::as_str) {
        if !filename.is_empty() {
            att.filename = filename.to_string();
        }
    }
    if let Some(mime) = body.get("type").and_then(Value::as_str) {
        if !mime.is_empty() {
            att.mime_type = mime.to_string();
        }
    }
    att.updated_ts = auth::now_secs();
    let _ = conn.execute(
        "UPDATE attachment SET filename=?1, type=?2, updated_ts=?3 WHERE id=?4",
        params![att.filename, att.mime_type, att.updated_ts, att.id],
    );
    api::ok_json(attachment_json(&conn, &att))
}

pub async fn delete_attachment(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(att) = db::get_attachment_by_uid(&conn, &uid) else {
        return ApiError::not_found("attachment not found").into_response();
    };
    if att.creator_id != viewer.id && !is_active_admin(Some(&viewer)) {
        return ApiError::permission("permission denied").into_response();
    }
    if att.storage_type == "LOCAL" && !att.reference.is_empty() {
        let _ = std::fs::remove_file(&att.reference);
    }
    let _ = conn.execute("DELETE FROM attachment WHERE id=?1", params![att.id]);
    api::ok_json(json!({}))
}

pub async fn batch_delete_attachments(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    for name in parsed
        .get("names")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let Some(uid) = name.as_str().and_then(|s| s.strip_prefix("attachments/")) else {
            continue;
        };
        let Some(att) = db::get_attachment_by_uid(&conn, uid) else {
            continue;
        };
        if att.creator_id == viewer.id || is_active_admin(Some(&viewer)) {
            if att.storage_type == "LOCAL" && !att.reference.is_empty() {
                let _ = std::fs::remove_file(&att.reference);
            }
            let _ = conn.execute("DELETE FROM attachment WHERE id=?1", params![att.id]);
        }
    }
    api::ok_json(json!({}))
}

fn file_error(status: StatusCode, message: &str) -> Response {
    let mut resp = (status, axum::Json(json!({"message": message}))).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    resp
}

fn file_unauthorized() -> Response {
    file_error(StatusCode::UNAUTHORIZED, "unauthorized access")
}

async fn serve_file(
    state: AppState,
    viewer: Option<User>,
    uid: String,
    headers: HeaderMap,
) -> Response {
    let conn = state.conn.lock().unwrap();
    let Some(att) = db::get_attachment_by_uid(&conn, &uid) else {
        return file_error(StatusCode::NOT_FOUND, "attachment not found");
    };
    let mut allowed = false;
    if let Some(memo_id) = att.memo_id {
        if let Some(memo) = db::get_memo_by_id(&conn, memo_id) {
            allowed =
                check_memo_read(&conn, &memo, viewer.as_ref(), is_public(&conn), false).is_ok();
        }
    }
    if !allowed {
        match &viewer {
            Some(v) if is_active_admin(Some(v)) || v.id == att.creator_id => allowed = true,
            Some(_) => {
                if att.memo_id.is_none() {
                    allowed = false;
                }
            }
            None => {
                allowed = false;
            }
        }
    }
    if !allowed {
        return file_unauthorized();
    }
    let bytes = if let Some(blob) = &att.blob {
        blob.clone()
    } else {
        let p = std::path::Path::new(&att.reference);
        let actual = if p.is_absolute() {
            p.to_path_buf()
        } else {
            state.data_dir.join(p)
        };
        match std::fs::read(&actual) {
            Ok(b) => b,
            Err(_) => return file_error(StatusCode::NOT_FOUND, "attachment content not found"),
        }
    };
    let total = bytes.len();
    let mut status = StatusCode::OK;
    let mut body = bytes;
    let mut content_range = None;
    if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some(spec) = range.strip_prefix("bytes=") {
            let first = spec.split(',').next().unwrap_or(spec);
            let parts: Vec<&str> = first.split('-').collect();
            if parts.len() == 2 {
                let (start, end) = if parts[0].is_empty() {
                    let suffix: usize = parts[1].parse().unwrap_or(0);
                    (total.saturating_sub(suffix), total.saturating_sub(1))
                } else {
                    let start: usize = parts[0].parse().unwrap_or(0);
                    let end = if parts[1].is_empty() {
                        total.saturating_sub(1)
                    } else {
                        parts[1]
                            .parse::<usize>()
                            .unwrap_or(total.saturating_sub(1))
                            .min(total.saturating_sub(1))
                    };
                    (start, end)
                };
                if start < total && start <= end {
                    body = body[start..=end].to_vec();
                    status = StatusCode::PARTIAL_CONTENT;
                    content_range = Some(format!("bytes {start}-{end}/{total}"));
                }
            }
        }
    }
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    let mut ctype = att.mime_type.clone();
    if ctype.is_empty() {
        ctype = guess_mime(&att.filename);
    }
    if ctype.starts_with("text/") && !ctype.contains("charset=") {
        ctype.push_str("; charset=utf-8");
    }
    if let Ok(v) = HeaderValue::from_str(&ctype) {
        h.insert(header::CONTENT_TYPE, v);
    }
    let disposition = format!("attachment; filename=\"{}\"", att.filename.replace('"', ""));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(cr) = content_range {
        if let Ok(v) = HeaderValue::from_str(&cr) {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    resp
}

pub async fn get_file_attachment(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path((uid, _filename)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    serve_file(state, viewer, uid, headers).await
}

pub async fn get_file_attachment_no_name(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    headers: HeaderMap,
) -> Response {
    serve_file(state, viewer, uid, headers).await
}

// ---------- spaces ----------

fn space_json(conn: &Connection, space: &SpaceRow, viewer: Option<&User>) -> Value {
    let role = viewer
        .map(|v| space_role(conn, space.id, v.id))
        .unwrap_or_else(|| "ROLE_UNSPECIFIED".to_string());
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM space_member WHERE space_id=?1 AND status='ACTIVE' AND role IN ('ADMIN','USER')",
            params![space.id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let mut obj = json!({
        "name": format!("spaces/{}", space.uid),
        "title": space.title,
        "description": space.description,
        "currentUserRole": role,
        "memberCount": count,
    });
    if let Some(icon) = space.payload.get("icon") {
        if !icon.is_null() {
            obj["icon"] = icon.clone();
        }
    }
    obj
}

pub async fn list_spaces(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let spaces: Vec<Value> = db::list_spaces(&conn)
        .into_iter()
        .filter(|s| is_active_admin(Some(&viewer)) || is_space_member(&conn, s.id, viewer.id))
        .map(|s| space_json(&conn, &s, Some(&viewer)))
        .collect();
    api::ok_json(json!({"spaces": spaces, "nextPageToken": ""}))
}

pub async fn create_space(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let body = parsed.get("space").unwrap_or(&parsed);
    let title = body
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if title.is_empty() {
        return ApiError::invalid("title is required").into_response();
    }
    let description = body
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let uid = match query.get("spaceId").or_else(|| query.get("space_id")) {
        Some(id) if !id.trim().is_empty() => {
            if !valid_uid(id.trim()) {
                return ApiError::invalid("invalid UID").into_response();
            }
            id.trim().to_string()
        }
        _ => uuid::Uuid::new_v4().to_string(),
    };
    let payload = json!({"icon": body.get("icon").cloned().unwrap_or(Value::Null)});
    let conn = state.conn.lock().unwrap();
    if db::get_space_by_uid(&conn, &uid).is_some() {
        return ApiError::already_exists("space already exists").into_response();
    }
    if let Err(e) = conn.execute(
        "INSERT INTO space (uid, title, description, payload) VALUES (?1, ?2, ?3, ?4)",
        params![uid, title, description, payload.to_string()],
    ) {
        return ApiError::internal(format!("failed to create space: {e}")).into_response();
    }
    let Some(space) = db::get_space_by_uid(&conn, &uid) else {
        return ApiError::internal("failed to reload space").into_response();
    };
    let _ = conn.execute(
        "INSERT OR REPLACE INTO space_member (space_id, user_id, status, role) VALUES (?1, ?2, 'ACTIVE', 'ADMIN')",
        params![space.id, viewer.id],
    );
    api::ok_json(space_json(&conn, &space, Some(&viewer)))
}

pub async fn get_space(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, &uid) else {
        return ApiError::not_found("space not found").into_response();
    };
    if !is_active_admin(Some(&viewer)) && !is_space_member(&conn, space.id, viewer.id) {
        return ApiError::not_found("space not found").into_response();
    }
    api::ok_json(space_json(&conn, &space, Some(&viewer)))
}

pub async fn update_space(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let body = parsed.get("space").unwrap_or(&parsed);
    let conn = state.conn.lock().unwrap();
    let Some(mut space) = db::get_space_by_uid(&conn, &uid) else {
        return ApiError::not_found("space not found").into_response();
    };
    if !is_active_admin(Some(&viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let mask_raw = query
        .get("updateMask")
        .or_else(|| query.get("update_mask"))
        .cloned()
        .unwrap_or_default();
    let mask: Vec<String> = if mask_raw.trim().is_empty() {
        body.as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        mask_raw.split(',').map(|s| s.trim().to_string()).collect()
    };
    let has = |n: &str| mask.iter().any(|m| m == n);
    if has("title") {
        space.title = body
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if has("description") {
        space.description = body
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if has("icon") {
        space.payload = json!({"icon": body.get("icon").cloned().unwrap_or(Value::Null)});
    }
    if space.title.is_empty() {
        return ApiError::invalid("title is required").into_response();
    }
    let _ = conn.execute(
        "UPDATE space SET title=?1, description=?2, payload=?3 WHERE id=?4",
        params![
            space.title,
            space.description,
            space.payload.to_string(),
            space.id
        ],
    );
    api::ok_json(space_json(&conn, &space, Some(&viewer)))
}

pub async fn delete_space(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, &uid) else {
        return ApiError::not_found("space not found").into_response();
    };
    if !is_active_admin(Some(&viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let _ = conn.execute(
        "UPDATE memo SET space_id=NULL WHERE space_id=?1",
        params![space.id],
    );
    let _ = conn.execute(
        "DELETE FROM space_member WHERE space_id=?1",
        params![space.id],
    );
    let _ = conn.execute("DELETE FROM space WHERE id=?1", params![space.id]);
    api::ok_json(json!({}))
}

pub async fn list_space_members(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(uid): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, &uid) else {
        return ApiError::not_found("space not found").into_response();
    };
    if !is_active_admin(Some(&viewer)) && !is_space_member(&conn, space.id, viewer.id) {
        return ApiError::not_found("space not found").into_response();
    }
    let mut members = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT user_id, status, role FROM space_member WHERE space_id=?1 ORDER BY user_id",
    ) {
        if let Ok(rows) = stmt.query_map(params![space.id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (user_id, _status, role) in rows.flatten() {
                let username = get_username(&conn, user_id);
                members.push(json!({
                    "name": format!("spaces/{}/members/{username}", space.uid),
                    "user": format!("users/{username}"),
                    "role": role,
                }));
            }
        }
    }
    api::ok_json(json!({"spaceMembers": members, "nextPageToken": ""}))
}

// ---------- core wrappers used by the MCP adapter ----------

pub fn list_memo_attachments_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let conn = state.conn.lock().unwrap();
    let memo = require_memo(&conn, uid, viewer)?;
    let attachments = attachments_for_memo_rows(&conn, memo.id);
    Ok(json!({"attachments": attachments, "nextPageToken": ""}))
}

pub fn list_memo_relations_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let conn = state.conn.lock().unwrap();
    let memo = require_memo(&conn, uid, viewer)?;
    Ok(
        json!({"relations": relations_for_memo(&conn, &memo, true, viewer, is_public(&conn), false), "nextPageToken": ""}),
    )
}

pub fn list_memo_reactions_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let conn = state.conn.lock().unwrap();
    let memo = require_memo(&conn, uid, viewer)?;
    let (reactions, _) = refresh_rows_for_memo(&conn, &memo);
    Ok(json!({"reactions": reactions, "nextPageToken": ""}))
}

pub fn set_memo_attachments_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    conn.execute(
        "UPDATE attachment SET memo_id=NULL WHERE memo_id=?1",
        params![memo.id],
    )
    .ok();
    let atts = parsed
        .get("attachments")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    link_memo_attachments(&conn, memo.id, viewer, &atts)?;
    Ok(json!({}))
}

pub fn set_memo_relations_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    if memo.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    let rels = parsed
        .get("relations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    set_relations_internal(&conn, &memo, viewer, &rels)?;
    Ok(json!({}))
}

pub fn upsert_memo_reaction_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let memo = require_memo(&conn, uid, Some(viewer))?;
    let reaction_type = parsed
        .get("reaction")
        .and_then(|r| r.get("reactionType"))
        .and_then(Value::as_str)
        .or_else(|| parsed.get("reactionType").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string();
    if reaction_type.is_empty() {
        return Err(ApiError::invalid("reaction type is required"));
    }
    let now = auth::now_secs();
    let _ = conn.execute(
        "INSERT OR IGNORE INTO reaction (created_ts, creator_id, memo_id, reaction_type) VALUES (?1, ?2, ?3, ?4)",
        params![now, viewer.id, memo.id, reaction_type],
    );
    let row: Option<(i64, i64, i64, String)> = conn
        .query_row(
            "SELECT id, created_ts, creator_id, reaction_type FROM reaction
             WHERE creator_id=?1 AND memo_id=?2 AND reaction_type=?3",
            params![viewer.id, memo.id, reaction_type],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    match row {
        Some((id, created_ts, creator_id, rtype)) => Ok(reaction_json(
            &conn, &memo.uid, id, created_ts, creator_id, &rtype,
        )),
        None => Err(ApiError::internal("failed to upsert reaction")),
    }
}

pub fn delete_memo_reaction_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
    reaction: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(memo) = db::get_memo_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("memo not found"));
    };
    let rid = reaction.rsplit('/').next().unwrap_or(reaction);
    let Ok(reaction_id) = rid.parse::<i64>() else {
        return Err(ApiError::invalid("invalid reaction id"));
    };
    let row: Option<i64> = conn
        .query_row(
            "SELECT creator_id FROM reaction WHERE id=?1 AND memo_id=?2",
            params![reaction_id, memo.id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    let Some(creator_id) = row else {
        return Err(ApiError::not_found("reaction not found"));
    };
    if creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    let _ = conn.execute("DELETE FROM reaction WHERE id=?1", params![reaction_id]);
    Ok(json!({}))
}

pub fn delete_attachment_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(att) = db::get_attachment_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("attachment not found"));
    };
    if att.creator_id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    if att.storage_type == "LOCAL" && !att.reference.is_empty() {
        let _ = std::fs::remove_file(&att.reference);
    }
    let _ = conn.execute("DELETE FROM attachment WHERE id=?1", params![att.id]);
    Ok(json!({}))
}

pub fn list_spaces_core(state: &AppState, viewer: Option<&User>) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let spaces: Vec<Value> = db::list_spaces(&conn)
        .into_iter()
        .filter(|s| is_active_admin(Some(viewer)) || is_space_member(&conn, s.id, viewer.id))
        .map(|s| space_json(&conn, &s, Some(viewer)))
        .collect();
    Ok(json!({"spaces": spaces, "nextPageToken": ""}))
}

pub fn get_space_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    if !is_active_admin(Some(viewer)) && !is_space_member(&conn, space.id, viewer.id) {
        return Err(ApiError::not_found("space not found"));
    }
    Ok(space_json(&conn, &space, Some(viewer)))
}

pub fn create_space_core(
    state: &AppState,
    viewer: Option<&User>,
    space_id: Option<&str>,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let body = parsed.get("space").unwrap_or(parsed);
    let title = body
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if title.is_empty() {
        return Err(ApiError::invalid("title is required"));
    }
    let description = body
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let uid = generate_uid_or_validate(space_id)?;
    let payload = json!({"icon": body.get("icon").cloned().unwrap_or(Value::Null)});
    let conn = state.conn.lock().unwrap();
    if db::get_space_by_uid(&conn, &uid).is_some() {
        return Err(ApiError::already_exists("space already exists"));
    }
    conn.execute(
        "INSERT INTO space (uid, title, description, payload) VALUES (?1, ?2, ?3, ?4)",
        params![uid, title, description, payload.to_string()],
    )
    .map_err(|e| ApiError::internal(format!("failed to create space: {e}")))?;
    let Some(space) = db::get_space_by_uid(&conn, &uid) else {
        return Err(ApiError::internal("failed to reload space"));
    };
    let _ = conn.execute(
        "INSERT OR REPLACE INTO space_member (space_id, user_id, status, role) VALUES (?1, ?2, 'ACTIVE', 'ADMIN')",
        params![space.id, viewer.id],
    );
    Ok(space_json(&conn, &space, Some(viewer)))
}

pub fn update_space_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
    mask: Vec<String>,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let body = parsed.get("space").unwrap_or(parsed);
    let conn = state.conn.lock().unwrap();
    let Some(mut space) = db::get_space_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    if !is_active_admin(Some(viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return Err(ApiError::permission("permission denied"));
    }
    let mask: Vec<String> = if mask.is_empty() {
        body.as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        mask
    };
    let has = |n: &str| mask.iter().any(|m| m == n);
    if has("title") {
        space.title = body
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if has("description") {
        space.description = body
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
    }
    if has("icon") {
        space.payload = json!({"icon": body.get("icon").cloned().unwrap_or(Value::Null)});
    }
    if space.title.is_empty() {
        return Err(ApiError::invalid("title is required"));
    }
    let _ = conn.execute(
        "UPDATE space SET title=?1, description=?2, payload=?3 WHERE id=?4",
        params![
            space.title,
            space.description,
            space.payload.to_string(),
            space.id
        ],
    );
    Ok(space_json(&conn, &space, Some(viewer)))
}

pub fn delete_space_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    if !is_active_admin(Some(viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return Err(ApiError::permission("permission denied"));
    }
    let _ = conn.execute(
        "UPDATE memo SET space_id=NULL WHERE space_id=?1",
        params![space.id],
    );
    let _ = conn.execute(
        "DELETE FROM space_member WHERE space_id=?1",
        params![space.id],
    );
    let _ = conn.execute("DELETE FROM space WHERE id=?1", params![space.id]);
    Ok(json!({}))
}

pub fn list_space_members_core(
    state: &AppState,
    viewer: Option<&User>,
    uid: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(space) = db::get_space_by_uid(&conn, uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    if !is_active_admin(Some(viewer)) && !is_space_member(&conn, space.id, viewer.id) {
        return Err(ApiError::not_found("space not found"));
    }
    let mut members = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT user_id, status, role FROM space_member WHERE space_id=?1 ORDER BY user_id",
    ) {
        if let Ok(rows) = stmt.query_map(params![space.id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (user_id, _status, role) in rows.flatten() {
                let username = get_username(&conn, user_id);
                members.push(json!({
                    "name": format!("spaces/{}/members/{username}", space.uid),
                    "user": format!("users/{username}"),
                    "role": role,
                }));
            }
        }
    }
    Ok(json!({"spaceMembers": members, "nextPageToken": ""}))
}

fn find_space_and_member(
    conn: &Connection,
    space_uid: &str,
    member: &str,
) -> Result<(SpaceRow, String), ApiError> {
    let Some(space) = db::get_space_by_uid(conn, space_uid) else {
        return Err(ApiError::not_found("space not found"));
    };
    let username = member.rsplit('/').next().unwrap_or(member).to_string();
    Ok((space, username))
}

pub fn get_space_member_core(
    state: &AppState,
    viewer: Option<&User>,
    space_uid: &str,
    member: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let (space, username) = find_space_and_member(&conn, space_uid, member)?;
    if !is_active_admin(Some(viewer)) && !is_space_member(&conn, space.id, viewer.id) {
        return Err(ApiError::not_found("space not found"));
    }
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return Err(ApiError::not_found("space member not found"));
    };
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT status, role FROM space_member WHERE space_id=?1 AND user_id=?2",
            params![space.id, user.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((_status, role)) = row else {
        return Err(ApiError::not_found("space member not found"));
    };
    Ok(json!({
        "name": format!("spaces/{}/members/{}", space.uid, user.username),
        "user": format!("users/{}", user.username),
        "role": role,
    }))
}

pub fn update_space_member_core(
    state: &AppState,
    viewer: Option<&User>,
    space_uid: &str,
    member: &str,
    mask: Vec<String>,
    parsed: &Value,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let body = parsed
        .get("spaceMember")
        .or_else(|| parsed.get("space_member"))
        .unwrap_or(parsed);
    let conn = state.conn.lock().unwrap();
    let (space, username) = find_space_and_member(&conn, space_uid, member)?;
    if !is_active_admin(Some(viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return Err(ApiError::permission("permission denied"));
    }
    if !mask.is_empty() && !mask.iter().any(|m| m == "role") {
        return Err(ApiError::invalid("update_mask must include role"));
    }
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return Err(ApiError::not_found("space member not found"));
    };
    let role_raw = body.get("role").and_then(Value::as_str).unwrap_or("");
    let role = match role_raw {
        "ADMIN" | "1" => "ADMIN",
        "USER" | "2" => "USER",
        _ => return Err(ApiError::invalid(format!("invalid role {role_raw:?}"))),
    };
    let changed = conn
        .execute(
            "UPDATE space_member SET role=?1 WHERE space_id=?2 AND user_id=?3",
            params![role, space.id, user.id],
        )
        .unwrap_or(0);
    if changed == 0 {
        return Err(ApiError::not_found("space member not found"));
    }
    Ok(json!({
        "name": format!("spaces/{}/members/{}", space.uid, user.username),
        "user": format!("users/{}", user.username),
        "role": role,
    }))
}

pub fn delete_space_member_core(
    state: &AppState,
    viewer: Option<&User>,
    space_uid: &str,
    member: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let (space, username) = find_space_and_member(&conn, space_uid, member)?;
    if !is_active_admin(Some(viewer)) && space_role(&conn, space.id, viewer.id) != "ADMIN" {
        return Err(ApiError::permission("permission denied"));
    }
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return Err(ApiError::not_found("space member not found"));
    };
    conn.execute(
        "DELETE FROM space_member WHERE space_id=?1 AND user_id=?2",
        params![space.id, user.id],
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(json!({}))
}

pub fn list_user_memo_views_core(
    state: &AppState,
    viewer: Option<&User>,
    username: &str,
) -> Result<Value, ApiError> {
    let Some(viewer) = viewer else {
        return Err(ApiError::unauthenticated("user not authenticated"));
    };
    let conn = state.conn.lock().unwrap();
    let Some(user) = db::get_user_by_username(&conn, username) else {
        return Err(ApiError::not_found("user not found"));
    };
    if user.id != viewer.id && !is_active_admin(Some(viewer)) {
        return Err(ApiError::permission("permission denied"));
    }
    let setting = user_setting_value(&conn, user.id, "MEMO_VIEWS");
    let mut views = Vec::new();
    if let Some(arr) = setting.get("memoViews").and_then(Value::as_array) {
        for item in arr {
            let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
            let mut obj = json!({
                "name": format!("users/{}/views/{id}", user.username),
                "title": item.get("title").cloned().unwrap_or(Value::String(String::new())),
                "filter": item.get("filter").cloned().unwrap_or(Value::String(String::new())),
            });
            if let Some(icon) = item.get("icon") {
                if !icon.is_null() {
                    obj["icon"] = icon.clone();
                }
            }
            views.push(obj);
        }
    }
    Ok(json!({"memoViews": views}))
}
