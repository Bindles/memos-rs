use crate::auth;
use crate::db::{self, User};
use crate::{mcp, memos_api, AppState, COMMIT, VERSION};
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct CurrentUser(pub Option<User>);

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: i32,
    pub message: String,
}

impl ApiError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        let status = match code {
            3 | 9 => StatusCode::BAD_REQUEST,
            5 => StatusCode::NOT_FOUND,
            6 => StatusCode::CONFLICT,
            7 => StatusCode::FORBIDDEN,
            12 => StatusCode::NOT_IMPLEMENTED,
            16 => StatusCode::UNAUTHORIZED,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(3, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(5, message)
    }
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(6, message)
    }
    pub fn permission(message: impl Into<String>) -> Self {
        Self::new(7, message)
    }
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(16, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(13, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json_response(
            self.status,
            json!({"code": self.code, "message": self.message, "details": []}),
            Vec::new(),
        )
    }
}

pub type ApiResult = Result<Response, ApiError>;

pub fn json_response(
    status: StatusCode,
    value: Value,
    extra_headers: Vec<(&'static str, String)>,
) -> Response {
    let mut resp = (status, Json(value)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    for (name, value) in extra_headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            headers.append(name, v);
        }
    }
    resp
}

pub fn ok_json(value: Value) -> Response {
    json_response(StatusCode::OK, value, Vec::new())
}

pub fn parse_body(bytes: &Bytes) -> Result<Value, ApiError> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes).map_err(|e| ApiError::invalid(format!("invalid JSON body: {e}")))
}

pub fn err_unauthenticated() -> Response {
    ApiError::unauthenticated("authentication required").into_response()
}

pub fn authenticate_headers(
    conn: &rusqlite::Connection,
    secret: &str,
    headers: &HeaderMap,
) -> Option<User> {
    if let Some(auth_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth_header.strip_prefix("Bearer ") {
            if let Some(user) = auth::authenticate_access_token(conn, secret, token.trim()) {
                return Some(user);
            }
        }
    }
    if let Some(cookie_header) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        if let Some(token) = auth::extract_refresh_cookie(cookie_header) {
            if let Some((user, _)) = auth::authenticate_refresh_token(conn, secret, &token) {
                return Some(user);
            }
        }
    }
    None
}

fn is_bootstrap_public(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (&Method::POST, "/api/auth/signin")
            | (&Method::POST, "/api/auth/refresh")
            | (&Method::GET, "/api/instance/profile")
            | (&Method::POST, "/api/instance/settings:batchGet")
            | (&Method::POST, "/api/users")
            | (&Method::POST, "/api/users:batchGet")
    )
}

fn is_dynamic_bootstrap(method: &Method, path: &str) -> bool {
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        (&Method::GET, ["api", "instance", "settings", _]) => true,
        (&Method::GET, ["api", "users", _]) => true,
        (&Method::GET, ["api", "users", _, "stats"]) => true,
        (&Method::GET, ["api", "shares", _, "memo"]) => true,
        (&Method::GET, ["api", "instance", "stats"]) => false,
        _ => false,
    }
}

fn is_public_method(method: &Method, path: &str) -> bool {
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    matches!(
        (method, segments.as_slice()),
        (&Method::GET, ["api", "memos"])
            | (&Method::GET, ["api", "memos", _])
            | (&Method::GET, ["api", "memos", _, "attachments"])
            | (&Method::GET, ["api", "memos", _, "reactions"])
            | (&Method::GET, ["api", "memos", _, "relations"])
            | (&Method::GET, ["api", "attachments", _])
            | (&Method::GET, ["api", "instance", "settings", _])
    )
}

async fn auth_middleware(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let headers = req.headers().clone();
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let (user, public_instance) = {
        let conn = state.conn.lock().unwrap();
        let user = authenticate_headers(&conn, &state.secret, &headers);
        let public = db::is_public_instance(&conn);
        (user, public)
    };
    if user.is_none()
        && path.starts_with("/api/")
        && !is_bootstrap_public(&method, &path)
        && !is_dynamic_bootstrap(&method, &path)
        && !(public_instance && is_public_method(&method, &path))
    {
        return err_unauthenticated();
    }
    req.extensions_mut().insert(CurrentUser(user));
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/instance/profile", get(instance_profile))
        .route(
            "/api/instance/settings/{key}",
            get(get_instance_setting).patch(update_instance_setting),
        )
        .route(
            "/api/instance/settings:batchGet",
            post(batch_get_instance_settings),
        )
        .route("/api/instance/stats", get(instance_stats))
        .route("/api/instance/configuration", get(instance_configuration))
        .route("/api/auth/signin", post(signin))
        .route("/api/auth/refresh", post(refresh))
        .route("/api/auth/me", get(get_current_user))
        .route("/api/auth/signout", post(signout))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users:batchGet", post(batch_get_users))
        .route(
            "/api/users/{username}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/api/users/{username}/settings", get(list_user_settings))
        .route(
            "/api/users/{username}/settings/{key}",
            get(get_user_setting).patch(update_user_setting),
        )
        .route(
            "/api/memos",
            get(memos_api::list_memos).post(memos_api::create_memo),
        )
        .route(
            "/api/memos/{uid}",
            get(memos_api::get_memo)
                .patch(memos_api::update_memo)
                .delete(memos_api::delete_memo),
        )
        .route(
            "/api/memos/{uid}/attachments",
            get(memos_api::list_memo_attachments).patch(memos_api::set_memo_attachments),
        )
        .route(
            "/api/memos/{uid}/relations",
            get(memos_api::list_memo_relations).patch(memos_api::set_memo_relations),
        )
        .route(
            "/api/memos/{uid}/reactions",
            get(memos_api::list_memo_reactions).post(memos_api::upsert_memo_reaction),
        )
        .route(
            "/api/memos/{uid}/reactions/{rid}",
            delete(memos_api::delete_memo_reaction),
        )
        .route(
            "/api/memos/{uid}/shares",
            get(memos_api::list_memo_shares).post(memos_api::create_memo_share),
        )
        .route(
            "/api/memos/{uid}/shares/{token}",
            delete(memos_api::delete_memo_share),
        )
        .route("/api/shares/{token}/memo", get(memos_api::get_shared_memo))
        .route(
            "/api/attachments",
            get(memos_api::list_attachments).post(memos_api::create_attachment),
        )
        .route(
            "/api/attachments:batchDelete",
            post(memos_api::batch_delete_attachments),
        )
        .route(
            "/api/attachments/{uid}",
            get(memos_api::get_attachment)
                .patch(memos_api::update_attachment)
                .delete(memos_api::delete_attachment),
        )
        .route(
            "/api/spaces",
            get(memos_api::list_spaces).post(memos_api::create_space),
        )
        .route(
            "/api/spaces/{uid}",
            get(memos_api::get_space)
                .patch(memos_api::update_space)
                .delete(memos_api::delete_space),
        )
        .route(
            "/api/spaces/{uid}/members",
            get(memos_api::list_space_members),
        )
        .route("/api/mcp", post(mcp::handle_mcp))
        .route("/mcp", post(mcp::handle_mcp))
        .route(
            "/file/attachments/{uid}/{filename}",
            get(memos_api::get_file_attachment),
        )
        .route(
            "/file/attachments/{uid}",
            get(memos_api::get_file_attachment_no_name),
        )
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

async fn fallback() -> Response {
    ApiError::not_found("Not Found").into_response()
}

async fn healthz() -> Response {
    let mut resp = (StatusCode::OK, "Service ready.").into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=UTF-8"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    h.insert(header::EXPIRES, HeaderValue::from_static("0"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(header::VARY, HeaderValue::from_static("Origin"));
    resp
}

pub fn user_json(user: &User, viewer: Option<&User>) -> Value {
    let can_see_email = viewer
        .map(|v| v.role == "ADMIN" || v.id == user.id)
        .unwrap_or(false);
    let email = if can_see_email {
        user.email.clone().unwrap_or_default()
    } else {
        String::new()
    };
    json!({
        "name": format!("users/{}", user.username),
        "username": user.username,
        "displayName": user.nickname,
        "email": email,
        "avatarUrl": user.avatar_url,
        "description": user.description,
        "password": "",
        "role": user.role,
        "state": user.row_status,
        "createTime": auth::rfc3339(user.created_ts),
        "updateTime": auth::rfc3339(user.updated_ts),
    })
}

async fn instance_profile(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    let users = db::list_users(&conn);
    let needs_setup = users.is_empty();
    let public = db::is_public_instance(&conn);
    let mut obj = json!({
        "version": VERSION,
        "commit": COMMIT,
        "demo": state.config.demo,
        "instanceUrl": state.config.instance_url,
        "accessMode": if public { "INSTANCE_ACCESS_MODE_PUBLIC" } else { "INSTANCE_ACCESS_MODE_PRIVATE" },
        "needsSetup": needs_setup,
    });
    if let Some(v) = &viewer {
        if let Some(admin) = users
            .iter()
            .find(|u| u.role == "ADMIN" && u.row_status == "NORMAL")
        {
            obj["admin"] = user_json(admin, Some(v));
        }
        obj["aiFeatures"] = json!({"transcription": false, "tagSuggestions": false});
    }
    ok_json(obj)
}

fn general_setting_value(conn: &rusqlite::Connection) -> Value {
    let stored =
        db::get_setting(conn, "GENERAL").and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
    let mut out = json!({
        "disallowUserRegistration": false,
        "disallowPasswordAuth": false,
        "disallowChangeUsername": false,
        "disallowChangeNickname": false,
        "weekStartDayOffset": 0,
        "additionalStyle": "",
        "additionalScript": "",
    });
    if let Some(Value::Object(map)) = stored {
        for (k, v) in map {
            out[k] = v;
        }
    }
    out
}

pub fn instance_setting_json(conn: &rusqlite::Connection, key: &str) -> Result<Value, ApiError> {
    let key = key.to_ascii_uppercase();
    let name = format!("instance/settings/{key}");
    match key.as_str() {
        "BASIC" => Ok(json!({"name": name})),
        "GENERAL" => Ok(json!({"name": name, "generalSetting": general_setting_value(conn)})),
        "ACCESS" => {
            let mode = if db::is_public_instance(conn) {
                "INSTANCE_ACCESS_MODE_PUBLIC"
            } else {
                "INSTANCE_ACCESS_MODE_PRIVATE"
            };
            Ok(json!({"name": name, "accessSetting": {"accessMode": mode}}))
        }
        "STORAGE" => {
            let stored = db::get_setting(conn, "STORAGE");
            let val = stored
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .unwrap_or_else(|| {
                    json!({
                        "storages": [{"id": "local", "name": "Local", "type": "LOCAL"}],
                        "defaultStorageId": "local",
                        "filepathTemplate": "assets/{timestamp}_{uuid}_{filename}",
                        "storageType": "LOCAL"
                    })
                });
            Ok(json!({"name": name, "storageSetting": val}))
        }
        "TAGS" => Ok(json!({"name": name, "tagsSetting": {"tags": {}}})),
        "NOTIFICATION" => Ok(json!({"name": name, "notificationSetting": {"email": {
            "enabled": false, "smtpHost": "", "smtpPort": 0, "smtpUsername": "", "smtpPassword": "",
            "useTls": false, "useSsl": false, "fromEmail": "", "fromName": "", "replyTo": ""
        }}})),
        "AI" => Ok(json!({"name": name, "aiSetting": {"providers": []}})),
        "USAGE_LIMITS" => Ok(json!({"name": name, "usageLimitsSetting": {"limits": [{
            "users": [], "allUsers": true, "memoContentBytes": "8192", "uploadBytes": "33554432"
        }]}})),
        _ => Err(ApiError::invalid(format!(
            "invalid instance setting name {key:?}"
        ))),
    }
}

fn admin_only_setting(key: &str) -> bool {
    matches!(key, "STORAGE" | "NOTIFICATION" | "AI" | "USAGE_LIMITS")
}

async fn get_instance_setting(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(key): Path<String>,
) -> Response {
    let key_up = key.to_ascii_uppercase();
    if admin_only_setting(&key_up) && !viewer.as_ref().map(|u| u.role == "ADMIN").unwrap_or(false) {
        return if viewer.is_none() {
            ApiError::unauthenticated("user not authenticated").into_response()
        } else {
            ApiError::permission("permission denied").into_response()
        };
    }
    let conn = state.conn.lock().unwrap();
    match instance_setting_json(&conn, &key_up) {
        Ok(v) => ok_json(v),
        Err(e) => e.into_response(),
    }
}

async fn batch_get_instance_settings(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let names = parsed
        .get("names")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if names.len() > 100 {
        return ApiError::invalid("too many names (max 100)").into_response();
    }
    let conn = state.conn.lock().unwrap();
    let mut settings = Vec::new();
    for n in names {
        let name = n.as_str().unwrap_or_default();
        let key = name
            .strip_prefix("instance/settings/")
            .unwrap_or(name)
            .to_ascii_uppercase();
        if admin_only_setting(&key) && !viewer.as_ref().map(|u| u.role == "ADMIN").unwrap_or(false)
        {
            return ApiError::permission("permission denied").into_response();
        }
        match instance_setting_json(&conn, &key) {
            Ok(v) => settings.push(v),
            Err(e) => return e.into_response(),
        }
    }
    ok_json(json!({"instanceSettings": settings}))
}

async fn update_instance_setting(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("user not authenticated").into_response();
    };
    if viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let key = key.to_ascii_uppercase();
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let value = match key.as_str() {
        "GENERAL" => parsed.get("generalSetting").cloned().unwrap_or(json!({})),
        "ACCESS" => parsed.get("accessSetting").cloned().unwrap_or(json!({})),
        "STORAGE" => parsed.get("storageSetting").cloned().unwrap_or(json!({})),
        "TAGS" => parsed.get("tagsSetting").cloned().unwrap_or(json!({})),
        "NOTIFICATION" => parsed
            .get("notificationSetting")
            .cloned()
            .unwrap_or(json!({})),
        "AI" => parsed.get("aiSetting").cloned().unwrap_or(json!({})),
        "USAGE_LIMITS" => parsed
            .get("usageLimitsSetting")
            .cloned()
            .unwrap_or(json!({})),
        _ => {
            return ApiError::invalid(format!("invalid instance setting name {key:?}"))
                .into_response()
        }
    };
    if let Err(e) = db::put_setting(&conn, &key, &value.to_string()) {
        return ApiError::internal(e).into_response();
    }
    match instance_setting_json(&conn, &key) {
        Ok(v) => ok_json(v),
        Err(e) => e.into_response(),
    }
}

fn dir_size(path: &std::path::Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total += meta.len();
                } else if meta.is_dir() {
                    total += dir_size(&entry.path());
                }
            }
        }
    }
    total
}

async fn instance_stats(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
) -> Response {
    if viewer.is_none() {
        return ApiError::unauthenticated("authentication required").into_response();
    }
    let db_size = std::fs::metadata(&state.db_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let local_bytes = dir_size(&state.data_dir.join("assets"));
    ok_json(json!({
        "database": {"driver": "sqlite", "sizeBytes": db_size.to_string()},
        "localStorageBytes": local_bytes.to_string(),
        "generatedTime": auth::rfc3339_nanos(chrono::Utc::now()),
    }))
}

async fn instance_configuration(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
) -> Response {
    if viewer.is_none() {
        return ApiError::unauthenticated("authentication required").into_response();
    }
    let conn = state.conn.lock().unwrap();
    let stored = db::get_setting(&conn, "CONFIGURATION_STATE");
    let mut obj = json!({"serial": "0", "configDigest": "", "appliedBy": "", "version": "", "managedResources": []});
    if let Some(value) = stored.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        for key in ["serial", "configDigest", "appliedBy", "version"] {
            if let Some(v) = value.get(key) {
                obj[key] = v.clone();
            }
        }
    }
    ok_json(obj)
}

async fn signin(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let creds = parsed
        .get("passwordCredentials")
        .cloned()
        .unwrap_or(Value::Null);
    let username = creds
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let password = creds
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if creds.is_null() && parsed.get("username").is_some() {
        // Accept a flat body as a convenience for simple clients.
    }
    let (username, password) = if creds.is_null() {
        (
            parsed
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            parsed
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        )
    } else {
        (username, password)
    };
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let conn = state.conn.lock().unwrap();
    let user = db::get_user_by_username(&conn, &username);
    let valid = match &user {
        Some(u) => bcrypt::verify(&password, &u.password_hash).unwrap_or(false),
        None => false,
    };
    if !valid {
        // Keep a comparable cost path for unknown users in the same way as upstream.
        if user.is_none() {
            let _ = bcrypt::verify(
                &password,
                "$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0x5G8h5mE8q0X1M7p8h2eQ5x8uW",
            );
        }
        return ApiError::invalid("unmatched username and password").into_response();
    }
    let user = user.expect("checked");
    if user.row_status == "ARCHIVED" {
        return ApiError::permission(format!(
            "user has been archived with username {}",
            user.username
        ))
        .into_response();
    }
    let general = general_setting_value(&conn);
    if general
        .get("disallowPasswordAuth")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && user.role == "USER"
    {
        return ApiError::permission("password signin is not allowed").into_response();
    }
    let (access, access_exp) = auth::generate_access_token(&user, &state.secret);
    let token_id = uuid::Uuid::new_v4().to_string();
    let (refresh_token, refresh_exp) =
        auth::generate_refresh_token(user.id, &token_id, &state.secret);
    if let Err(e) = auth::add_refresh_token(&conn, user.id, &token_id, refresh_exp, &ip) {
        return ApiError::internal(e).into_response();
    }
    let cookie = auth::refresh_cookie_header(&refresh_token, refresh_exp);
    json_response(
        StatusCode::OK,
        json!({
            "user": user_json(&user, Some(&user)),
            "accessToken": access,
            "accessTokenExpireTime": auth::rfc3339_nanos(access_exp),
        }),
        vec![("Grpc-Metadata-Set-Cookie", cookie)],
    )
}

async fn refresh(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let Some(token) = auth::extract_refresh_cookie(&cookie) else {
        return ApiError::unauthenticated("refresh token not found").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some((user, old_token_id)) = auth::authenticate_refresh_token(&conn, &state.secret, &token)
    else {
        return ApiError::unauthenticated("invalid refresh token").into_response();
    };
    let new_id = uuid::Uuid::new_v4().to_string();
    let (new_refresh, new_exp) = auth::generate_refresh_token(user.id, &new_id, &state.secret);
    if let Err(e) = auth::add_refresh_token(&conn, user.id, &new_id, new_exp, "127.0.0.1") {
        return ApiError::internal(e).into_response();
    }
    let _ = auth::remove_refresh_token(&conn, user.id, &old_token_id);
    let (access, access_exp) = auth::generate_access_token(&user, &state.secret);
    let cookie_header = auth::refresh_cookie_header(&new_refresh, new_exp);
    json_response(
        StatusCode::OK,
        json!({"accessToken": access, "accessTokenExpireTime": auth::rfc3339_nanos(access_exp)}),
        vec![("Grpc-Metadata-Set-Cookie", cookie_header)],
    )
}

async fn get_current_user(Extension(CurrentUser(viewer)): Extension<CurrentUser>) -> Response {
    match viewer {
        Some(user) => ok_json(json!({"user": user_json(&user, Some(&user))})),
        None => ApiError::unauthenticated("user not found").into_response(),
    }
}

async fn signout(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    headers: HeaderMap,
) -> Response {
    if viewer.is_none() {
        return ApiError::unauthenticated("authentication required").into_response();
    }
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if let Some(token) = auth::extract_refresh_cookie(&cookie) {
        let conn = state.conn.lock().unwrap();
        if let Some((user, token_id)) =
            auth::authenticate_refresh_token(&conn, &state.secret, &token)
        {
            let _ = auth::remove_refresh_token(&conn, user.id, &token_id);
        }
    }
    json_response(
        StatusCode::OK,
        json!({}),
        vec![("Grpc-Metadata-Set-Cookie", auth::clear_cookie_header())],
    )
}

fn validate_username(username: &str) -> Result<(), ApiError> {
    let bytes = username.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 36
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    if !valid {
        return Err(ApiError::invalid(format!("invalid username {username:?}")));
    }
    Ok(())
}

fn normalize_email(raw: &str) -> Result<Option<String>, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.contains('@') || trimmed.starts_with('@') || trimmed.ends_with('@') {
        return Err(ApiError::invalid(format!(
            "invalid email address {trimmed:?}"
        )));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

async fn list_users(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    if viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let conn = state.conn.lock().unwrap();
    let mut users = db::list_users(&conn);
    if let Some(filter) = query.get("filter") {
        let filter = filter.trim();
        let prefix = "username == '";
        if let Some(rest) = filter.strip_prefix(prefix) {
            if let Some(name) = rest.strip_suffix('\'') {
                users.retain(|u| u.username == name);
            }
        }
    }
    let limit = query
        .get("pageSize")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(1000))
        .unwrap_or(50);
    let offset = 0usize;
    let next = if users.len() > limit {
        encode_page_token(limit, offset + limit)
    } else {
        String::new()
    };
    users.truncate(limit);
    ok_json(json!({
        "users": users.iter().map(|u| user_json(u, Some(&viewer))).collect::<Vec<_>>(),
        "nextPageToken": next,
    }))
}

pub fn encode_page_token(limit: usize, offset: usize) -> String {
    use base64::Engine;
    let mut bytes = Vec::new();
    bytes.push(0x08);
    push_varint(&mut bytes, limit as u64);
    bytes.push(0x10);
    push_varint(&mut bytes, offset as u64);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn decode_page_token(token: &str) -> Result<(usize, usize), ApiError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(token)
        .map_err(|e| {
            ApiError::invalid(format!(
                "invalid page token: failed to decode page token: {e}"
            ))
        })?;
    let mut limit = 0usize;
    let mut offset = 0usize;
    let mut i = 0usize;
    let mut valid = true;
    while i < bytes.len() {
        let key = bytes[i];
        i += 1;
        let mut value = 0u64;
        let mut shift = 0u32;
        let mut done = false;
        while i < bytes.len() && shift < 64 {
            let b = bytes[i];
            i += 1;
            value |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                done = true;
                break;
            }
            shift += 7;
        }
        if !done {
            valid = false;
            break;
        }
        match key {
            0x08 => limit = value as usize,
            0x10 => offset = value as usize,
            _ => {
                valid = false;
                break;
            }
        }
    }
    if !valid {
        return Err(ApiError::invalid("invalid page token: failed to unmarshal page token: proto: cannot parse invalid wire-format data"));
    }
    Ok((limit, offset))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let user_obj = parsed.get("user").unwrap_or(&parsed);
    let username = user_obj
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let password = user_obj
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let display_name = user_obj
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let raw_email = user_obj
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let requested_role = user_obj
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("ROLE_UNSPECIFIED");
    let validate_only = parsed
        .get("validateOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let user_id_param = parsed
        .get("userId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !user_id_param.is_empty() && user_id_param != username {
        return ApiError::invalid("user_id must match user.username").into_response();
    }
    if let Err(e) = validate_username(&username) {
        return e.into_response();
    }
    if password.is_empty() {
        return ApiError::invalid("password must not be empty").into_response();
    }
    let email = match normalize_email(raw_email) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let conn = state.conn.lock().unwrap();
    let existing_count = db::list_users(&conn).len();
    let mut role = "USER".to_string();
    let is_admin = viewer.as_ref().map(|u| u.role == "ADMIN").unwrap_or(false);
    if is_admin {
        if requested_role == "ADMIN" || requested_role == "1" {
            role = "ADMIN".to_string();
        } else if requested_role == "USER" || requested_role == "2" {
            role = "USER".to_string();
        }
    } else if existing_count == 0 {
        role = "ADMIN".to_string();
    }
    if !is_admin && existing_count > 0 {
        let general = general_setting_value(&conn);
        if general
            .get("disallowUserRegistration")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return ApiError::permission("user registration is not allowed").into_response();
        }
        if general
            .get("disallowPasswordAuth")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return ApiError::permission("password signup is not allowed").into_response();
        }
    }
    if validate_only {
        if email.is_some() {
            let taken = db::list_users(&conn).iter().any(|u| u.email == email);
            if taken {
                return ApiError::already_exists("email is already taken").into_response();
            }
        }
        return ok_json(json!({
            "username": username, "email": email.clone().unwrap_or_default(),
            "displayName": display_name, "role": role,
        }));
    }
    if db::get_user_by_username(&conn, &username).is_some() {
        return ApiError::already_exists(format!("username {username:?} is already taken"))
            .into_response();
    }
    if email.is_some() && db::list_users(&conn).iter().any(|u| u.email == email) {
        return ApiError::already_exists("email is already taken").into_response();
    }
    let password_hash = match bcrypt::hash(&password, 10) {
        Ok(h) => h,
        Err(e) => {
            return ApiError::internal(format!("failed to generate password hash: {e}"))
                .into_response()
        }
    };
    let now = auth::now_secs();
    let email_param = email.clone();
    let res = conn.execute(
        "INSERT INTO user (created_ts, updated_ts, row_status, username, role, email, nickname, password_hash, avatar_url, description)
         VALUES (?1, ?2, 'NORMAL', ?3, ?4, ?5, ?6, ?7, '', '')",
        rusqlite::params![now, now, username, role, email_param, display_name, password_hash],
    );
    if let Err(e) = res {
        return ApiError::internal(format!("failed to create user: {e}")).into_response();
    }
    let user = db::get_user_by_username(&conn, &username).expect("created user");
    ok_json(user_json(&user, viewer.as_ref().or(Some(&user))))
}

async fn batch_get_users(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    body: Bytes,
) -> Response {
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let names: Vec<String> = parsed
        .get("names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let non_empty: Vec<String> = names.iter().filter(|n| !n.is_empty()).cloned().collect();
    if non_empty.len() > 100 {
        return ApiError::invalid("too many names (max 100)").into_response();
    }
    let conn = state.conn.lock().unwrap();
    let mut users = Vec::new();
    for name in names {
        if name.is_empty() {
            continue;
        }
        let Some(username) = name.strip_prefix("users/") else {
            return ApiError::invalid(format!("invalid user name: {name}")).into_response();
        };
        if let Some(u) = db::get_user_by_username(&conn, username) {
            if u.row_status == "NORMAL" && !users.iter().any(|x: &User| x.id == u.id) {
                users.push(u);
            }
        }
    }
    ok_json(
        json!({"users": users.iter().map(|u| user_json(u, viewer.as_ref())).collect::<Vec<_>>()}),
    )
}

async fn get_user(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(username): Path<String>,
) -> Response {
    let conn = state.conn.lock().unwrap();
    match db::get_user_by_username(&conn, &username) {
        Some(user) => ok_json(user_json(&user, viewer.as_ref())),
        None => ApiError::not_found("user not found").into_response(),
    }
}

async fn update_user(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(username): Path<String>,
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
    let conn = state.conn.lock().unwrap();
    let Some(mut user) = db::get_user_by_username(&conn, &username) else {
        return ApiError::not_found("user not found").into_response();
    };
    let is_admin = viewer.role == "ADMIN";
    if viewer.id != user.id && !is_admin {
        return ApiError::permission("permission denied").into_response();
    }
    let user_obj = parsed.get("user").unwrap_or(&parsed);
    let mask_raw = query
        .get("updateMask")
        .or_else(|| query.get("update_mask"))
        .cloned()
        .unwrap_or_default();
    let mask: Vec<String> = if mask_raw.trim().is_empty() {
        user_obj
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        mask_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let has = |name: &str| mask.iter().any(|m| m == name);
    if has("displayName") {
        user.nickname = user_obj
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
    }
    if has("description") {
        user.description = user_obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
    }
    if has("avatarUrl") {
        user.avatar_url = user_obj
            .get("avatarUrl")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
    }
    if has("email") {
        match normalize_email(
            user_obj
                .get("email")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ) {
            Ok(e) => user.email = e,
            Err(e) => return e.into_response(),
        }
    }
    if has("role") && is_admin {
        let role = user_obj.get("role").and_then(Value::as_str).unwrap_or("");
        if role == "ADMIN" || role == "1" {
            user.role = "ADMIN".to_string();
        } else if role == "USER" || role == "2" {
            user.role = "USER".to_string();
        }
    }
    if has("state") && is_admin {
        let state_str = user_obj.get("state").and_then(Value::as_str).unwrap_or("");
        if state_str == "ARCHIVED" || state_str == "2" {
            user.row_status = "ARCHIVED".to_string();
        } else if state_str == "NORMAL" || state_str == "1" {
            user.row_status = "NORMAL".to_string();
        }
    }
    if has("password") {
        let password = user_obj
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !password.is_empty() {
            user.password_hash = match bcrypt::hash(password, 10) {
                Ok(h) => h,
                Err(e) => {
                    return ApiError::internal(format!("failed to generate password hash: {e}"))
                        .into_response()
                }
            };
        }
    }
    user.updated_ts = auth::now_secs();
    if let Err(e) = conn.execute(
        "UPDATE user SET updated_ts=?1, row_status=?2, role=?3, email=?4, nickname=?5,
                        password_hash=?6, avatar_url=?7, description=?8 WHERE id=?9",
        rusqlite::params![
            user.updated_ts,
            user.row_status,
            user.role,
            user.email,
            user.nickname,
            user.password_hash,
            user.avatar_url,
            user.description,
            user.id
        ],
    ) {
        return ApiError::internal(format!("failed to update user: {e}")).into_response();
    }
    ok_json(user_json(&user, Some(&viewer)))
}

async fn delete_user(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(username): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return ApiError::not_found("user not found").into_response();
    };
    if viewer.id != user.id && viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    if viewer.role == "ADMIN" && viewer.id == user.id {
        // Keep at least one admin account, matching the spirit of upstream safety checks.
        let admins = db::list_users(&conn)
            .iter()
            .filter(|u| u.role == "ADMIN" && u.row_status == "NORMAL")
            .count();
        if admins <= 1 {
            return ApiError::invalid("cannot delete the last admin user").into_response();
        }
    }
    let _ = conn.execute(
        "DELETE FROM user_setting WHERE user_id=?1",
        rusqlite::params![user.id],
    );
    let _ = conn.execute("DELETE FROM user WHERE id=?1", rusqlite::params![user.id]);
    ok_json(json!({}))
}

fn default_user_setting(username: &str, key: &str) -> Value {
    let name = format!("users/{username}/settings/{key}");
    match key {
        "GENERAL" => {
            json!({"name": name, "generalSetting": {"locale": "en", "memoVisibility": "PRIVATE", "theme": "", "saveMediaMetadata": false}})
        }
        "TAGS" => json!({"name": name, "tagsSetting": {"tags": {}}}),
        "EDITOR" => json!({"name": name, "editorSetting": {"sourceMode": false}}),
        "WEBHOOKS" => json!({"name": name, "webhooksSetting": {"webhooks": []}}),
        "REFRESH_TOKENS" => json!({"name": name, "refreshTokensSetting": {"refreshTokens": []}}),
        _ => json!({"name": name}),
    }
}

async fn list_user_settings(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path(username): Path<String>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return ApiError::not_found("user not found").into_response();
    };
    if viewer.id != user.id && viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let keys = ["GENERAL", "TAGS", "EDITOR", "WEBHOOKS"];
    let settings: Vec<Value> = keys
        .iter()
        .map(|k| {
            let stored: Option<String> = conn
                .query_row(
                    "SELECT value FROM user_setting WHERE user_id=?1 AND key=?2",
                    rusqlite::params![user.id, k],
                    |r| r.get(0),
                )
                .ok();
            match stored.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                Some(v) => {
                    let field = match *k {
                        "GENERAL" => "generalSetting",
                        "TAGS" => "tagsSetting",
                        "EDITOR" => "editorSetting",
                        "WEBHOOKS" => "webhooksSetting",
                        _ => "value",
                    };
                    json!({"name": format!("users/{}/settings/{k}", user.username), field: v})
                }
                None => default_user_setting(&user.username, k),
            }
        })
        .collect();
    ok_json(json!({"userSettings": settings}))
}

async fn get_user_setting(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path((username, key)): Path<(String, String)>,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return ApiError::not_found("user not found").into_response();
    };
    if viewer.id != user.id && viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let key = key.to_ascii_uppercase();
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM user_setting WHERE user_id=?1 AND key=?2",
            rusqlite::params![user.id, key],
            |r| r.get(0),
        )
        .ok();
    match stored.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        Some(v) => {
            let field = match key.as_str() {
                "GENERAL" => "generalSetting",
                "TAGS" => "tagsSetting",
                "EDITOR" => "editorSetting",
                "WEBHOOKS" => "webhooksSetting",
                "REFRESH_TOKENS" => "refreshTokensSetting",
                _ => "value",
            };
            ok_json(json!({"name": format!("users/{}/settings/{key}", user.username), field: v}))
        }
        None => ok_json(default_user_setting(&user.username, &key)),
    }
}

async fn update_user_setting(
    State(state): State<AppState>,
    Extension(CurrentUser(viewer)): Extension<CurrentUser>,
    Path((username, key)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let Some(viewer) = viewer else {
        return ApiError::unauthenticated("authentication required").into_response();
    };
    let conn = state.conn.lock().unwrap();
    let Some(user) = db::get_user_by_username(&conn, &username) else {
        return ApiError::not_found("user not found").into_response();
    };
    if viewer.id != user.id && viewer.role != "ADMIN" {
        return ApiError::permission("permission denied").into_response();
    }
    let parsed = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let key = key.to_ascii_uppercase();
    let body_obj = parsed.get("userSetting").unwrap_or(&parsed);
    let value = body_obj
        .as_object()
        .and_then(|m| {
            let field = match key.as_str() {
                "GENERAL" => "generalSetting",
                "TAGS" => "tagsSetting",
                "EDITOR" => "editorSetting",
                "WEBHOOKS" => "webhooksSetting",
                _ => "value",
            };
            m.get(field).cloned()
        })
        .unwrap_or_else(|| parsed.clone());
    let _ = conn.execute(
        "INSERT INTO user_setting (user_id, key, value) VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value",
        rusqlite::params![user.id, key, value.to_string()],
    );
    let field = match key.as_str() {
        "GENERAL" => "generalSetting",
        "TAGS" => "tagsSetting",
        "EDITOR" => "editorSetting",
        "WEBHOOKS" => "webhooksSetting",
        _ => "value",
    };
    ok_json(json!({"name": format!("users/{}/settings/{key}", user.username), field: value}))
}
