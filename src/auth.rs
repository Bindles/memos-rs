use crate::db::{self, User};
use base64::Engine;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;
pub const REFRESH_TOKEN_TTL_SECS: i64 = 30 * 24 * 60 * 60;
pub const PAT_PREFIX: &str = "memos_pat_";

pub fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

pub fn rfc3339_nanos(dt: chrono::DateTime<chrono::Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.9fZ").to_string()
}

pub fn parse_rfc3339(text: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|dt| dt.timestamp())
}

pub fn access_token_auth_hash(secret: &str, user_id: i64, password_hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(format!("memos.access-token.auth-hash\0{user_id}\0{password_hash}").as_bytes());
    hex(&mac.finalize().into_bytes())
}

fn sign_jwt(secret: &str, header: &str, claims: &Value) -> String {
    let header_b64 = b64url(header.as_bytes());
    let claims_b64 = b64url(claims.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(signing_input.as_bytes());
    let sig = b64url(&mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

pub fn generate_access_token(user: &User, secret: &str) -> (String, chrono::DateTime<chrono::Utc>) {
    let now = chrono::Utc::now();
    let exp = now + chrono::Duration::seconds(ACCESS_TOKEN_TTL_SECS);
    let claims = json!({
        "type": "access",
        "role": user.role,
        "status": user.row_status,
        "username": user.username,
        "auth_hash": access_token_auth_hash(secret, user.id, &user.password_hash),
        "iss": "memos",
        "sub": user.id.to_string(),
        "aud": ["user.access-token"],
        "exp": exp.timestamp(),
        "iat": now.timestamp(),
    });
    let header = r#"{"alg":"HS256","kid":"v1","typ":"JWT"}"#;
    (sign_jwt(secret, header, &claims), exp)
}

pub fn generate_refresh_token(
    user_id: i64,
    token_id: &str,
    secret: &str,
) -> (String, chrono::DateTime<chrono::Utc>) {
    let now = chrono::Utc::now();
    let exp = now + chrono::Duration::seconds(REFRESH_TOKEN_TTL_SECS);
    let claims = json!({
        "type": "refresh",
        "tid": token_id,
        "iss": "memos",
        "sub": user_id.to_string(),
        "aud": ["user.refresh-token"],
        "exp": exp.timestamp(),
        "iat": now.timestamp(),
    });
    let header = r#"{"alg":"HS256","kid":"v1","typ":"JWT"}"#;
    (sign_jwt(secret, header, &claims), exp)
}

#[derive(Debug, Clone)]
pub struct Claims {
    pub value: Value,
}

pub fn verify_jwt(token: &str, secret: &str) -> Option<Claims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header_bytes = b64url_decode(parts[0])?;
    let header: Value = serde_json::from_slice(&header_bytes).ok()?;
    if header.get("alg").and_then(Value::as_str) != Some("HS256") {
        return None;
    }
    if header.get("kid").and_then(Value::as_str) != Some("v1") {
        return None;
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let expected = mac.finalize().into_bytes();
    let provided = b64url_decode(parts[2])?;
    if provided != expected.as_slice() {
        return None;
    }
    let claims_bytes = b64url_decode(parts[1])?;
    let value: Value = serde_json::from_slice(&claims_bytes).ok()?;
    let exp = value.get("exp").and_then(Value::as_i64).unwrap_or(0);
    if exp <= now_secs() {
        return None;
    }
    if value.get("iss").and_then(Value::as_str) != Some("memos") {
        return None;
    }
    Some(Claims { value })
}

fn audience_contains(claims: &Value, expected: &str) -> bool {
    match claims.get("aud") {
        Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(expected)),
        Some(Value::String(s)) => s == expected,
        _ => false,
    }
}

fn user_setting_json(conn: &Connection, user_id: i64, key: &str) -> Value {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM user_setting WHERE user_id = ?1 AND key = ?2",
            params![user_id, key],
            |row| row.get(0),
        )
        .ok();
    raw.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}))
}

fn put_user_setting(
    conn: &Connection,
    user_id: i64,
    key: &str,
    value: &Value,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO user_setting (user_id, key, value) VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value",
        params![user_id, key, value.to_string()],
    )
    .map_err(|e| format!("failed to store user setting: {e}"))?;
    Ok(())
}

pub fn add_refresh_token(
    conn: &Connection,
    user_id: i64,
    token_id: &str,
    expires: chrono::DateTime<chrono::Utc>,
    ip: &str,
) -> Result<(), String> {
    let mut setting = user_setting_json(conn, user_id, "REFRESH_TOKENS");
    let obj = setting
        .as_object_mut()
        .ok_or_else(|| "invalid refresh setting".to_string())?;
    let list = obj.entry("refreshTokens").or_insert_with(|| json!([]));
    if !list.is_array() {
        *list = json!([]);
    }
    let now = chrono::Utc::now();
    let entry = json!({
        "tokenId": token_id,
        "expiresAt": rfc3339_nanos(expires),
        "createdAt": rfc3339_nanos(now),
        "clientInfo": {"ipAddress": ip},
    });
    list.as_array_mut().expect("array").push(entry);
    put_user_setting(conn, user_id, "REFRESH_TOKENS", &setting)
}

pub fn remove_refresh_token(conn: &Connection, user_id: i64, token_id: &str) -> Result<(), String> {
    let mut setting = user_setting_json(conn, user_id, "REFRESH_TOKENS");
    if let Some(list) = setting
        .get_mut("refreshTokens")
        .and_then(Value::as_array_mut)
    {
        list.retain(|entry| entry.get("tokenId").and_then(Value::as_str) != Some(token_id));
    }
    put_user_setting(conn, user_id, "REFRESH_TOKENS", &setting)
}

fn has_refresh_token(conn: &Connection, user_id: i64, token_id: &str) -> bool {
    let setting = user_setting_json(conn, user_id, "REFRESH_TOKENS");
    setting
        .get("refreshTokens")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .any(|e| e.get("tokenId").and_then(Value::as_str) == Some(token_id))
        })
        .unwrap_or(false)
}

pub fn authenticate_access_token(conn: &Connection, secret: &str, token: &str) -> Option<User> {
    if token.starts_with(PAT_PREFIX) {
        let token_hash = hex(&Sha256::digest(token.as_bytes()));
        let mut stmt = conn
            .prepare("SELECT user_id, value FROM user_setting WHERE key = 'PERSONAL_ACCESS_TOKENS'")
            .ok()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .ok()?;
        for row in rows.flatten() {
            let (uid, raw) = row;
            let val: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
            if let Some(tokens) = val.get("tokens").and_then(Value::as_array) {
                for pat in tokens {
                    if pat.get("tokenHash").and_then(Value::as_str) == Some(token_hash.as_str()) {
                        let user = db::get_user_by_id(conn, uid)?;
                        if user.row_status == "NORMAL" {
                            return Some(user);
                        }
                    }
                }
            }
        }
        return None;
    }
    let claims = verify_jwt(token, secret)?;
    if claims.value.get("type").and_then(Value::as_str) != Some("access") {
        return None;
    }
    if !audience_contains(&claims.value, "user.access-token") {
        return None;
    }
    let user_id: i64 = claims.value.get("sub")?.as_str()?.parse().ok()?;
    let user = db::get_user_by_id(conn, user_id)?;
    if user.row_status != "NORMAL" {
        return None;
    }
    let auth_hash = claims.value.get("auth_hash").and_then(Value::as_str)?;
    if auth_hash != access_token_auth_hash(secret, user.id, &user.password_hash) {
        return None;
    }
    Some(user)
}

pub fn authenticate_refresh_token(
    conn: &Connection,
    secret: &str,
    token: &str,
) -> Option<(User, String)> {
    let claims = verify_jwt(token, secret)?;
    if claims.value.get("type").and_then(Value::as_str) != Some("refresh") {
        return None;
    }
    if !audience_contains(&claims.value, "user.refresh-token") {
        return None;
    }
    let user_id: i64 = claims.value.get("sub")?.as_str()?.parse().ok()?;
    let token_id = claims.value.get("tid")?.as_str()?.to_string();
    if !has_refresh_token(conn, user_id, &token_id) {
        return None;
    }
    let user = db::get_user_by_id(conn, user_id)?;
    if user.row_status != "NORMAL" {
        return None;
    }
    Some((user, token_id))
}

pub fn extract_refresh_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("memos_refresh=") {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub fn refresh_cookie_header(token: &str, expires: chrono::DateTime<chrono::Utc>) -> String {
    format!(
        "memos_refresh={token}; Path=/; HttpOnly; Expires={}; SameSite=Lax",
        expires.format("%a, %d %b %Y %H:%M:%S GMT")
    )
}

pub fn clear_cookie_header() -> String {
    "memos_refresh=; Path=/; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax"
        .to_string()
}

pub fn hash_pat(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}
