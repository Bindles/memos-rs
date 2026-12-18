use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::path::Path;

pub const SCHEMA_SQL: &str = include_str!("../assets/schema.sql");
pub const SCHEMA_VERSION: &str = "26.11.1";

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub created_ts: i64,
    pub updated_ts: i64,
    pub row_status: String,
    pub username: String,
    pub role: String,
    pub email: Option<String>,
    pub nickname: String,
    pub password_hash: String,
    pub avatar_url: String,
    pub description: String,
}

#[derive(Clone, Debug)]
pub struct MemoRow {
    pub id: i64,
    pub uid: String,
    pub creator_id: i64,
    pub created_ts: i64,
    pub updated_ts: i64,
    pub row_status: String,
    pub content: String,
    pub visibility: String,
    pub pinned: bool,
    pub payload: Value,
    pub space_id: Option<i64>,
    pub parent_uid: Option<String>,
    pub creator_username: String,
}

#[derive(Clone, Debug)]
pub struct AttachmentRow {
    pub id: i64,
    pub uid: String,
    pub creator_id: i64,
    pub created_ts: i64,
    pub updated_ts: i64,
    pub filename: String,
    pub blob: Option<Vec<u8>>,
    pub mime_type: String,
    pub size: i64,
    pub memo_id: Option<i64>,
    pub storage_type: String,
    pub reference: String,
    pub payload: Value,
}

#[derive(Clone, Debug)]
pub struct SpaceRow {
    pub id: i64,
    pub uid: String,
    pub title: String,
    pub description: String,
    pub payload: Value,
}

pub fn open_db(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create data directory: {e}"))?;
    }
    let conn = Connection::open(path).map_err(|e| format!("failed to open database: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| format!("failed to set busy timeout: {e}"))?;
    Ok(conn)
}

pub fn init_database(conn: &Connection, instance_url: &str) -> Result<(), String> {
    let initialized: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'memo'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("failed to inspect database: {e}"))?;
    if initialized == 0 {
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("failed to initialize schema: {e}"))?;
    }
    if get_setting(conn, "BASIC").is_none() {
        let secret = uuid::Uuid::new_v4().to_string();
        let value = serde_json::json!({
            "secretKey": secret,
            "schemaVersion": SCHEMA_VERSION,
            "payloadVersion": 3
        });
        put_setting(conn, "BASIC", &value.to_string())?;
    }
    if get_setting(conn, "ACCESS").is_none() {
        let mode = if instance_url.trim().is_empty() {
            "INSTANCE_ACCESS_MODE_PRIVATE"
        } else {
            "INSTANCE_ACCESS_MODE_PUBLIC"
        };
        put_setting(
            conn,
            "ACCESS",
            &serde_json::json!({"accessMode": mode}).to_string(),
        )?;
    }
    Ok(())
}

pub fn get_setting(conn: &Connection, name: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM system_setting WHERE name = ?1",
        params![name],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn put_setting(conn: &Connection, name: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO system_setting (name, value) VALUES (?1, ?2)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        params![name, value],
    )
    .map_err(|e| format!("failed to store setting {name}: {e}"))?;
    Ok(())
}

pub fn secret_key(conn: &Connection) -> String {
    get_setting(conn, "BASIC")
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .and_then(|v| {
            v.get("secretKey")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "usememos".to_string())
}

pub fn is_public_instance(conn: &Connection) -> bool {
    get_setting(conn, "ACCESS")
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .and_then(|v| {
            v.get("accessMode")
                .and_then(Value::as_str)
                .map(|m| m == "INSTANCE_ACCESS_MODE_PUBLIC")
        })
        .unwrap_or(false)
}

pub fn get_user_by_id(conn: &Connection, id: i64) -> Option<User> {
    conn.query_row(
        "SELECT id, created_ts, updated_ts, row_status, username, role, email, nickname,
                password_hash, avatar_url, description
         FROM user WHERE id = ?1",
        params![id],
        row_to_user,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Option<User> {
    conn.query_row(
        "SELECT id, created_ts, updated_ts, row_status, username, role, email, nickname,
                password_hash, avatar_url, description
         FROM user WHERE username = ?1",
        params![username],
        row_to_user,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn list_users(conn: &Connection) -> Vec<User> {
    let mut stmt = match conn.prepare(
        "SELECT id, created_ts, updated_ts, row_status, username, role, email, nickname,
                password_hash, avatar_url, description
         FROM user ORDER BY id",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], row_to_user)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

pub fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        created_ts: row.get(1)?,
        updated_ts: row.get(2)?,
        row_status: row.get(3)?,
        username: row.get(4)?,
        role: row.get(5)?,
        email: row.get(6)?,
        nickname: row.get(7)?,
        password_hash: row.get(8)?,
        avatar_url: row.get(9)?,
        description: row.get(10)?,
    })
}

pub const MEMO_SELECT: &str =
    "SELECT memo.id, memo.uid, memo.creator_id, memo.created_ts, memo.updated_ts,
        memo.row_status, memo.content, memo.visibility, memo.pinned, memo.payload, memo.space_id,
        (SELECT parent_memo.uid FROM memo_relation AS parent_relation
          JOIN memo AS parent_memo ON parent_memo.id = parent_relation.related_memo_id
          WHERE parent_relation.memo_id = memo.id AND parent_relation.type = 'COMMENT'
          ORDER BY parent_memo.id LIMIT 1) AS parent_uid,
        COALESCE(user.username, '') AS creator_username
 FROM memo LEFT JOIN user ON user.id = memo.creator_id";

pub fn row_to_memo(row: &rusqlite::Row<'_>) -> rusqlite::Result<MemoRow> {
    let payload_text: String = row.get(9)?;
    let payload =
        serde_json::from_str(&payload_text).unwrap_or_else(|_| Value::Object(Default::default()));
    let pinned_int: i64 = row.get(8)?;
    Ok(MemoRow {
        id: row.get(0)?,
        uid: row.get(1)?,
        creator_id: row.get(2)?,
        created_ts: row.get(3)?,
        updated_ts: row.get(4)?,
        row_status: row.get(5)?,
        content: row.get(6)?,
        visibility: row.get(7)?,
        pinned: pinned_int != 0,
        payload,
        space_id: row.get(10)?,
        parent_uid: row.get(11)?,
        creator_username: row.get(12)?,
    })
}

pub fn get_memo_by_uid(conn: &Connection, uid: &str) -> Option<MemoRow> {
    conn.query_row(
        &format!("{MEMO_SELECT} WHERE memo.uid = ?1"),
        params![uid],
        row_to_memo,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn get_memo_by_id(conn: &Connection, id: i64) -> Option<MemoRow> {
    conn.query_row(
        &format!("{MEMO_SELECT} WHERE memo.id = ?1"),
        params![id],
        row_to_memo,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn all_memos(conn: &Connection) -> Vec<MemoRow> {
    let mut stmt = match conn.prepare(MEMO_SELECT) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], row_to_memo)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

pub fn attachment_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AttachmentRow> {
    let payload_text: String = row.get(11)?;
    Ok(AttachmentRow {
        id: row.get(0)?,
        uid: row.get(1)?,
        creator_id: row.get(2)?,
        created_ts: row.get(3)?,
        updated_ts: row.get(4)?,
        filename: row.get(5)?,
        blob: row.get(6)?,
        mime_type: row.get(7)?,
        size: row.get(8)?,
        memo_id: row.get(9)?,
        storage_type: row.get(10)?,
        reference: row.get(12)?,
        payload: serde_json::from_str(&payload_text)
            .unwrap_or_else(|_| Value::Object(Default::default())),
    })
}

pub const ATTACHMENT_SELECT: &str =
    "SELECT id, uid, creator_id, created_ts, updated_ts, filename, blob,
        type, size, memo_id, storage_type, payload, reference FROM attachment";

pub fn get_attachment_by_uid(conn: &Connection, uid: &str) -> Option<AttachmentRow> {
    conn.query_row(
        &format!("{ATTACHMENT_SELECT} WHERE uid = ?1"),
        params![uid],
        attachment_from_row,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn list_attachments(conn: &Connection) -> Vec<AttachmentRow> {
    let mut stmt = match conn.prepare(&format!("{ATTACHMENT_SELECT} ORDER BY id")) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], attachment_from_row)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

pub fn space_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SpaceRow> {
    let payload_text: String = row.get(4)?;
    Ok(SpaceRow {
        id: row.get(0)?,
        uid: row.get(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        payload: serde_json::from_str(&payload_text)
            .unwrap_or_else(|_| Value::Object(Default::default())),
    })
}

pub fn get_space_by_uid(conn: &Connection, uid: &str) -> Option<SpaceRow> {
    conn.query_row(
        "SELECT id, uid, title, description, payload FROM space WHERE uid = ?1",
        params![uid],
        space_from_row,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn get_space_by_id(conn: &Connection, id: i64) -> Option<SpaceRow> {
    conn.query_row(
        "SELECT id, uid, title, description, payload FROM space WHERE id = ?1",
        params![id],
        space_from_row,
    )
    .optional()
    .ok()
    .flatten()
}

pub fn list_spaces(conn: &Connection) -> Vec<SpaceRow> {
    let mut stmt =
        match conn.prepare("SELECT id, uid, title, description, payload FROM space ORDER BY id") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
    stmt.query_map([], space_from_row)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}
