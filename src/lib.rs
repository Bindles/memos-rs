pub mod api;
pub mod auth;
pub mod cli;
pub mod db;
pub mod filter;
pub mod markdown;
pub mod mcp;
pub mod memos_api;

use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const VERSION: &str = "26.11.3";
pub const COMMIT: &str = "v26.11.3";

#[derive(Clone, Debug)]
pub struct Config {
    pub demo: bool,
    pub addr: String,
    pub port: u16,
    pub unix_sock: String,
    pub data: String,
    pub driver: String,
    pub dsn: String,
    pub instance_url: String,
    pub log_level: String,
    pub rate_limit: bool,
    pub config_dir: String,
    pub config_apply: String,
    pub trusted_proxies: Vec<String>,
    pub allow_private_webhooks: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            demo: false,
            addr: String::new(),
            port: 8081,
            unix_sock: String::new(),
            data: String::new(),
            driver: "sqlite".to_string(),
            dsn: String::new(),
            instance_url: String::new(),
            log_level: "info".to_string(),
            rate_limit: true,
            config_dir: "/etc/memos/config".to_string(),
            config_apply: "startup".to_string(),
            trusted_proxies: vec!["private".to_string()],
            allow_private_webhooks: false,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub conn: Arc<Mutex<Connection>>,
    pub config: Config,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub secret: String,
}

impl AppState {
    pub fn from_config(config: Config) -> Result<Self, String> {
        if config.driver != "sqlite" {
            return Err(format!(
                "failed to create database driver: database driver {:?} is not supported by memos-rs (sqlite only)",
                config.driver
            ));
        }
        let data = config.data.clone();
        let data_path = if data.is_empty() {
            default_data_dir()
        } else {
            let p = PathBuf::from(&data);
            if p.is_absolute() {
                p
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("failed to resolve data directory: {e}"))?
                    .join(p)
            }
        };
        std::fs::create_dir_all(&data_path)
            .map_err(|e| format!("unable to access data folder {}: {e}", data_path.display()))?;
        let db_path = if !config.dsn.is_empty() {
            PathBuf::from(&config.dsn)
        } else {
            data_path.join(if config.demo {
                "memos_demo.db"
            } else {
                "memos_prod.db"
            })
        };
        let conn = db::open_db(&db_path)?;
        db::init_database(&conn, &config.instance_url)?;
        let secret = db::secret_key(&conn);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            config,
            data_dir: data_path,
            db_path,
            secret,
        })
    }

    pub fn data_dir_display(&self) -> String {
        self.data_dir.to_string_lossy().replace('\\', "/")
    }
}

pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(program_data) = std::env::var("ProgramData") {
            return PathBuf::from(program_data).join("memos");
        }
        return PathBuf::from(".").join("memos");
    }
    let var_opt = PathBuf::from("/var/opt/memos");
    if var_opt.is_dir() {
        let test = var_opt.join(".write-test");
        if std::fs::write(&test, b"test").is_ok() {
            let _ = std::fs::remove_file(&test);
            return var_opt;
        }
    }
    PathBuf::from(".")
}

pub fn print_server_info(state: &AppState) {
    println!("Memos {VERSION} started successfully!");
    if state.config.demo {
        eprintln!("Demo mode is enabled");
    }
    println!("Data directory: {}", state.data_dir.display());
    println!("Database driver: {}", state.config.driver);
    if state.config.unix_sock.is_empty() {
        if state.config.addr.is_empty() {
            println!("Server running on port {}", state.config.port);
            println!(
                "Access your memos at: http://localhost:{}",
                state.config.port
            );
        } else {
            println!(
                "Server running on {}:{}",
                state.config.addr, state.config.port
            );
            println!(
                "Access your memos at: http://{}:{}",
                state.config.addr, state.config.port
            );
        }
    } else {
        println!("Server running on unix socket: {}", state.config.unix_sock);
    }
    let public = {
        let conn = state.conn.lock().unwrap();
        db::is_public_instance(&conn)
    };
    println!("Access mode: {}", if public { "public" } else { "private" });
}
