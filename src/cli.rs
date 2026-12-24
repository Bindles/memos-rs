use crate::{api, db, print_server_info, AppState, Config, VERSION};
use std::net::SocketAddr;
use std::path::PathBuf;

const HELP: &str = include_str!("../assets/help.txt");
const CONFIG_HELP: &str = include_str!("../assets/config-help.txt");

fn app_error(message: &str) -> i32 {
    eprintln!(
        "{} ERROR memos failed error={:?}",
        chrono::Local::now().format("%Y/%m/%d %H:%M:%S"),
        message
    );
    1
}

fn slog_line(level: &str, msg: &str, extra: &str) {
    let now = chrono::Local::now();
    let base = format!(
        "time={} level={} msg={:?}",
        now.to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
        level,
        msg
    );
    if extra.is_empty() {
        eprintln!("{base}");
    } else {
        eprintln!("{base} {extra}");
    }
}

fn config_error(message: &str) -> i32 {
    slog_line("ERROR", "memos failed", &format!("error={message:?}"));
    1
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

fn env_string(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_config() -> Config {
    let mut c = Config::default();
    if env_bool("MEMOS_DEMO", false) {
        c.demo = true;
    }
    c.addr = env_string("MEMOS_ADDR", &c.addr);
    if let Ok(p) = std::env::var("MEMOS_PORT") {
        if let Ok(n) = p.parse::<u16>() {
            c.port = n;
        }
    }
    c.unix_sock = env_string("MEMOS_UNIX_SOCK", &c.unix_sock);
    c.data = env_string("MEMOS_DATA", &c.data);
    c.driver = env_string("MEMOS_DRIVER", &c.driver);
    c.dsn = env_string("MEMOS_DSN", &c.dsn);
    c.instance_url = env_string("MEMOS_INSTANCE_URL", &c.instance_url);
    c.log_level = env_string("MEMOS_LOG_LEVEL", &c.log_level);
    c.rate_limit = env_bool("MEMOS_RATE_LIMIT", c.rate_limit);
    c.config_dir = env_string("MEMOS_CONFIG_DIR", &c.config_dir);
    c.config_apply = env_string("MEMOS_CONFIG_APPLY", &c.config_apply);
    if let Ok(v) = std::env::var("MEMOS_TRUSTED_PROXIES") {
        c.trusted_proxies = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    c.allow_private_webhooks = env_bool("MEMOS_WEBHOOK_PRIVATE_NETWORK_ALLOWLIST", false);
    c
}

fn set_config_flag(cfg: &mut Config, flag: &str, value: Option<String>) -> Result<bool, String> {
    let need = |v: Option<String>| v.ok_or_else(|| format!("flag needs an argument: {flag}"));
    match flag {
        "--addr" => cfg.addr = need(value)?,
        "--config-apply" => cfg.config_apply = need(value)?,
        "--config-dir" => cfg.config_dir = need(value)?,
        "--data" => cfg.data = need(value)?,
        "--driver" => cfg.driver = need(value)?,
        "--dsn" => cfg.dsn = need(value)?,
        "--instance-url" => cfg.instance_url = need(value)?,
        "--log-level" => cfg.log_level = need(value)?,
        "--trusted-proxies" => {
            cfg.trusted_proxies = need(value)?
                .split(',')
                .map(|s| s.trim().to_string())
                .collect()
        }
        "--unix-sock" => cfg.unix_sock = need(value)?,
        "--webhook-private-network-allowlist" => {
            cfg.allow_private_webhooks = !need(value)?.is_empty();
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_bool_value(flag: &str, value: Option<String>) -> Result<bool, String> {
    match value {
        None => Ok(true),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "t" | "yes" => Ok(true),
            "0" | "false" | "f" | "no" => Ok(false),
            _ => Err(format!("invalid argument {v:?} for \"{flag}\" flag: strconv.ParseBool: parsing {v:?}: invalid syntax")),
        },
    }
}

/// Parse root flags for the server and for config subcommands.
fn parse_root_flags(
    args: &[String],
    cfg: &mut Config,
) -> Result<(bool, Option<String>, Vec<String>), String> {
    let mut help = false;
    let mut version = false;
    let mut positional = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if arg == "-h" || arg == "--help" {
            help = true;
            i += 1;
            continue;
        }
        if arg == "-V" || arg == "--version" {
            version = true;
            i += 1;
            continue;
        }
        if arg == "--demo" {
            cfg.demo = true;
            i += 1;
            continue;
        }
        if arg == "--rate-limit" {
            cfg.rate_limit = true;
            i += 1;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--demo=") {
            cfg.demo = parse_bool_value("--demo", Some(rest.to_string()))?;
            i += 1;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--rate-limit=") {
            cfg.rate_limit = parse_bool_value("--rate-limit", Some(rest.to_string()))?;
            i += 1;
            continue;
        }
        if arg == "--port" || arg.starts_with("--port=") {
            let val = if let Some(rest) = arg.strip_prefix("--port=") {
                rest.to_string()
            } else {
                i += 1;
                args.get(i)
                    .cloned()
                    .ok_or_else(|| "flag needs an argument: --port".to_string())?
            };
            let port: i64 = val
                .parse()
                .map_err(|_| format!("invalid argument {val:?} for \"--port\" flag: strconv.ParseInt: parsing {val:?}: invalid syntax"))?;
            if !(0..=65535).contains(&port) {
                return Err(format!(
                    "invalid argument {val:?} for \"--port\" flag: value out of range"
                ));
            }
            cfg.port = port as u16;
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) => (f.to_string(), Some(v.to_string())),
                None => (arg.clone(), None),
            };
            let value = if inline.is_some() {
                i += 1;
                None
            } else if flag == "--addr"
                || flag == "--config-apply"
                || flag == "--config-dir"
                || flag == "--data"
                || flag == "--driver"
                || flag == "--dsn"
                || flag == "--instance-url"
                || flag == "--log-level"
                || flag == "--trusted-proxies"
                || flag == "--unix-sock"
                || flag == "--webhook-private-network-allowlist"
            {
                let v = args
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| format!("flag needs an argument: {flag}"))?;
                i += 1;
                Some(v)
            } else {
                i += 1;
                None
            };
            let chosen = inline.or(value);
            if !set_config_flag(cfg, &flag, chosen)? {
                return Err(format!("unknown flag: {flag}"));
            }
            i += 1;
            continue;
        }
        positional.push(arg.clone());
        i += 1;
    }
    Ok((
        help,
        if version {
            Some(VERSION.to_string())
        } else {
            None
        },
        positional,
    ))
}

fn validate_help() -> &'static str {
    "Check the configuration files without a database\n\nUsage:\n  memos config validate [flags]\n\nFlags:\n  -h, --help   help for validate\n\nGlobal Flags:\n      --config-dir string   directory of declarative configuration files (default \"/etc/memos/config\")\n      --data string         data directory of the instance\n      --driver string       database driver of the instance (sqlite, mysql, postgres) (default \"sqlite\")\n      --dsn string          database source name of the instance\n"
}

fn generic_config_subcommand_help(sub: &str) -> Option<&'static str> {
    let (desc, extra) = match sub {
        "plan" => (
            "Show what applying the configuration files would change, without writing",
            "",
        ),
        "apply" => (
            "Apply the configuration files to the instance in one transaction",
            "",
        ),
        "state" => (
            "Show the state record: the managed resources and the last apply",
            "      --json   print the state record as JSON\n",
        ),
        _ => return None,
    };
    let text: &'static str = match sub {
        "plan" => "Show what applying the configuration files would change, without writing\n\nUsage:\n  memos config plan [flags]\n\nFlags:\n  -h, --help   help for plan\n\nGlobal Flags:\n      --config-dir string   directory of declarative configuration files (default \"/etc/memos/config\")\n      --data string         data directory of the instance\n      --driver string       database driver of the instance (sqlite, mysql, postgres) (default \"sqlite\")\n      --dsn string          database source name of the instance\n",
        "apply" => "Apply the configuration files to the instance in one transaction\n\nUsage:\n  memos config apply [flags]\n\nFlags:\n  -h, --help   help for apply\n\nGlobal Flags:\n      --config-dir string   directory of declarative configuration files (default \"/etc/memos/config\")\n      --data string         data directory of the instance\n      --driver string       database driver of the instance (sqlite, mysql, postgres) (default \"sqlite\")\n      --dsn string          database source name of the instance\n",
        "state" => "Show the state record: the managed resources and the last apply\n\nUsage:\n  memos config state [flags]\n\nFlags:\n  -h, --help   help for state\n      --json   print the state record as JSON\n\nGlobal Flags:\n      --config-dir string   directory of declarative configuration files (default \"/etc/memos/config\")\n      --data string         data directory of the instance\n      --driver string       database driver of the instance (sqlite, mysql, postgres) (default \"sqlite\")\n      --dsn string          database source name of the instance\n",
        _ => {
            let _ = (desc, extra);
            return None;
        }
    };
    Some(text)
}

fn config_dir_files(dir: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    if matches!(ext.to_ascii_lowercase().as_str(), "yaml" | "yml" | "json") {
                        out.push(p);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

fn config_db_path(cfg: &Config) -> Result<PathBuf, String> {
    let data = if cfg.data.is_empty() {
        crate::default_data_dir()
    } else {
        PathBuf::from(&cfg.data)
    };
    let data_abs = if data.is_absolute() {
        data
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve data directory: {e}"))?
            .join(data)
    };
    if !cfg.dsn.is_empty() {
        return Ok(PathBuf::from(&cfg.dsn));
    }
    Ok(data_abs.join(if cfg.demo {
        "memos_demo.db"
    } else {
        "memos_prod.db"
    }))
}

fn run_config(args: &[String]) -> i32 {
    // Find the subcommand first (skip flags and their values).
    let mut sub: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut want_help = false;
    let mut json_flag = false;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            want_help = true;
            i += 1;
            continue;
        }
        if a == "--json" {
            json_flag = true;
            i += 1;
            continue;
        }
        if a.starts_with("--config-dir")
            || a.starts_with("--data")
            || a.starts_with("--driver")
            || a.starts_with("--dsn")
        {
            rest.push(a.clone());
            if !a.contains('=') {
                if let Some(v) = args.get(i + 1) {
                    rest.push(v.clone());
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            rest.push(a.clone());
            i += 1;
            continue;
        }
        if sub.is_none() {
            sub = Some(a.clone());
        } else {
            rest.push(a.clone());
        }
        i += 1;
    }
    if sub.is_none() {
        let mut cfg = env_config();
        match parse_root_flags(&rest, &mut cfg) {
            Ok(_) => print!("{CONFIG_HELP}"),
            Err(e) => return app_error(&e),
        }
        return 0;
    }
    let sub = sub.unwrap();
    if want_help {
        if sub == "validate" {
            print!("{}", validate_help());
            return 0;
        }
        if let Some(h) = generic_config_subcommand_help(&sub) {
            print!("{h}");
            return 0;
        }
    }
    if !matches!(sub.as_str(), "validate" | "plan" | "apply" | "state") {
        return app_error(&format!("unknown command \"{sub}\" for \"memos config\""));
    }
    let mut cfg = env_config();
    // Config subcommands accept only config flags; --json is for state.
    let mut cleaned: Vec<String> = Vec::new();
    let mut k = 0usize;
    while k < rest.len() {
        if rest[k] == "--json" {
            k += 1;
            continue;
        }
        cleaned.push(rest[k].clone());
        k += 1;
    }
    match parse_root_flags(&cleaned, &mut cfg) {
        Ok((_, _, positional)) => {
            if !positional.is_empty() {
                return app_error(&format!(
                    "unknown command \"{}\" for \"memos config {sub}\"",
                    positional[0]
                ));
            }
        }
        Err(e) => return app_error(&e),
    }
    let config_dir = cfg.config_dir.clone();
    match sub.as_str() {
        "validate" => {
            if !std::path::Path::new(&config_dir).exists() {
                println!("Configuration directory {config_dir} does not exist; there is nothing to validate.");
                return 0;
            }
            let files = config_dir_files(&config_dir);
            if files.is_empty() {
                println!("Configuration in {config_dir} is valid: 0 identity providers, 0 instance settings, 0 users, 0 linked identities.");
                0
            } else {
                config_error(&format!(
                    "configuration file loading is not supported by memos-rs (found {} file(s) in {config_dir})",
                    files.len()
                ))
            }
        }
        "plan" | "apply" | "state" => {
            let given_data = if cfg.data.is_empty() {
                crate::default_data_dir()
            } else {
                PathBuf::from(&cfg.data)
            };
            if !given_data.exists() {
                // Match the error text from Go's os.Stat on each platform.
                let message = {
                    #[cfg(windows)]
                    {
                        format!(
                            "failed to open the data directory: GetFileAttributesEx {}: The system cannot find the file specified.",
                            given_data.display()
                        )
                    }
                    #[cfg(not(windows))]
                    {
                        format!(
                            "failed to open the data directory: stat {}: no such file or directory",
                            given_data.display()
                        )
                    }
                };
                return config_error(&message);
            }
            let db_path = match config_db_path(&cfg) {
                Ok(p) => p,
                Err(e) => return config_error(&e),
            };
            if sub == "apply" && !db_path.exists() {
                slog_line(
                    "INFO",
                    "initializing new database with latest schema",
                    "file=migration/sqlite/LATEST.sql",
                );
                match db::open_db(&db_path).and_then(|c| {
                    db::init_database(&c, &cfg.instance_url)?;
                    Ok(())
                }) {
                    Ok(()) => slog_line(
                        "INFO",
                        "database initialized successfully",
                        &format!("schemaVersion={}", db::SCHEMA_VERSION),
                    ),
                    Err(e) => return config_error(&e),
                }
            }
            if !db_path.exists() {
                return config_error(&format!(
                    "no SQLite database at {}; pass the instance's --data or --dsn",
                    db_path.display()
                ));
            }
            if !config_dir_files(&config_dir).is_empty() {
                return config_error(
                    "declarative configuration files are not supported by memos-rs",
                );
            }
            if sub == "state" {
                let conn = match db::open_db(&db_path) {
                    Ok(c) => c,
                    Err(e) => return config_error(&e),
                };
                let managed = db::get_setting(&conn, "CONFIGURATION_STATE")
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
                match managed {
                    Some(v) if json_flag => println!("{}", serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string())),
                    Some(_) => println!("Configuration state is recorded, but memos-rs does not manage declarative resources."),
                    None if json_flag => println!("{{\"managedResources\":[]}}"),
                    None => println!("No configuration has been applied; nothing is managed."),
                }
            } else {
                println!("No changes. The instance matches the configuration.");
            }
            0
        }
        _ => 0,
    }
}

fn run_server(cfg: &Config) -> i32 {
    if !cfg.unix_sock.is_empty() {
        return app_error("unix sockets are not supported on this build of memos-rs");
    }
    let state = match AppState::from_config(cfg.clone()) {
        Ok(s) => s,
        Err(e) => return app_error(&e),
    };
    let addr = if cfg.addr.is_empty() {
        format!("127.0.0.1:{}", cfg.port)
    } else {
        format!("{}:{}", cfg.addr, cfg.port)
    };
    let parsed: Result<SocketAddr, _> = addr.parse();
    let listener = match parsed {
        Ok(sock) => match std::net::TcpListener::bind(sock) {
            Ok(l) => l,
            Err(e) => {
                return app_error(&format!(
                    "failed to start server: listen tcp {addr}: bind: {e}"
                ))
            }
        },
        Err(_) => {
            // Allow hostnames such as "localhost".
            match addr.to_socket_addrs() {
                Ok(mut addrs) => {
                    let Some(first) = addrs.next() else {
                        return app_error(&format!(
                            "failed to start server: listen tcp: lookup {addr}: no such host"
                        ));
                    };
                    match std::net::TcpListener::bind(first) {
                        Ok(l) => l,
                        Err(e) => {
                            return app_error(&format!(
                                "failed to start server: listen tcp {addr}: bind: {e}"
                            ))
                        }
                    }
                }
                Err(_) => {
                    return app_error(&format!(
                        "failed to start server: listen tcp: lookup {addr}: no such host"
                    ))
                }
            }
        }
    };
    let _ = listener.set_nonblocking(true);
    print_server_info(&state);
    let app = api::router(state);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return app_error(&format!("failed to start runtime: {e}")),
    };
    let result = rt.block_on(async move {
        let listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => return Err(format!("failed to start server: {e}")),
        };
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| format!("server error: {e}"))
    });
    match result {
        Ok(()) => 0,
        Err(e) => app_error(&e),
    }
}

fn print_completion(shell: &str) -> i32 {
    match shell {
        "bash" | "zsh" | "fish" | "powershell" => {
            println!("# {shell} completion for memos (memos-rs)");
            println!("# Completion scripts are minimal in memos-rs; use `memos --help` for the command list.");
            0
        }
        _ => app_error(&format!("unsupported shell type {shell:?}")),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut cfg = env_config();
    let mut i = 0usize;
    // Locate the first positional word while applying root flags.
    let mut root_args: Vec<String> = Vec::new();
    let mut command: Option<String> = None;
    let mut command_args: Vec<String> = Vec::new();
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            break;
        }
        if a.starts_with('-') {
            root_args.push(a.clone());
            let needs_value = matches!(
                a.as_str(),
                "--addr"
                    | "--config-apply"
                    | "--config-dir"
                    | "--data"
                    | "--driver"
                    | "--dsn"
                    | "--instance-url"
                    | "--log-level"
                    | "--port"
                    | "--trusted-proxies"
                    | "--unix-sock"
                    | "--webhook-private-network-allowlist"
            );
            if needs_value {
                if let Some(v) = args.get(i + 1) {
                    root_args.push(v.clone());
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        command = Some(a.clone());
        command_args = args[i + 1..].to_vec();
        break;
    }
    let (help, version, positional) = match parse_root_flags(&root_args, &mut cfg) {
        Ok(v) => v,
        Err(e) => return app_error(&e),
    };
    if let Some(v) = version {
        println!("{v}");
        return 0;
    }
    if let Some(cmd) = command {
        match cmd.as_str() {
            "help" => {
                let topic: Vec<&str> = command_args
                    .iter()
                    .filter(|s| !s.starts_with('-'))
                    .map(String::as_str)
                    .collect();
                match topic.as_slice() {
                    [] => print!("{HELP}"),
                    ["version"] => print!("Print the current Memos version\n\nUsage:\n  memos version [flags]\n\nFlags:\n  -h, --help   help for version\n"),
                    ["config"] => print!("{CONFIG_HELP}"),
                    ["config", "validate"] => print!("{}", validate_help()),
                    ["config", sub @ ("plan" | "apply" | "state")] => {
                        if let Some(h) = generic_config_subcommand_help(sub) {
                            print!("{h}");
                        } else {
                            print!("{HELP}");
                        }
                    }
                    ["completion"] => print!("Generate the autocompletion script for the specified shell\n\nUsage:\n  memos completion [command]\n"),
                    _ => print!("{HELP}"),
                }
                return 0;
            }
            "version" => {
                if help || command_args.iter().any(|a| a == "-h" || a == "--help") {
                    print!("Print the current Memos version\n\nUsage:\n  memos version [flags]\n\nFlags:\n  -h, --help   help for version\n");
                } else if let Some(bad) = command_args.iter().find(|a| a.starts_with('-')) {
                    return app_error(&format!("unknown flag: {bad}"));
                } else {
                    println!("{VERSION}");
                }
                return 0;
            }
            "config" => return run_config(&command_args),
            "completion" => {
                if command_args.iter().any(|a| a == "-h" || a == "--help")
                    || command_args.is_empty()
                {
                    print!("Generate the autocompletion script for the specified shell\n\nUsage:\n  memos completion [command]\n\nAvailable Commands:\n  bash        Generate the autocompletion script for bash\n  fish        Generate the autocompletion script for fish\n  powershell  Generate the autocompletion script for powershell\n  zsh         Generate the autocompletion script for zsh\n");
                    return 0;
                }
                let shell = command_args
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .cloned()
                    .unwrap_or_default();
                return print_completion(&shell);
            }
            other => return app_error(&format!("unknown command \"{other}\" for \"memos\"")),
        }
    }
    if help || positional.iter().any(|p| p == "help") {
        print!("{HELP}");
        return 0;
    }
    if let Some(extra) = positional.first() {
        return app_error(&format!("unknown command \"{extra}\" for \"memos\""));
    }
    run_server(&cfg)
}

use std::net::ToSocketAddrs;
