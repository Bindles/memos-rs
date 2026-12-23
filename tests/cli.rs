use std::process::Command;

const HELP: &str = include_str!("../assets/help.txt");
const CONFIG_HELP: &str = include_str!("../assets/config-help.txt");

fn memos() -> Command {
    Command::new(env!("CARGO_BIN_EXE_memos"))
}

#[test]
fn version_flags_print_upstream_version() {
    for args in [["--version"], ["-V"], ["version"]] {
        let out = memos().args(args).output().expect("run memos");
        assert!(out.status.success(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "26.11.3\n",
            "{args:?}"
        );
        assert!(out.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn help_matches_oracle_assets() {
    for args in [["--help"], ["-h"], ["help"]] {
        let out = memos().args(args).output().expect("run memos");
        assert!(out.status.success(), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), HELP, "{args:?}");
    }
    for args in [&["config", "--help"][..], &["config"][..]] {
        let out = memos().args(args).output().expect("run memos");
        assert!(out.status.success(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            CONFIG_HELP,
            "{args:?}"
        );
    }
}

#[test]
fn unknown_flag_and_command_fail_with_log_line() {
    let out = memos().arg("--nope").output().expect("run memos");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ERROR memos failed error=\"unknown flag: --nope\""),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());

    let out = memos().arg("bogus").output().expect("run memos");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "ERROR memos failed error=\"unknown command \\\"bogus\\\" for \\\"memos\\\"\""
        ),
        "{stderr}"
    );
}

#[test]
fn config_validate_handles_missing_and_empty_dirs() {
    let base = std::env::temp_dir().join(format!("memos-rs-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let empty = base.join("empty");
    let missing = base.join("missing");
    std::fs::create_dir_all(&empty).expect("create empty dir");

    let out = memos()
        .args(["config", "validate", "--config-dir"])
        .arg(&missing)
        .output()
        .expect("run memos");
    assert!(out.status.success());
    let expected = format!(
        "Configuration directory {} does not exist; there is nothing to validate.\n",
        missing.display()
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);

    let out = memos()
        .args(["config", "validate", "--config-dir"])
        .arg(&empty)
        .output()
        .expect("run memos");
    assert!(out.status.success());
    let expected = format!(
        "Configuration in {} is valid: 0 identity providers, 0 instance settings, 0 users, 0 linked identities.\n",
        empty.display()
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn config_state_reports_missing_data_dir_with_platform_error() {
    let missing =
        std::env::temp_dir().join(format!("memos-rs-missing-data-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&missing);

    let out = memos()
        .args(["config", "state", "--data"])
        .arg(&missing)
        .output()
        .expect("run memos");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = if cfg!(windows) {
        format!(
            "failed to open the data directory: GetFileAttributesEx {}: The system cannot find the file specified.",
            missing.display()
        )
    } else {
        format!(
            "failed to open the data directory: stat {}: no such file or directory",
            missing.display()
        )
    };
    assert!(
        stderr.contains(&format!("error={expected:?}")),
        "unexpected stderr: {stderr}"
    );
}
