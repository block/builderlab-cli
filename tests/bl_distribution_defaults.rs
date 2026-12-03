//! Managed defaults are a fallback, not a rewrite of user or development state.

use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn command(home: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bl"));
    command
        .env_clear()
        .env("HOME", home.path())
        .env("BL_HOME", home.path().join(".bl"))
        .env("BL_AUTH_STORAGE", "file")
        .env("KGOOSE_BASE_URL", "https://builderlab.xyz")
        .args(["auth", "status", "--json"]);
    command
}

fn json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON status")
}

#[test]
fn default_org_routes_without_creating_user_preferences() {
    let home = TempDir::new().unwrap();
    let output = command(&home)
        .env("BL_DEFAULT_ORG", " Demo ")
        .output()
        .unwrap();
    let status = json(&output);
    assert_eq!(status["kgoose_base_url"], "https://demo.builderlab.xyz");
    assert_eq!(status["kgoose_service_path"], "/api/goose");
    assert_eq!(status["authenticated"], false);
    assert!(!home.path().join(".bl/config.yaml").exists());
}

#[test]
fn stored_org_wins_even_over_an_invalid_distribution_default() {
    let home = TempDir::new().unwrap();
    std::fs::create_dir(home.path().join(".bl")).unwrap();
    let preferences = home.path().join(".bl/config.yaml");
    let original = "org: chosen\nno_auto_updates: true\n";
    std::fs::write(&preferences, original).unwrap();
    let output = command(&home)
        .env("BL_DEFAULT_ORG", "invalid org!")
        .output()
        .unwrap();
    assert_eq!(
        json(&output)["kgoose_base_url"],
        "https://chosen.builderlab.xyz"
    );
    assert_eq!(std::fs::read_to_string(preferences).unwrap(), original);
}

#[test]
fn no_distribution_default_preserves_missing_org_behavior() {
    let home = TempDir::new().unwrap();
    let output = command(&home).output().unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("org_required"));
    assert!(!home.path().join(".bl/config.yaml").exists());
}

#[test]
fn invalid_distribution_default_fails_without_writing_preferences() {
    let home = TempDir::new().unwrap();
    let output = command(&home)
        .env("BL_DEFAULT_ORG", "invalid org!")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("org must contain"));
    assert!(stderr.contains("BL_DEFAULT_ORG"));
    assert!(stderr.contains("bl config set org"));
    assert!(!home.path().join(".bl/config.yaml").exists());
}

#[test]
fn blank_distribution_default_behaves_like_unset() {
    for value in ["", "  \t "] {
        let home = TempDir::new().unwrap();
        let output = command(&home)
            .env("BL_DEFAULT_ORG", value)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&output.stderr).contains("org_required"));
        assert!(!home.path().join(".bl/config.yaml").exists());
    }
}

#[test]
fn config_commands_can_recover_from_invalid_distribution_default() {
    let home = TempDir::new().unwrap();
    let mut config = Command::new(env!("CARGO_BIN_EXE_bl"));
    config
        .env_clear()
        .env("HOME", home.path())
        .env("BL_HOME", home.path().join(".bl"))
        .env("BL_DEFAULT_ORG", "invalid org!");
    assert!(config
        .args(["config", "path"])
        .output()
        .unwrap()
        .status
        .success());

    let mut set = Command::new(env!("CARGO_BIN_EXE_bl"));
    let output = set
        .env_clear()
        .env("HOME", home.path())
        .env("BL_HOME", home.path().join(".bl"))
        .env("BL_DEFAULT_ORG", "invalid org!")
        .args(["config", "set", "org", "chosen"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        json(
            &command(&home)
                .env("BL_DEFAULT_ORG", "invalid org!")
                .output()
                .unwrap()
        )["kgoose_base_url"],
        "https://chosen.builderlab.xyz"
    );
    assert!(std::fs::read_to_string(home.path().join(".bl/config.yaml"))
        .unwrap()
        .contains("org: chosen"));
}

#[test]
fn local_development_ignores_the_distribution_default() {
    let home = TempDir::new().unwrap();
    std::fs::write(
        home.path().join("bl-local-dev-config.yaml"),
        "current_profile: local\nprofiles:\n  local: {}\n",
    )
    .unwrap();
    let output = command(&home)
        .current_dir(home.path())
        .env("KGOOSE_BASE_URL", "http://127.0.0.1:5173")
        .env("BL_DEFAULT_ORG", "invalid org!")
        .arg("--local-dev")
        .output()
        .unwrap();
    assert_eq!(json(&output)["kgoose_base_url"], "http://127.0.0.1:5173");
}
