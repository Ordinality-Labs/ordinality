use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::setup::{build_setup_plan, run_setup, ClientTarget, ConfigScope, SetupArgs};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(name: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ord-mcp-setup-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn base_args(client: ClientTarget, config_path: std::path::PathBuf) -> SetupArgs {
    SetupArgs {
        client,
        scope: None,
        dry_run: true,
        print: false,
        json: true,
        server_name: "ordinality".to_owned(),
        repo: None,
        ord_bin: None,
        lock_timeout: None,
        command: "ord-mcp".to_owned(),
        read_only: false,
        local_only: false,
        toolsets: Vec::new(),
        config_path: Some(config_path),
    }
}

#[test]
fn generates_valid_dry_run_diffs_for_all_six_clients() {
    for client in [
        ClientTarget::ClaudeCode,
        ClientTarget::Codex,
        ClientTarget::Cursor,
        ClientTarget::Vscode,
        ClientTarget::Windsurf,
        ClientTarget::ClaudeDesktop,
    ] {
        let path = temp_path(&format!("{client}.cfg"));
        let args = base_args(client, path.clone());
        let plan = build_setup_plan(&args).expect("setup plan");
        assert!(plan.changed);
        assert!(!plan.wrote);
        assert!(plan.diff.contains("+++ b/"));
        assert!(!path.exists(), "dry-run must not write {client}");

        if client == ClientTarget::Codex {
            assert_eq!(plan.format, "toml");
            assert!(plan.after.contains("[mcp_servers.ordinality]"));
        } else {
            assert_eq!(plan.format, "json");
            let parsed: serde_json::Value = serde_json::from_str(&plan.after).expect("valid JSON");
            if client == ClientTarget::Vscode {
                assert_eq!(parsed["servers"]["ordinality"]["type"], "stdio");
                assert_eq!(parsed["servers"]["ordinality"]["command"], "ord-mcp");
            } else {
                assert_eq!(parsed["mcpServers"]["ordinality"]["command"], "ord-mcp");
            }
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

#[test]
fn merges_into_existing_json_and_toml_without_clobbering() {
    // JSON merge
    let json_path = temp_path("mcp.json");
    fs::write(
        &json_path,
        "{\n  \"mcpServers\": {\n    \"other\": { \"command\": \"other-mcp\" }\n  }\n}\n",
    )
    .unwrap();
    let mut args = base_args(ClientTarget::Cursor, json_path.clone());
    args.dry_run = false;
    args.json = false;
    run_setup(&args).expect("write cursor config");
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"]["other"]["command"], "other-mcp");
    assert_eq!(parsed["mcpServers"]["ordinality"]["command"], "ord-mcp");
    let _ = fs::remove_dir_all(json_path.parent().unwrap());

    // TOML merge
    let toml_path = temp_path("config.toml");
    fs::write(
        &toml_path,
        "model = \"gpt-5\"\n\n[mcp_servers.ordinality]\ncommand = \"old\"\nargs = []\n\n[mcp_servers.other]\ncommand = \"other\"\n",
    )
    .unwrap();
    let mut toml_args = base_args(ClientTarget::Codex, toml_path.clone());
    toml_args.dry_run = false;
    toml_args.json = false;
    run_setup(&toml_args).expect("write codex config");
    let updated = fs::read_to_string(&toml_path).unwrap();
    assert!(updated.contains("model = \"gpt-5\""));
    assert!(updated.contains("[mcp_servers.other]"));
    assert!(updated.contains("command = \"ord-mcp\""));
    assert!(!updated.contains("command = \"old\""));
    let _ = fs::remove_dir_all(toml_path.parent().unwrap());
}

#[test]
fn rejects_project_scope_for_user_only_clients() {
    for client in [ClientTarget::Windsurf, ClientTarget::ClaudeDesktop] {
        let path = temp_path("user-only.json");
        let mut args = base_args(client, path.clone());
        args.scope = Some(ConfigScope::Project);
        let err = build_setup_plan(&args).unwrap_err();
        assert!(err.contains("--scope user"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
