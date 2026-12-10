use super::{Agent, Pipe};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::tempdir;
use uuid::Uuid;

const SECRET: &str = "synthetic secret value\nwith a newline";
const UNRELATED: &str = "unrelated synthetic secret";
const LITERAL_ARGUMENT: &str = "a literal \"quoted\" argument; $(do-not-run)";

fn vault(directory: &Path) -> (Pipe, Value, Value) {
    let mut core = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), directory, &[]);
    let vault = core.core(
        "create_vault",
        json!({"name":"Environment test","password":"password123"}),
    );
    let view = core.core(
        "add_entry",
        json!({"name":"Fixture","fields":[
            {"label":"Mapped", "kind":"secret", "value":SECRET, "masked":true},
            {"label":"Unrelated", "kind":"secret", "value":UNRELATED, "masked":true},
            {"label":"Unsupported environment value", "kind":"text", "value":"not\0an env value", "masked":false}
        ]}),
    );
    (core, vault["id"].clone(), view["nodes"][0].clone())
}

fn env_config(vault: &Value, entry: &Value, field: usize) -> Value {
    json!({"vault_id":vault,"env":[{"name":"KEEPY_RUN_TEST_MAPPED","entry_id":entry["id"],"field_id":entry["fields"][field]["id"]}]})
}

fn save_config(directory: &Path, config: &Value) -> PathBuf {
    let path = directory.join("keepy.json");
    fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
    path
}

fn grant(agent: &mut Agent, field: &Value) -> Value {
    let issued = agent.query("access_grant_create", &json!({"scope":{"operation":"read","resources":[field]},"lifetime_seconds":180,"label":"Run fixture"}));
    assert_eq!(issued["ok"], true);
    issued["result"].clone()
}

fn run_command(directory: &Path, config: &Path, grant: Option<&Value>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keepy-cli"));
    command
        .env("KEEPY_DATA_DIR", directory)
        .args(["run", "--config"])
        .arg(config);
    if let Some(grant) = grant {
        command
            .arg("--grant-file")
            .arg(grant["grant_file"].as_str().unwrap());
    }
    command.arg("--");
    command
}

fn fixture_command<'a>(command: &'a mut Command, mode: &str) -> &'a mut Command {
    command
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--nocapture", "--exact", "run::child_probe"])
        .env("KEEPY_RUN_TEST_CHILD", mode)
}

fn assert_error(output: &Output, code: i32, error: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(stderr.starts_with(error), "{stderr}");
    assert!(!stderr.contains(SECRET));
    assert!(!stderr.contains(UNRELATED));
    assert_eq!(output.stdout.len(), 0);
}

#[test]
#[ignore = "started as a child by the keepy-cli run tests"]
fn child_probe() {
    match std::env::var("KEEPY_RUN_TEST_CHILD").as_deref() {
        Ok("io") => {
            assert!(std::env::var("KEEPY_RUN_TEST_MAPPED").is_ok_and(|value| value == SECRET));
            assert_eq!(
                std::env::var("KEEPY_RUN_TEST_INHERITED").as_deref(),
                Ok("unmodified")
            );
            assert!(std::env::args_os().any(|arg| arg == OsStr::new(LITERAL_ARGUMENT)));
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).unwrap();
            assert_eq!(input, "stdin from the parent\n");
            println!("run fixture stdout");
            eprintln!("run fixture stderr");
            std::process::exit(if cfg!(windows) { 513 } else { 37 });
        }
        Ok("signal") => {
            println!("run fixture ready for signal");
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        Ok("must-not-start") => panic!("a rejected keepy run launched its target"),
        _ => {}
    }
}

#[test]
fn run_overrides_only_mapped_environment_and_preserves_args_stdio_and_exit() {
    let directory = tempdir().unwrap();
    let root = directory.path();
    let (mut core, vault, entry) = vault(root);
    let config = env_config(&vault, &entry, 0);
    let path = save_config(root, &config);
    core.core(
        "rename_node",
        json!({"node_id":entry["id"],"name":"Renamed entry"}),
    );
    let mut owner = Agent::unlock(root, &vault);
    let grant = grant(&mut owner, &entry["fields"][0]["id"]);
    drop(owner);

    let mut command = run_command(root, &path, Some(&grant));
    let mut child = fixture_command(&mut command, "io")
        .arg(LITERAL_ARGUMENT)
        .env("KEEPY_RUN_TEST_MAPPED", "overridden inherited value")
        .env("KEEPY_RUN_TEST_INHERITED", "unmodified")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"stdin from the parent\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(if cfg!(windows) { 513 } else { 37 })
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("run fixture stdout"));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "run fixture stderr"
    );
    assert_eq!(fs::read_to_string(path).unwrap(), config.to_string());
}

#[test]
fn run_rejects_bad_config_scope_and_launch_without_echoing_input() {
    let directory = tempdir().unwrap();
    let root = directory.path();
    let (_gui, vault, entry) = vault(root);
    let mut owner = Agent::unlock(root, &vault);
    let issued = grant(&mut owner, &entry["fields"][0]["id"]);

    let denied = |config: &Value, grant, code, error| {
        let path = save_config(root, config);
        let mut command = run_command(root, &path, grant);
        let output = fixture_command(&mut command, "must-not-start")
            .output()
            .unwrap();
        assert_error(&output, code, error);
    };
    let config = env_config(&vault, &entry, 0);
    denied(&config, None, 3, "run_tty_required:");

    let mut invalid_config = config.clone();
    invalid_config["password"] = json!(SECRET);
    denied(&invalid_config, None, 2, "run_config:");
    let mut duplicate = config.clone();
    duplicate["env"]
        .as_array_mut()
        .unwrap()
        .push(config["env"][0].clone());
    denied(&duplicate, None, 2, "run_config:");

    let mut mapped_path = config.clone();
    mapped_path["env"][0]["name"] = json!(if cfg!(windows) { "Path" } else { "PATH" });
    let path = save_config(root, &mapped_path);
    let output = run_command(root, &path, None)
        .arg("relative-executable")
        .output()
        .unwrap();
    assert_error(&output, 2, "run_executable_required:");

    denied(
        &env_config(&vault, &entry, 1),
        Some(&issued),
        3,
        "run_access_denied:",
    );
    let mut mixed = config.clone();
    let mut extra = env_config(&vault, &entry, 1)["env"][0].clone();
    extra["name"] = json!("UNRELATED_FIELD");
    mixed["env"].as_array_mut().unwrap().push(extra);
    denied(&mixed, Some(&issued), 3, "run_access_denied:");

    mixed["env"][1]["field_id"] = config["env"][0]["field_id"].clone();
    mixed["env"][1]["entry_id"] = json!(Uuid::new_v4());
    denied(&mixed, Some(&issued), 2, "run_field_missing:");
    let other_vault = env_config(&json!(Uuid::new_v4()), &entry, 0);
    denied(&other_vault, Some(&issued), 3, "run_grant:");
    let unsupported_grant = grant(&mut owner, &entry["fields"][2]["id"]);
    denied(
        &env_config(&vault, &entry, 2),
        Some(&unsupported_grant),
        2,
        "run_field_unsupported:",
    );

    let path = save_config(root, &config);
    let output = run_command(root, &path, Some(&issued))
        .arg(root.join("missing-executable.exe"))
        .arg(SECRET)
        .output()
        .unwrap();
    assert_error(&output, 127, "run_launch_failed:");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("missing-executable"));

    let revoked = owner.query(
        "access_grant_revoke",
        &json!({"grant_id":issued["grant_id"]}),
    );
    assert_eq!(revoked["ok"], true);
    denied(&config, Some(&issued), 3, "run_grant:");
}

#[test]
fn run_broker_returns_only_requested_values_and_rechecks_after_lock() {
    let directory = tempdir().unwrap();
    let root = directory.path();
    let (mut gui, vault, entry) = vault(root);
    let mut broker = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), root, &[]);
    let refs = json!({"vault_id":vault,"fields":[[entry["id"],entry["fields"][0]["id"]]],"check_only":false});
    let mut request = refs.clone();
    request["id"] = json!(1);
    request["command"] = json!("resolve_run_fields");
    assert_eq!(broker.send(&request)["error_code"], "vault_locked");
    assert!(
        broker
            .core(
                "unlock_vault_for_run",
                json!({"vault_id":vault,"password":"password123"})
            )
            .is_null()
    );
    let resolved = broker.core("resolve_run_fields", refs.clone());
    let revision = resolved["revision"].as_str().unwrap();
    assert_eq!(resolved, json!({"revision":revision,"values":[SECRET]}));
    let mut check = refs.clone();
    check["check_only"] = json!(true);
    check["expected_revision"] = json!(revision);
    assert!(broker.core("resolve_run_fields", check.clone()).is_null());

    gui.core(
        "rename_node",
        json!({"node_id":entry["id"],"name":"New revision"}),
    );
    request = check;
    request["id"] = json!(1);
    request["command"] = json!("resolve_run_fields");
    let response = broker.send(&request);
    assert_eq!(response["error_code"], "stale_draft");
    assert!(response.get("result").is_none());

    let latest = broker.core("resolve_run_fields", refs);
    request["expected_revision"] = latest["revision"].clone();
    broker.core("lock_vault", json!({}));
    let response = broker.send(&request);
    assert_eq!(response["error_code"], "vault_locked");
    assert!(response.get("result").is_none());
}

#[test]
fn run_raw_broker_rejects_mixed_and_metadata_scopes() {
    let directory = tempdir().unwrap();
    let root = directory.path();
    let (mut owner, vault, entry) = vault(root);
    let allowed = &entry["fields"][0]["id"];
    let other = &entry["fields"][1]["id"];
    let read = owner.core(
        "access_grant_create",
        json!({
            "vault_id":vault,"scope":{"operation":"read","resources":[allowed]},
            "lifetime_seconds":180,"label":"Raw read fixture"
        }),
    );
    let metadata = owner.core(
        "access_grant_create",
        json!({
            "vault_id":vault,"scope":{"operation":"metadata","resources":[vault]},
            "lifetime_seconds":180,"label":"Raw metadata fixture"
        }),
    );
    let mut scoped = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), root, &[]);
    scoped.core("access_grant_claim", json!({"token":read["token"]}));
    let field = json!([entry["id"], allowed]);
    let result = scoped.core(
        "resolve_run_fields",
        json!({
            "vault_id":vault,"fields":[field],"check_only":false
        }),
    );
    assert_eq!(result["values"], json!([SECRET]));
    let mut request = json!({"id":9,"command":"resolve_run_fields","vault_id":vault,
        "fields":[field,[entry["id"],other]],"check_only":false});
    let assert_denied = |response: Value| {
        assert_eq!(response["error_code"], "access_denied");
        assert!(response.get("result").is_none());
        let response = response.to_string();
        assert!(!response.contains(SECRET));
        assert!(!response.contains(UNRELATED));
    };
    assert_denied(scoped.send(&request));
    request["check_only"] = json!(true);
    request["expected_revision"] = result["revision"].clone();
    assert_denied(scoped.send(&request));

    scoped.core("lock_vault", json!({}));
    scoped.core("access_grant_claim", json!({"token":metadata["token"]}));
    request["fields"] = json!([field]);
    request["check_only"] = json!(false);
    request["expected_revision"] = Value::Null;
    assert_denied(scoped.send(&request));
}

#[cfg(unix)]
#[test]
fn run_preserves_unix_signals_and_process_identity() {
    use std::io::BufRead;
    use std::os::unix::process::ExitStatusExt;

    let directory = tempdir().unwrap();
    let root = directory.path();
    let (_gui, vault, entry) = vault(root);
    let mut owner = Agent::unlock(root, &vault);
    let grant = grant(&mut owner, &entry["fields"][0]["id"]);
    let path = save_config(root, &env_config(&vault, &entry, 0));
    let mut command = run_command(root, &path, Some(&grant));
    fixture_command(&mut command, "signal");
    let mut child = Pipe::spawn(&mut command, root, &[]);
    assert!(
        (&mut child.output)
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("run fixture ready for signal"))
    );
    assert!(
        Command::new("/bin/kill")
            .args(["-TERM", &child.child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(child.child.wait().unwrap().signal(), Some(15));
}
