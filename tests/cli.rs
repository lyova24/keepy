use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

#[path = "cli/run.rs"]
mod run;

struct Pipe {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Pipe {
    fn start(binary: &str, dir: &std::path::Path, args: &[&str]) -> Self {
        Self::spawn(&mut Command::new(binary), dir, args)
    }
    fn spawn(command: &mut Command, dir: &std::path::Path, args: &[&str]) -> Self {
        let mut child = command
            .args(args)
            .env("KEEPY_DATA_DIR", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }
    fn send(&mut self, value: &Value) -> Value {
        writeln!(self.input, "{value}").unwrap();
        self.input.flush().unwrap();
        let mut response = String::new();
        self.output.read_line(&mut response).unwrap();
        assert!(!response.is_empty(), "client exited unexpectedly");
        serde_json::from_str(&response).unwrap()
    }
    fn core(&mut self, command: &str, params: Value) -> Value {
        let mut params = params;
        params["id"] = json!(1);
        params["command"] = json!(command);
        let response = self.send(&params);
        assert!(response.get("error").is_none(), "{response}");
        response["result"].clone()
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Agent {
    pipe: Pipe,
    auth: Value,
}
impl Agent {
    fn unlock(dir: &std::path::Path, vault: &Value) -> Self {
        let mut pipe = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir, &["session"]);
        let mut login=pipe.send(&json!({"version":1,"id":1,"command":"vault_unlock","params":{"vault_id":vault,"password":"password123"}}));
        assert_eq!(login["ok"], true, "{login}");
        Self {
            pipe,
            auth: login["result"].take(),
        }
    }
    fn query(&mut self, command: &str, params: &Value) -> Value {
        self.pipe.send(&json!({"version":1,"id":2,"command":command,"params":params,"vault_id":self.auth["vault_id"],"session":self.auth["session"]}))
    }
}

fn synthetic_key(gui: &mut Pipe) -> Value {
    let private = ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    let keys = gui.core(
        "add_ssh_key",
        json!({"name":"Synthetic key","private_key":private.as_str()}),
    );
    keys["ssh_keys"][0]["id"].clone()
}

#[cfg(unix)]
#[test]
fn shared_broker_survives_agent_process_group_shutdown() {
    use std::os::unix::process::CommandExt;

    let dir = tempfile::tempdir().unwrap();
    let mut agent = Pipe::spawn(
        Command::new(env!("CARGO_BIN_EXE_keepy-cli")).process_group(0),
        dir.path(),
        &["session"],
    );
    assert_eq!(
        agent.send(&json!({"version":1,"id":1,"command":"status"}))["ok"],
        true
    );
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Synthetic","password":"synthetic-password"}),
    );

    let status = Command::new("/bin/kill")
        .args(["-TERM", "--", &format!("-{}", agent.child.id())])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!agent.child.wait().unwrap().success());

    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["id"],
        vault["id"]
    );
}

#[test]
fn desktop_vault_stays_open_across_agent_requests_and_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Synthetic","password":"synthetic-password"}),
    );
    let vault_id = &vault["id"];

    for channel in ["cli", "gui"] {
        gui.core("access_ui_poll", json!({}));
        let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
        let requested = machine(
            &mut agent,
            "access_request",
            json!({
                "vault_id": vault_id,
                "approval_channel": channel,
                "scope": {"operation": "metadata", "resources": [vault_id]},
                "lifetime_seconds": 60,
                "label": "Synthetic agent"
            }),
        );
        assert_eq!(requested["result"]["state"], "pending");
        assert_eq!(gui.core("bootstrap", json!({}))["current"]["id"], *vault_id);
        if channel == "gui" {
            assert_eq!(
                gui.core(
                    "access_decide",
                    json!({"request_id":requested["result"]["request_id"],"approve":true}),
                )["state"],
                "approved"
            );
        }
        drop(agent);
        assert_eq!(gui.core("bootstrap", json!({}))["current"]["id"], *vault_id);
    }
}

#[test]
fn shared_broker_reports_config_failure_to_desktop_without_private_details() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.json"), "synthetic-private-config").unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let response = gui.send(&json!({"id": 1, "command": "bootstrap"}));
    assert_eq!(response["id"], 1);
    assert_eq!(response["error_code"], "service_unavailable");
    assert_eq!(response["service_event"], "service_startup_config");
    let response = response.to_string();
    assert!(!response.contains("synthetic-private-config"));
    assert!(!response.contains(dir.path().to_str().unwrap()));
}

#[test]
fn shared_service_keeps_independent_clients_fresh_and_password_verified() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let created = gui.core(
        "create_vault",
        json!({"name":"Synthetic","password":"synthetic-password"}),
    );
    let id = &created["id"];
    let mut second = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    assert!(second.core("bootstrap", json!({}))["current"].is_null());
    let wrong =
        second.send(&json!({"id":1,"command":"unlock_vault","vault_id":id,"password":"wrong"}));
    assert_eq!(wrong["error_code"], "authentication_failed");
    second.core(
        "unlock_vault",
        json!({"vault_id":id,"password":"synthetic-password"}),
    );
    gui.core("add_group", json!({"name":"From GUI"}));
    second.core("add_group", json!({"name":"From other client"}));
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let status = agent.send(&json!({"version":1,"id":9,"command":"status","params":{}}));
    assert_eq!(status["id"], 9);
    assert_eq!(status["result"]["unlocked"], false);
    second.core("lock_vault", json!({}));
    assert!(!gui.core("bootstrap", json!({}))["current"].is_null());
    gui.core("change_master_password",json!({"vault_id":id,"current_password":"synthetic-password","new_password":"replacement-password","confirmation":"replacement-password"}));
    assert!(gui.core("bootstrap", json!({}))["current"].is_null());
}
#[test]
fn agent_errors_are_correlated_redacted_and_noninteractive() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_keepy-cli"))
        .env("KEEPY_DATA_DIR", dir.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("tty_required")
    );
    let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let bad = agent.send(&json!({"version":1,"id":4,"command":"status","params":"SENSITIVE"}));
    assert_eq!(bad["id"], 4);
    assert_eq!(bad["ok"], false);
    assert!(!bad.to_string().contains("SENSITIVE"));
    let future = agent.send(&json!({"version":999,"id":5,"command":"status"}));
    assert_eq!(future["error"]["code"], "unsupported_version");
    let malformed = agent.send(&json!({"password":"SENSITIVE"}));
    assert_eq!(malformed["id"], 0);
    assert_eq!(
        agent.send(&json!({"version":1,"id":6,"command":"status"}))["ok"],
        true
    );
}

#[test]
fn cli_vault_lifecycle_is_independently_authenticated_and_tokens_are_connection_bound() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let create=first.send(&json!({"version":1,"id":1,"command":"vault_create","params":{"name":"Synthetic","password":"password123","confirmation":"password123"}}));
    assert_eq!(create["ok"], true, "{create}");
    let auth = &create["result"];
    let mut second = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let list = second.send(&json!({"version":1,"id":2,"command":"vault_list"}));
    assert_eq!(list["result"][0]["id"], auth["vault_id"]);
    let stolen=second.send(&json!({"version":1,"id":3,"command":"vault_lock","vault_id":auth["vault_id"],"session":auth["session"]}));
    assert_eq!(stolen["error"]["code"], "unauthorized_session");
    let wrong=second.send(&json!({"version":1,"id":4,"command":"vault_unlock","params":{"vault_id":auth["vault_id"],"password":"wrong"}}));
    assert_eq!(wrong["error"]["code"], "authentication_failed");
    let unlocked=second.send(&json!({"version":1,"id":5,"command":"vault_unlock","params":{"name":"synthetic","password":"password123"}}));
    assert_eq!(unlocked["ok"], true);
    assert_ne!(unlocked["result"]["session"], auth["session"]);
    second.send(&json!({"version":1,"id":6,"command":"vault_lock"}));
    assert_eq!(
        first.send(&json!({"version":1,"id":7,"command":"status"}))["result"]["unlocked"],
        true
    );
    let mismatch=first.send(&json!({"version":1,"id":8,"command":"vault_create","params":{"name":"Other","password":"password123","confirmation":"not-matching"}}));
    assert_eq!(mismatch["error"]["code"], "password_mismatch");
    let selected=first.send(&json!({"version":1,"id":9,"command":"vault_select","params":{"vault_id":auth["vault_id"]}}));
    assert_eq!(selected["result"]["unlocked"], false);
    let stale=first.send(&json!({"version":1,"id":10,"command":"vault_lock","vault_id":auth["vault_id"],"session":auth["session"]}));
    assert_eq!(stale["error"]["code"], "unauthorized_session");
}

#[test]
fn tree_references_are_bounded_unambiguous_and_never_contain_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Tree","password":"password123"}),
    );
    let groups = gui.core("add_group", json!({"name":"Production"}));
    let group = groups["nodes"][0]["id"].clone();
    let result=gui.core("add_entry",json!({"parent_id":group,"name":"Server","fields":[{"label":"Password","kind":"secret","masked":true,"value":"SENSITIVE"},{"label":"User","kind":"text","masked":false,"value":"VISIBLE_CREDENTIAL"}]}));
    let entry = result["nodes"][0]["children"][0]["id"].clone();
    let field = result["nodes"][0]["children"][0]["fields"][0]["id"].clone();
    gui.core("add_group", json!({"name":"Production"}));
    let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let unauthorized = agent.send(&json!({"version":1,"id":1,"command":"tree"}));
    assert_eq!(unauthorized["error"]["code"], "unauthorized_session");
    let login=agent.send(&json!({"version":1,"id":2,"command":"vault_unlock","params":{"vault_id":vault["id"],"password":"password123"}}));
    let auth = &login["result"];
    let mut query = |command: &str, params: Value| {
        agent.send(&json!({"version":1,"id":3,"command":command,"params":params,"vault_id":auth["vault_id"],"session":auth["session"]}))
    };
    let tree = query("tree", json!({}));
    assert_eq!(tree["ok"], true, "{tree}");
    assert_eq!(tree["result"]["items"].as_array().unwrap().len(), 6);
    assert!(!tree.to_string().contains("SENSITIVE"));
    assert!(!tree.to_string().contains("VISIBLE_CREDENTIAL"));
    let get = query("get", json!({"id":field}));
    assert_eq!(get["result"]["parent_id"], entry);
    assert_eq!(get["result"]["masked"], true);
    assert!(get["result"].get("value").is_none());
    assert_eq!(
        query("get", json!({"path":["Production"]}))["error"]["code"],
        "ambiguous_reference"
    );
    assert_eq!(
        query("tree", json!({"root_id":group,"max_depth":0}))["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        query("tree", json!({"root_id":group}))["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        query("tree", json!({"max_items":2}))["result"]["truncated"],
        true
    );
    gui.core("rename_node", json!({"node_id":group,"name":"Renamed"}));
    assert_eq!(
        query("get", json!({"id":field}))["result"]["path"][0],
        "Renamed"
    );
}

#[test]
#[cfg(unix)]
fn folder_mutations_return_exact_ids_confirm_recursive_deletion_and_rollback_failed_writes() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Folders","password":"password123"}),
    );
    let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let login=agent.send(&json!({"version":1,"id":1,"command":"vault_unlock","params":{"vault_id":vault["id"],"password":"password123"}}));
    let auth = &login["result"];
    let mut query = |command: &str, params: Value| {
        agent.send(&json!({"version":1,"id":2,"command":command,"params":params,"vault_id":auth["vault_id"],"session":auth["session"]}))
    };
    let root = query("group_create", json!({"name":"Root"}));
    assert_eq!(root["ok"], true, "{root}");
    let id = &root["result"]["id"];
    let nested = query("group_create", json!({"name":"Nested","parent_id":id}));
    assert_eq!(nested["ok"], true);
    query("group_rename", json!({"id":id,"name":"Renamed"}));
    let state = gui.core("bootstrap", json!({}));
    assert_eq!(state["current"]["nodes"][0]["id"], *id);
    assert_eq!(state["current"]["nodes"][0]["name"], "Renamed");
    assert_eq!(
        query(
            "group_create",
            json!({"name":"Invalid","parent_id":uuid::Uuid::new_v4()})
        )["ok"],
        false
    );
    let vaults = dir.path().join("vaults");
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = query("group_create", json!({"name":"Must not persist"}));
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(failed["ok"], false);
    assert_eq!(
        query("tree", json!({}))["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        query("group_delete", json!({"id":id}))["error"]["code"],
        "confirmation_required"
    );
    assert_eq!(
        query("group_delete", json!({"id":id,"confirm":true}))["error"]["code"],
        "recursive_required"
    );
    assert_eq!(
        query(
            "group_delete",
            json!({"id":id,"confirm":true,"recursive":true})
        )["result"]["deleted"],
        true
    );
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn entry_edits_preserve_omitted_fields_and_allow_explicit_atomic_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Entries","password":"password123"}),
    );
    let original=gui.core("add_entry",json!({"name":"Original","fields":[{"label":"Password","kind":"secret","masked":true,"value":"SENSITIVE","tags":["green"]}]}));
    let entry = original["nodes"][0]["id"].clone();
    let field = original["nodes"][0]["fields"][0]["id"].clone();
    let mut agent = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let login=agent.send(&json!({"version":1,"id":1,"command":"vault_unlock","params":{"vault_id":vault["id"],"password":"password123"}}));
    let auth = &login["result"];
    let mut query = |command: &str, params: Value| {
        agent.send(&json!({"version":1,"id":2,"command":command,"params":params,"vault_id":auth["vault_id"],"session":auth["session"]}))
    };
    assert_eq!(
        query("entry_update", json!({"id":entry,"name":"Renamed"}))["ok"],
        true
    );
    let preserved = gui.core("bootstrap", json!({}));
    assert_eq!(preserved["current"]["nodes"][0]["fields"][0]["id"], field);
    assert_eq!(
        gui.core("reveal_field", json!({"entry_id":entry,"field_id":field})),
        "SENSITIVE"
    );
    let invalid = query(
        "entry_update",
        json!({"id":entry,"name":"Must not commit","fields":[{"id":field,"label":"Password","kind":"secret","masked":true}]}),
    );
    assert_eq!(invalid["ok"], false);
    assert_eq!(
        query("get", json!({"id":entry}))["result"]["name"],
        "Renamed"
    );
    let update = query(
        "entry_update",
        json!({"id":entry,"name":"Atomic","fields":[{"id":field,"label":"Password","kind":"secret","masked":true,"value":"REPLACEMENT"}]}),
    );
    assert_eq!(update["ok"], true);
    assert!(!update.to_string().contains("REPLACEMENT"));
    assert_eq!(
        query("get", json!({"id":field}))["result"]["tags"],
        json!(["green"])
    );
    let created = query("entry_create", json!({"name":"Empty"}));
    assert_eq!(created["ok"], true, "{created}");
    let id = &created["result"]["id"];
    assert_eq!(query("get", json!({"id":id}))["result"]["type"], "entry");
    assert_eq!(
        query("entry_delete", json!({"id":entry}))["error"]["code"],
        "confirmation_required"
    );
    assert_eq!(
        query("entry_delete", json!({"id":entry,"confirm":true}))["result"]["deleted"],
        true
    );
    assert_eq!(
        query("get", json!({"id":field}))["error"]["code"],
        "not_found"
    );
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["nodes"][0]["id"],
        *id
    );
}

#[test]
fn field_patches_cover_all_kinds_preserve_unread_values_and_validate_ssh_references() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Fields","password":"password123"}),
    );
    let entry =
        gui.core("add_entry", json!({"name":"Server","fields":[]}))["nodes"][0]["id"].clone();
    let key = synthetic_key(&mut gui);
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let mut query = |command: &str, params: Value| agent.query(command, &params);
    let text = query(
        "field_create",
        json!({"entry_id":entry,"patch":{"label":"Notes","kind":"text","value":"line one\nline two\tend"}}),
    );
    assert_eq!(text["ok"], true, "{text}");
    let text_id = &text["result"]["id"];
    let secret = query(
        "field_create",
        json!({"entry_id":entry,"patch":{"label":"Password","kind":"secret","value":"SENSITIVE","tags":["green"]}}),
    );
    let secret_id = &secret["result"]["id"];
    assert_eq!(
        query("get", json!({"id":secret_id}))["result"]["masked"],
        true
    );
    let url = query(
        "field_create",
        json!({"entry_id":entry,"patch":{"label":"Website","kind":"url","masked":true,"value":"https://example.test/"}}),
    );
    assert_eq!(url["ok"], true);
    let ssh = query(
        "field_create",
        json!({"entry_id":entry,"patch":{"label":"Connect","kind":"ssh","ssh":{"user":"qa","address":"localhost","port":2222,"key_id":key}}}),
    );
    assert_eq!(ssh["ok"], true, "{ssh}");
    assert_eq!(
        query(
            "field_update",
            json!({"entry_id":entry,"id":secret_id,"patch":{"label":"Renamed password"}})
        )["result"]["id"],
        *secret_id
    );
    assert_eq!(
        gui.core(
            "reveal_field",
            json!({"entry_id":entry,"field_id":secret_id})
        ),
        "SENSITIVE"
    );
    assert_eq!(
        query("get", json!({"id":secret_id}))["result"]["tags"],
        json!(["green"])
    );
    assert_eq!(
        query(
            "field_update",
            json!({"entry_id":entry,"id":text_id,"patch":{"kind":"secret"}})
        )["ok"],
        true
    );
    assert_eq!(
        query("get", json!({"id":text_id}))["result"]["masked"],
        true
    );
    assert_eq!(
        gui.core("reveal_field", json!({"entry_id":entry,"field_id":text_id})),
        "line one\nline two\tend"
    );
    assert_eq!(
        query(
            "field_update",
            json!({"entry_id":entry,"id":ssh["result"]["id"],"patch":{"ssh":{"user":"qa","address":"localhost","port":0,"key_id":key}}})
        )["error"]["code"],
        "invalid_ssh"
    );
    assert_eq!(
        query(
            "field_update",
            json!({"entry_id":entry,"id":secret_id,"patch":{"kind":"ssh"}})
        )["ok"],
        false
    );
    assert_eq!(
        query("field_delete", json!({"entry_id":entry,"id":secret_id}))["error"]["code"],
        "confirmation_required"
    );
    assert_eq!(
        query(
            "field_delete",
            json!({"entry_id":entry,"id":secret_id,"confirm":true})
        )["result"]["deleted"],
        true
    );
    assert_eq!(
        query("get", json!({"id":entry}))["result"]["child_count"],
        3
    );
    assert!(!query("tree", json!({})).to_string().contains("PRIVATE KEY"));
}

#[test]
fn relative_moves_preserve_data_validate_cycles_and_reorder_fields_by_uuid() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Moves","password":"password123"}),
    );
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let a = agent.query("group_create", &json!({"name":"A"}))["result"]["id"].clone();
    let b = agent.query("group_create", &json!({"name":"B"}))["result"]["id"].clone();
    let entry=agent.query("entry_create",&json!({"name":"Entry","parent_id":a,"fields":[{"label":"One","value":"SENSITIVE","kind":"secret","masked":true,"tags":["red"]},{"label":"Two","value":"value","kind":"text","masked":false}]}))["result"]["id"].clone();
    let view = gui.core("bootstrap", json!({}));
    let fields = &view["current"]["nodes"][0]["children"][0]["fields"];
    let one = &fields[0]["id"];
    let two = &fields[1]["id"];
    assert_eq!(
        agent.query("node_move", &json!({"id":entry,"parent_id":b}))["ok"],
        true
    );
    assert_eq!(
        agent.query("get", &json!({"id":entry}))["result"]["parent_id"],
        b
    );
    assert_eq!(
        agent.query(
            "field_move",
            &json!({"entry_id":entry,"id":two,"before":one})
        )["ok"],
        true
    );
    assert_eq!(agent.query("get", &json!({"id":one}))["result"]["order"], 1);
    assert_eq!(
        gui.core("reveal_field", json!({"entry_id":entry,"field_id":one})),
        "SENSITIVE"
    );
    assert_eq!(
        agent.query("get", &json!({"id":one}))["result"]["tags"],
        json!(["red"])
    );
    assert_eq!(
        agent.query(
            "field_move",
            &json!({"entry_id":entry,"id":one,"index":999})
        )["ok"],
        false
    );
    assert_eq!(
        agent.query(
            "field_move",
            &json!({"entry_id":entry,"id":one,"before":one,"index":0})
        )["ok"],
        false
    );
    assert_eq!(
        agent.query("node_move", &json!({"id":a,"parent_id":b}))["ok"],
        true
    );
    assert_eq!(
        agent.query("node_move", &json!({"id":b,"parent_id":a}))["ok"],
        false
    );
    assert_eq!(
        agent.query(
            "node_move",
            &json!({"id":entry,"parent_id":vault["id"],"index":0})
        )["ok"],
        true
    );
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["nodes"][0]["id"],
        entry
    );
}

#[test]
fn explicit_value_reads_are_atomic_scoped_and_raw_output_preserves_every_byte() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Read","password":"password123"}),
    );
    let original=gui.core("add_entry",json!({"name":"Entry","fields":[{"label":"Secret","value":"line one\nline two\n","kind":"secret","masked":true},{"label":"Other","value":"UNRELATED","kind":"secret","masked":true}]}));
    let entry = &original["nodes"][0]["id"];
    let field = &original["nodes"][0]["fields"][0]["id"];
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let value = agent.query("field_value", &json!({"entry_id":entry,"id":field}));
    assert_eq!(value["result"]["value"], "line one\nline two\n");
    assert!(!value.to_string().contains("UNRELATED"));
    let missing=agent.query("field_values",&json!({"fields":[{"entry_id":entry,"id":field},{"entry_id":entry,"id":uuid::Uuid::new_v4()}]}));
    assert_eq!(missing["ok"], false);
    assert!(missing.get("result").is_none());
    assert!(!missing.to_string().contains("line one"));
    let batch = agent.query(
        "field_values",
        &json!({"fields":[{"entry_id":entry,"id":field}]}),
    );
    assert_eq!(batch["result"].as_array().unwrap().len(), 1);
    let mut process = Command::new(env!("CARGO_BIN_EXE_keepy-cli"))
        .arg("read")
        .env("KEEPY_DATA_DIR", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(process.stdin.take().unwrap(),"{}",json!({"vault_id":vault["id"],"password":"password123","entry_id":entry,"id":field,"raw":true})).unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"line one\nline two\n");
    assert_eq!(output.stderr, [] as [u8; 0]);
    assert!(
        !agent
            .query("tree", &json!({}))
            .to_string()
            .contains("line one")
    );
}

#[test]
fn search_keeps_gui_context_searches_visible_values_and_excludes_masked_values() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Search","password":"password123"}),
    );
    let group = gui.core("add_group", json!({"name":"Production"}))["nodes"][0]["id"].clone();
    let data=gui.core("add_entry",json!({"name":"Server","parent_id":group,"fields":[{"label":"User","value":"visible-demo","kind":"text","masked":false},{"label":"Password","value":"SENSITIVE_ONLY","kind":"secret","masked":true}]}));
    let entry = &data["nodes"][0]["children"][0]["id"];
    let field = &data["nodes"][0]["children"][0]["fields"][1]["id"];
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let hidden = agent.query("search", &json!({"query":"SENSITIVE_ONLY"}));
    assert_eq!(hidden["result"]["match_count"], 0);
    assert_eq!(hidden["result"]["items"].as_array().unwrap().len(), 1);
    let visible = agent.query("search", &json!({"query":"VISIBLE-DEMO"}));
    assert_eq!(visible["result"]["items"].as_array().unwrap().len(), 5);
    assert!(!visible.to_string().contains("visible-demo"));
    assert!(!visible.to_string().contains("SENSITIVE_ONLY"));
    assert_eq!(
        agent.query("search", &json!({"query":"password"}))["result"]["items"][2]["id"],
        *entry
    );
    assert_eq!(
        agent.query("search", &json!({"query":"password"}))["result"]["items"][4]["id"],
        *field
    );
    assert_eq!(
        agent.query("search", &json!({"query":"production","max_items":2}))["result"]["truncated"],
        true
    );
    gui.core("rename_node", json!({"node_id":group,"name":"Продакшн"}));
    assert_eq!(
        agent.query("search", &json!({"query":"продакшн"}))["result"]["match_count"],
        4
    );
    assert_eq!(
        agent.query("search", &json!({"query":"","max_items":0}))["ok"],
        false
    );
}

#[test]
fn tags_filter_fields_inherit_branches_and_validate_encrypted_custom_names() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Tags","password":"password123"}),
    );
    let group = gui.core("add_group", json!({"name":"Folder"}))["nodes"][0]["id"].clone();
    let data=gui.core("add_entry",json!({"name":"Server","parent_id":group,"fields":[{"label":"Username","value":"qa","kind":"text","masked":false},{"label":"Password","value":"SENSITIVE","kind":"secret","masked":true}]}));
    let entry = &data["nodes"][0]["children"][0]["id"];
    let user = &data["nodes"][0]["children"][0]["fields"][0]["id"];
    let password = &data["nodes"][0]["children"][0]["fields"][1]["id"];
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    assert_eq!(
        agent.query("tags_set", &json!({"id":password,"tags":["green"]}))["ok"],
        true
    );
    let filtered = agent.query("search", &json!({"tags":["green"]}));
    assert_eq!(filtered["result"]["items"].as_array().unwrap().len(), 4);
    assert!(!filtered.to_string().contains(user.as_str().unwrap()));
    assert_eq!(
        agent.query("search", &json!({"query":"username","tags":["green"]}))["result"]["match_count"],
        0
    );
    assert_eq!(
        agent.query("tags_set", &json!({"id":entry,"tags":["blue"]}))["ok"],
        true
    );
    assert_eq!(
        agent.query("search", &json!({"tags":["green","blue"]}))["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        agent.query("tags_set", &json!({"id":group,"tags":["red"]}))["ok"],
        true
    );
    assert_eq!(
        agent.query("search", &json!({"tags":["red"]}))["result"]["match_count"],
        4
    );
    assert_eq!(
        agent.query("tag_names_set", &json!({"names":{"green":"Production"}}))["ok"],
        true
    );
    assert_eq!(
        agent.query("tags_get", &json!({}))["result"][3]["name"],
        "Production"
    );
    assert_eq!(
        agent.query("get", &json!({"id":password}))["result"]["tag_labels"],
        json!(["Production (Green)"])
    );
    assert!(
        !std::fs::read_to_string(dir.path().join("config.json"))
            .unwrap()
            .contains("Production")
    );
    assert_eq!(
        agent.query("tag_names_set", &json!({"names":{"green":"Blue"}}))["ok"],
        false
    );
    assert_eq!(
        agent.query("tags_get", &json!({}))["result"][3]["name"],
        "Production"
    );
    assert_eq!(
        agent.query("tags_set", &json!({"id":password,"tags":["green","green"]}))["ok"],
        false
    );
    assert_eq!(
        agent.query("tags_set", &json!({"id":password,"tags":[]}))["ok"],
        true
    );
    assert_eq!(
        agent.query("search", &json!({"tags":["green"]}))["result"]["match_count"],
        0
    );
    assert_eq!(
        agent.query("tag_names_set", &json!({"names":{}}))["ok"],
        true
    );
    assert_eq!(
        agent.query("tags_get", &json!({}))["result"][3]["name"],
        "Green"
    );
}

#[test]
fn ssh_key_management_preserves_references_imports_without_copy_files_and_guards_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Keys","password":"password123"}),
    );
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let private = ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    let added = agent.query(
        "ssh_key_add",
        &json!({"name":"Agent key","private_key":private.as_str()}),
    );
    assert_eq!(added["ok"], true, "{added}");
    let id = &added["result"]["id"];
    let listed = agent.query("ssh_key_list", &json!({}));
    assert!(!listed.to_string().contains("PRIVATE KEY"));
    assert_eq!(listed["result"][0]["id"], *id);
    let entry=agent.query("entry_create",&json!({"name":"Connection","fields":[{"label":"SSH","kind":"ssh","value":"","masked":false,"ssh":{"user":"qa","address":"localhost","key_id":id}}]}))["result"]["id"].clone();
    let blocked = agent.query("ssh_key_delete", &json!({"id":id,"confirm":true}));
    assert_eq!(blocked["error"]["code"], "key_in_use");
    assert!(
        blocked["error"]["message"]
            .as_str()
            .unwrap()
            .contains(entry.as_str().unwrap())
    );
    assert_eq!(
        agent.query("ssh_key_references", &json!({"id":id}))["result"]["total"],
        1
    );
    let renamed = agent.query(
        "ssh_key_update",
        &json!({"id":id,"name":"Renamed","private_key":""}),
    );
    assert_eq!(renamed["result"]["id"], *id);
    assert_eq!(
        renamed["result"]["fingerprint"],
        added["result"]["fingerprint"]
    );
    let replacement =
        ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
    let source = dir.path().join("synthetic-source-key");
    std::fs::write(&source, replacement.as_bytes()).unwrap();
    let replaced = agent.query("ssh_key_update", &json!({"id":id,"source_path":source}));
    assert_eq!(replaced["result"]["id"], *id);
    assert_ne!(
        replaced["result"]["fingerprint"],
        added["result"]["fingerprint"]
    );
    let invalid = agent.query(
        "ssh_key_update",
        &json!({"id":id,"private_key":"MALFORMED_SENSITIVE_INPUT"}),
    );
    assert_eq!(invalid["ok"], false);
    assert!(!invalid.to_string().contains("MALFORMED_SENSITIVE_INPUT"));
    assert_eq!(
        agent.query("ssh_key_list", &json!({}))["result"][0]["fingerprint"],
        replaced["result"]["fingerprint"]
    );
    assert_eq!(
        std::fs::read_to_string(source).unwrap(),
        replacement.as_str()
    );
    agent.query("entry_delete", &json!({"id":entry,"confirm":true}));
    assert_eq!(
        agent.query("ssh_key_delete", &json!({"id":id,"confirm":true}))["result"]["deleted"],
        true
    );
    assert_eq!(agent.query("ssh_key_list", &json!({}))["result"], json!([]));
}

#[test]
#[cfg(unix)]
fn ssh_connection_leases_require_explicit_io_and_release_only_the_clients_agent() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"SSH leases","password":"password123"}),
    );
    let key = ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
        .unwrap()
        .encrypt(&mut SysRng, b"synthetic-passphrase")
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let key = agent.query(
        "ssh_key_add",
        &json!({"name":"Fixture","private_key":key.as_str()}),
    )["result"]["id"]
        .clone();
    let entry=agent.query("entry_create",&json!({"name":"Local fixture","fields":[{"label":"SSH","kind":"ssh","value":"","masked":false,"ssh":{"user":"qa","address":"127.0.0.1","port":1,"key_id":key}}]}))["result"]["id"].clone();
    let rows = agent.query("tree", &json!({}));
    let field = rows["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "field")
        .unwrap()["id"]
        .clone();
    let mut params = json!({"entry_id":entry,"id":field});
    assert_eq!(
        agent.query("ssh_connect", &params)["error"]["code"],
        "io_required"
    );
    params["io"] = json!("external");
    let missing = agent.query("ssh_connect", &params);
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap()
            .contains("passphrase is required")
    );
    params["passphrase"] = json!("wrong-secret");
    let wrong = agent.query("ssh_connect", &params);
    assert_eq!(wrong["ok"], false);
    assert!(!wrong.to_string().contains("wrong-secret"));
    params["passphrase"] = json!("synthetic-passphrase");
    let lease = agent.query("ssh_connect", &params);
    assert_eq!(lease["ok"], true, "{lease}");
    assert!(!lease.to_string().contains("PRIVATE KEY"));
    let argv: Vec<_> = lease["result"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let socket = argv
        .iter()
        .find_map(|arg| arg.strip_prefix("IdentityAgent="))
        .unwrap();
    assert!(std::path::Path::new(socket).exists());
    let listed = Command::new("/usr/bin/ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", socket)
        .output()
        .unwrap();
    assert!(listed.status.success());
    assert_eq!(String::from_utf8(listed.stdout).unwrap().lines().count(), 1);
    let connect = Command::new("/usr/bin/ssh")
        .args([
            "-oBatchMode=yes",
            "-oConnectTimeout=1",
            "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=/dev/null",
        ])
        .args(&argv)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(connect.status.code(), Some(255));
    assert_eq!(agent.query("ssh_connect", &params)["ok"], false);
    agent.query(
        "ssh_finish",
        &json!({"lease_id":lease["result"]["lease_id"]}),
    );
    assert!(!std::path::Path::new(socket).exists());
    let next = agent.query("ssh_connect", &params);
    assert_eq!(next["ok"], true);
    let socket = next["result"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|v| v.as_str().unwrap().strip_prefix("IdentityAgent="))
        .unwrap();
    agent.query("vault_lock", &json!({}));
    assert!(!std::path::Path::new(socket).exists());
    assert!(!gui.core("bootstrap", json!({}))["current"].is_null());
}

#[test]
fn url_actions_require_confirmation_and_reject_invalid_targets_without_launching() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"URLs","password":"password123"}),
    );
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let entry=agent.query("entry_create",&json!({"name":"Fixture","fields":[{"label":"Masked URL","kind":"url","masked":true,"value":"javascript:synthetic-secret"}]}))["result"]["id"].clone();
    let tree = agent.query("tree", &json!({}));
    let field = tree["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "field")
        .unwrap()["id"]
        .clone();
    assert!(!tree.to_string().contains("synthetic-secret"));
    assert_eq!(
        agent.query("url_open", &json!({"entry_id":entry,"id":field}))["error"]["code"],
        "confirmation_required"
    );
    let rejected = agent.query(
        "url_open",
        &json!({"entry_id":entry,"id":field,"confirm":true}),
    );
    assert_eq!(rejected["ok"], false);
    assert!(!rejected.to_string().contains("synthetic-secret"));
    agent.query("vault_lock", &json!({}));
    assert_eq!(
        agent.query(
            "url_open",
            &json!({"entry_id":entry,"id":field,"confirm":true})
        )["ok"],
        false
    );
}

#[test]
#[cfg(unix)]
fn yaml_import_is_atomic_appends_roots_and_redacts_parse_errors() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"YAML","password":"password123"}),
    );
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    agent.query("group_create", &json!({"name":"Existing"}));
    let source = "Разработка:\n  Service:\n    password: synthetic-import-secret\n    base-url: https://example.test\n    note: |\n      Unicode ✓\n      second line\n";
    let imported = agent.query("yaml_import", &json!({"source":source}));
    assert_eq!(imported["ok"], true, "{imported}");
    assert_eq!(imported["result"]["root_count"], 1);
    assert!(!imported.to_string().contains("synthetic-import-secret"));
    let tree = agent.query("tree", &json!({}));
    let rows = tree["result"]["items"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["name"] == "Existing"));
    assert!(
        rows.iter()
            .any(|r| r["kind"] == "secret" && r["masked"] == true)
    );
    assert!(rows.iter().any(|r| r["kind"] == "url"));
    let file = dir.path().join("synthetic-import.yaml");
    std::fs::write(&file, "File:\n  user: synthetic-user\n").unwrap();
    assert_eq!(
        agent.query("yaml_import", &json!({"source_path":file}))["ok"],
        true
    );
    let before = agent.query("tree", &json!({}));
    let bad = agent.query(
        "yaml_import",
        &json!({"source":"password: [synthetic-parse-secret"}),
    );
    assert_eq!(bad["ok"], false);
    assert!(!bad.to_string().contains("synthetic-parse-secret"));
    assert_eq!(agent.query("tree", &json!({})), before);
    let oversized = dir.path().join("oversized.yaml");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        agent.query("yaml_import", &json!({"source_path":oversized}))["error"]["code"],
        "invalid_source"
    );
    assert_eq!(agent.query("tree", &json!({})), before);
    let vaults = dir.path().join("vaults");
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = agent.query("yaml_import", &json!({"source":source}));
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(failed["ok"], false);
    assert_eq!(agent.query("tree", &json!({})), before);
    agent.query("vault_lock", &json!({}));
    assert_eq!(
        agent.query("yaml_import", &json!({"source":source}))["ok"],
        false
    );
}

#[test]
#[cfg(unix)]
fn vault_management_keeps_ids_and_locks_all_old_password_sessions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Original","password":"password123"}),
    );
    gui.core("add_entry", json!({"name":"Preserved","fields":[]}));
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    let mut peer = Agent::unlock(dir.path(), &vault["id"]);
    let before = agent.query("tree", &json!({}));
    let renamed = agent.query("vault_rename", &json!({"name":"Новое имя"}));
    assert_eq!(renamed["result"]["id"], vault["id"]);
    assert_eq!(
        gui.core("bootstrap", json!({}))["vaults"][0]["name"],
        "Новое имя"
    );
    assert_eq!(
        agent.query("vault_rename", &json!({"name":"\n"}))["ok"],
        false
    );
    let change = |current: &str, next: &str, confirmation: &str| json!({"current_password":current,"new_password":next,"confirmation":confirmation});
    for params in [
        change("wrong", "new-password123", "new-password123"),
        change("password123", "password123", "password123"),
        change("password123", "short", "short"),
        change("password123", "new-password123", "mismatch"),
    ] {
        let result = agent.query("vault_password_change", &params);
        assert_eq!(result["ok"], false);
        assert!(!result.to_string().contains("new-password123"));
        assert_eq!(
            agent.query("status", &json!({}))["result"]["authorized"],
            true
        );
    }
    let vaults = dir.path().join("vaults");
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = agent.query(
        "vault_password_change",
        &change("password123", "new-password123", "new-password123"),
    );
    std::fs::set_permissions(&vaults, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(failed["ok"], false);
    assert_eq!(
        agent.query("tree", &json!({}))["result"]["items"][1]["id"],
        before["result"]["items"][1]["id"]
    );
    let result = agent.query(
        "vault_password_change",
        &change("password123", "new-password123", "new-password123"),
    );
    assert_eq!(result["ok"], true);
    assert_eq!(
        agent.query("status", &json!({}))["result"]["authorized"],
        false
    );
    assert_eq!(peer.query("tree", &json!({}))["ok"], false);
    let old = gui.send(
        &json!({"id":1,"command":"unlock_vault","vault_id":vault["id"],"password":"password123"}),
    );
    assert!(old.get("error").is_some());
    let reopened = gui.core(
        "unlock_vault",
        json!({"vault_id":vault["id"],"password":"new-password123"}),
    );
    assert_eq!(
        reopened["nodes"][0]["id"],
        before["result"]["items"][1]["id"]
    );
}

#[test]
#[cfg(unix)]
fn preferences_patch_preserves_desktop_values_and_vault_tray_tags_are_independent() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Prefs","password":"password123"}),
    );
    gui.core("update_settings",json!({"settings":{"autostart":true,"appearance":"dark","liquid_glass":false,"auto_lock_seconds":300,"desktop_idle_lock_enabled":false,"clipboard_clear_seconds":30,"lock_on_computer_lock":false}}));
    let mut agent = Agent::unlock(dir.path(), &vault["id"]);
    assert_eq!(
        agent.query("preferences_get", &json!({}))["result"]["local_shared"]["auto_lock_seconds"],
        300
    );
    assert_eq!(
        agent.query("preferences_update", &json!({"clipboard_clear_seconds":5}))["ok"],
        true
    );
    let settings = gui.core("bootstrap", json!({}))["settings"].clone();
    assert_eq!(settings["appearance"], "dark");
    assert_eq!(settings["autostart"], true);
    assert_eq!(settings["liquid_glass"], false);
    assert_eq!(settings["lock_on_computer_lock"], false);
    assert_eq!(settings["desktop_idle_lock_enabled"], false);
    assert_eq!(settings["auto_lock_seconds"], 300);
    for params in [
        json!({"auto_lock_seconds":59}),
        json!({"clipboard_clear_seconds":3601}),
        json!({"auto_lock_seconds":null}),
        json!({"desktop_idle_lock_enabled":false}),
        json!({"appearance":"light"}),
    ] {
        assert_eq!(agent.query("preferences_update", &params)["ok"], false);
    }
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = agent.query("preferences_update", &json!({"auto_lock_seconds":60}));
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(failed["ok"], false);
    assert_eq!(gui.core("bootstrap", json!({}))["settings"], settings);
    assert_eq!(
        agent.query("tray_tags_set", &json!({"tags":["green","blue"]}))["ok"],
        true
    );
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["tray_tags"],
        json!(["green", "blue"])
    );
    let second = gui.core(
        "create_vault",
        json!({"name":"Second","password":"password123"}),
    );
    let mut other = Agent::unlock(dir.path(), &second["id"]);
    assert_eq!(
        other.query("preferences_get", &json!({}))["result"]["tray_tags"],
        json!([])
    );
    assert_eq!(
        agent.query("preferences_get", &json!({}))["result"]["tray_tags"],
        json!(["green", "blue"])
    );
    agent.query("vault_lock", &json!({}));
    assert_eq!(agent.query("preferences_get", &json!({}))["ok"], false);
}

fn machine(pipe: &mut Pipe, command: &str, params: Value) -> Value {
    let mut request = json!({"version":1,"id":1,"command":command});
    request["params"] = params;
    pipe.send(&request)
}
fn verify_consent_write_and_denial(
    ui: &mut Pipe,
    agent: &mut Agent,
    stranger: &mut Pipe,
    vault: &Value,
    field: &Value,
) {
    // A new request uses the same pipe but cannot reuse the old grant/token.
    let write = json!({"vault_id":vault["id"],"scope":{"operation":"write","resources":[vault["id"]]},"lifetime_seconds":60,"label":"Synthetic writer"});
    let requested = machine(&mut agent.pipe, "access_request", write);
    let next = requested["result"]["request_id"].clone();
    assert!(next.is_string(), "{requested}");
    ui.core("access_decide", json!({"request_id":next,"approve":true}));
    agent.auth =
        machine(&mut agent.pipe, "access_status", json!({"request_id":next}))["result"].clone();
    assert_eq!(
        agent.query("group_create", &json!({"name":"Approved write"}))["ok"],
        true
    );
    ui.core("lock_vault", json!({}));
    assert_eq!(agent.query("tree", &json!({}))["ok"], false);
    assert_eq!(
        machine(&mut agent.pipe, "access_status", json!({"request_id":next}))["result"]["state"],
        "expired"
    );
    let requested = machine(
        stranger,
        "access_request",
        json!({"vault_id":vault["id"],"scope":{"operation":"read","resources":[field]},"lifetime_seconds":30,"label":"Denied agent"}),
    );
    let denied = requested["result"]["request_id"].clone();
    ui.core(
        "access_decide",
        json!({"request_id":denied,"approve":false}),
    );
    assert_eq!(
        machine(stranger, "access_status", json!({"request_id":denied}))["result"]["state"],
        "denied"
    );
}

#[test]
fn agents_receive_only_explicit_connection_bound_consent_and_can_be_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let mut ui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = ui.core(
        "create_vault",
        json!({"name":"Consent","password":"password123"}),
    );
    let data=ui.core("add_entry",json!({"name":"Fixture","fields":[{"label":"Approved","kind":"secret","masked":true,"value":"approved-synthetic"},{"label":"Unrelated","kind":"text","masked":false,"value":"unrelated-synthetic"}]}));
    let entry = data["nodes"][0]["id"].clone();
    let field = data["nodes"][0]["fields"][0]["id"].clone();
    let unrelated = data["nodes"][0]["fields"][1]["id"].clone();
    let mut pipe = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let params = json!({"vault_id":vault["id"],"scope":{"operation":"read","resources":[field]},"lifetime_seconds":60,"label":"Synthetic agent (unverified)","approval_channel":"gui"});
    assert_eq!(
        machine(&mut pipe, "access_request", params.clone())["result"]["state"],
        "unavailable"
    );
    assert_eq!(
        machine(&mut pipe, "status", json!({}))["result"]["authorized"],
        false
    );
    ui.core("access_ui_poll", json!({}));
    let pending = machine(&mut pipe, "access_request", params);
    assert_eq!(pending["result"]["state"], "pending", "{pending}");
    let request = pending["result"]["request_id"].clone();
    let mut stranger = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    assert_eq!(
        machine(
            &mut stranger,
            "access_status",
            json!({"request_id":request})
        )["ok"],
        false
    );
    assert_eq!(
        machine(
            &mut pipe,
            "field_value",
            json!({"entry_id":entry,"id":field})
        )["ok"],
        false
    );
    let shown = ui.core("access_ui_poll", json!({}));
    assert!(!shown.to_string().contains("password123"));
    assert!(!shown.to_string().contains("approved-synthetic"));
    ui.core(
        "access_decide",
        json!({"request_id":request,"approve":true}),
    );
    let receipt = machine(&mut pipe, "access_status", json!({"request_id":request}));
    assert_eq!(receipt["result"]["state"], "approved");
    assert!(receipt["result"]["session"].is_string());
    assert!(!receipt.to_string().contains("wrapping_key"));
    let mut agent = Agent {
        pipe,
        auth: receipt["result"].clone(),
    };
    let tree = agent.query("tree", &json!({}));
    assert!(!tree.to_string().contains("Unrelated"));
    assert!(!tree.to_string().contains("approved-synthetic"));
    assert_eq!(
        agent.query("field_value", &json!({"entry_id":entry,"id":field}))["result"]["value"],
        "approved-synthetic"
    );
    assert_eq!(
        agent.query("field_value", &json!({"entry_id":entry,"id":unrelated}))["ok"],
        false
    );
    assert_eq!(
        agent.query(
            "field_update",
            &json!({"entry_id":entry,"id":field,"patch":{"value":"forbidden"}})
        )["ok"],
        false
    );
    assert_eq!(agent.query("vault_password_change",&json!({"current_password":"password123","new_password":"new-password123","confirmation":"new-password123"}))["ok"],false);
    let replay =
        ui.send(&json!({"id":1,"command":"access_decide","request_id":request,"approve":true}));
    assert!(replay.get("error").is_some());
    ui.core("access_revoke", json!({"request_id":request}));
    assert_eq!(
        agent.query("field_value", &json!({"entry_id":entry,"id":field}))["ok"],
        false
    );
    assert_eq!(
        machine(
            &mut agent.pipe,
            "access_status",
            json!({"request_id":request})
        )["result"]["state"],
        "revoked"
    );
    verify_consent_write_and_denial(&mut ui, &mut agent, &mut stranger, &vault, &field);
}
#[test]
fn raw_service_grants_cannot_bypass_field_scope_or_reuse_disconnected_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut ui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = ui.core(
        "create_vault",
        json!({"name":"Raw consent","password":"password123"}),
    );
    let data=ui.core("add_entry",json!({"name":"Fixture","fields":[{"label":"One","kind":"text","value":"one-synthetic","masked":false},{"label":"Two","kind":"secret","value":"two-synthetic","masked":true}]}));
    let entry = &data["nodes"][0]["id"];
    let first = &data["nodes"][0]["fields"][0]["id"];
    let second = &data["nodes"][0]["fields"][1]["id"];
    ui.core("access_ui_poll", json!({}));
    let mut raw = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let requested=raw.core("access_request",json!({"vault_id":vault["id"],"scope":{"operation":"read","resources":[first]},"lifetime_seconds":60,"label":"Raw fixture"}));
    let id = &requested["request_id"];
    ui.core("access_decide", json!({"request_id":id,"approve":true}));
    let metadata = raw.core("bootstrap", json!({}));
    assert!(!metadata.to_string().contains("one-synthetic"));
    assert!(!metadata.to_string().contains("Two"));
    for command in [
        json!({"command":"reveal_field","entry_id":entry,"field_id":second}),
        json!({"command":"add_group","name":"Bypass"}),
        json!({"command":"access_ui_poll"}),
        json!({"command":"read_fields","vault_id":vault["id"],"fields":[[entry,second]]}),
    ] {
        let mut request = command;
        request["id"] = json!(1);
        assert!(raw.send(&request).get("error").is_some());
    }
    assert_eq!(
        raw.core(
            "read_fields",
            json!({"vault_id":vault["id"],"fields":[[entry,first]]})
        )[0]["value"],
        "one-synthetic"
    );
    drop(raw);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let rows = ui.core("access_ui_poll", json!({}));
        if rows[0]["state"] == "expired" {
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[test]
fn conditional_gui_saves_cannot_erase_new_cli_data_or_security_preferences() {
    let dir = tempfile::tempdir().unwrap();
    let mut gui = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = gui.core(
        "create_vault",
        json!({"name":"Concurrent","password":"password123"}),
    );
    let before=gui.core("add_entry",json!({"name":"Original","fields":[{"label":"Saved","kind":"text","value":"saved-synthetic","masked":false}]}));
    let entry = before["nodes"][0]["id"].clone();
    let mut cli = Agent::unlock(dir.path(), &vault["id"]);
    assert_eq!(cli.query("field_create",&json!({"entry_id":entry,"patch":{"label":"Concurrent","kind":"secret","value":"new-synthetic"}}))["ok"],true);
    let latest = gui.core("bootstrap", json!({}))["current"].clone();
    assert_ne!(before["revision"], latest["revision"]);
    let failed=gui.send(&json!({"id":1,"command":"update_entry","entry_id":entry,"name":"Stale","fields":before["nodes"][0]["fields"],"expected_revision":before["revision"]}));
    assert!(failed["error"].as_str().unwrap().contains("draft was kept"));
    assert!(!failed.to_string().contains("new-synthetic"));
    assert_eq!(gui.core("bootstrap", json!({}))["current"], latest);
    let mut fresh_fields = latest["nodes"][0]["fields"].clone();
    fresh_fields[1]["value"] = json!("new-synthetic");
    let fresh=gui.core("update_entry",json!({"entry_id":entry,"name":"Fresh","fields":fresh_fields,"expected_revision":latest["revision"]}));
    assert_eq!(fresh["nodes"][0]["fields"].as_array().unwrap().len(), 2);
    let key = synthetic_key(&mut gui);
    let key_base = gui.core("bootstrap", json!({}))["current"].clone();
    cli.query("ssh_key_update", &json!({"id":key,"name":"New key name"}));
    let failed=gui.send(&json!({"id":1,"command":"delete_ssh_key","key_id":key,"expected_revision":key_base["revision"]}));
    assert!(failed.get("error").is_some());
    assert_eq!(
        gui.core("bootstrap", json!({}))["current"]["ssh_keys"][0]["name"],
        "New key name"
    );
    let settings = gui.core("bootstrap", json!({}))["settings"].clone();
    cli.query("preferences_update", &json!({"clipboard_clear_seconds":5}));
    let mut draft = settings.clone();
    draft["appearance"] = json!("dark");
    let failed = gui.send(
        &json!({"id":1,"command":"update_settings","settings":draft,"expected_settings":settings}),
    );
    assert!(failed.get("error").is_some());
    let current = gui.core("bootstrap", json!({}))["settings"].clone();
    assert_eq!(current["clipboard_clear_seconds"], 5);
    assert_eq!(current["appearance"], settings["appearance"]);
    let mut updated = current.clone();
    updated["appearance"] = json!("dark");
    gui.core(
        "update_settings",
        json!({"settings":updated,"expected_settings":current}),
    );
    assert_eq!(
        gui.core("bootstrap", json!({}))["settings"]["clipboard_clear_seconds"],
        5
    );
}

#[test]
fn cli_approval_without_gui_enforces_metadata_scope_and_human_lifetime() {
    let dir = tempfile::tempdir().unwrap();
    let mut setup = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = setup.core(
        "create_vault",
        json!({"name":"CLI consent","password":"password123"}),
    )["id"]
        .clone();
    let key = synthetic_key(&mut setup);
    let data = setup.core("add_entry", json!({"name":"Server","fields":[
        {"label":"Password","kind":"secret","masked":true,"value":"metadata-must-hide-this"},
        {"label":"SSH","kind":"ssh","masked":false,"value":"","ssh":{"user":"private-user","address":"private-host","port":22,"key_id":key}}
    ]}));
    let entry = &data["nodes"][0]["id"];
    let field = &data["nodes"][0]["fields"][0]["id"];
    setup.core("lock_vault", json!({}));
    let mut pipe = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let pending = machine(
        &mut pipe,
        "access_request",
        json!({"vault_id":vault,"scope":{"operation":"metadata","resources":[vault]},"lifetime_seconds":60,"label":"Metadata agent"}),
    );
    assert_eq!(pending["result"]["state"], "pending");
    assert_eq!(pending["result"]["approval_channel"], "cli");
    let id = &pending["result"]["request_id"];
    let mut human = Agent::unlock(dir.path(), &vault);
    // Entering the password alone never approves the pending request.
    assert_eq!(
        machine(&mut pipe, "access_status", json!({"request_id":id}))["result"]["state"],
        "pending"
    );
    assert_eq!(
        human.query("access_list", &json!({}))["result"][0]["request_id"],
        *id
    );
    assert_eq!(
        human.query("access_decide", &json!({"request_id":id,"approve":true}))["ok"],
        true
    );
    let receipt = machine(&mut pipe, "access_status", json!({"request_id":id}));
    let mut agent = Agent {
        pipe,
        auth: receipt["result"].clone(),
    };
    let tree = agent.query("tree", &json!({}));
    assert!(tree.to_string().contains("Password"));
    for hidden in [
        "metadata-must-hide-this",
        "private-user",
        "private-host",
        key.as_str().unwrap(),
    ] {
        assert!(!tree.to_string().contains(hidden), "{tree}");
    }
    for (command, params) in [
        ("field_value", json!({"entry_id":entry,"id":field})),
        ("group_create", json!({"name":"Denied"})),
        ("access_list", json!({})),
        ("access_decide", json!({"request_id":id,"approve":true})),
        ("access_revoke", json!({"request_id":id})),
    ] {
        assert_eq!(agent.query(command, &params)["ok"], false, "{command}");
    }
    assert_eq!(agent.query("ssh_key_list", &json!({}))["result"], json!([]));
    drop(human);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let response = machine(&mut agent.pipe, "access_status", json!({"request_id":id}));
        if response["result"]["state"] == "expired" {
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert_eq!(agent.query("tree", &json!({}))["ok"], false);
    // A raw core caller cannot bypass the metadata-only scope either.
    let mut raw = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let requested = raw.core("access_request",json!({"vault_id":vault,"scope":{"operation":"metadata","resources":[vault]},"lifetime_seconds":60,"label":"Raw metadata"}));
    let mut human = Agent::unlock(dir.path(), &vault);
    human.query(
        "access_decide",
        &json!({"request_id":requested["request_id"],"approve":true}),
    );
    let view = raw.core("bootstrap", json!({}));
    assert_eq!(view["current"]["ssh_keys"], json!([]));
    for hidden in ["metadata-must-hide-this", "private-user", "private-host"] {
        assert!(!view.to_string().contains(hidden));
    }
    for request in [
        json!({"id":1,"command":"read_fields","vault_id":vault,"fields":[[entry,field]]}),
        json!({"id":1,"command":"reveal_field","entry_id":entry,"field_id":field}),
        json!({"id":1,"command":"access_ui_poll"}),
    ] {
        assert!(raw.send(&request).get("error").is_some());
    }
}

#[test]
fn reusable_grants_survive_issuer_exit_and_enforce_each_claim_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = core.core(
        "create_vault",
        json!({"name":"Reusable","password":"password123"}),
    )["id"]
        .clone();
    let data=core.core("add_entry",json!({"name":"Fixture","fields":[{"label":"Allowed","kind":"secret","masked":true,"value":"retained-synthetic"},{"label":"Other","kind":"text","masked":false,"value":"unrelated-synthetic"}]}));
    let entry = &data["nodes"][0]["id"];
    let field = &data["nodes"][0]["fields"][0]["id"];
    let other = &data["nodes"][0]["fields"][1]["id"];
    let mut human = Agent::unlock(dir.path(), &vault);
    let issued=human.query("access_grant_create",&json!({"scope":{"operation":"read","resources":[field]},"lifetime_seconds":120,"label":"Reusable fixture"}));
    assert_eq!(issued["ok"], true, "{issued}");
    assert!(issued["result"].get("token").is_none());
    let file = &issued["result"]["grant_file"];
    let id = &issued["result"]["grant_id"];
    let path = std::path::Path::new(file.as_str().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let document = std::fs::read_to_string(path).unwrap();
    for hidden in [
        "password123",
        "retained-synthetic",
        "unrelated-synthetic",
        "wrapping_key",
    ] {
        assert!(!document.contains(hidden));
    }
    drop(human);
    drop(core);
    // The broker normally exits after 3 seconds without connected clients.
    std::thread::sleep(std::time::Duration::from_secs(4));
    let claim = |pipe: &mut Pipe| machine(pipe, "access_claim", json!({"grant_file":file}));
    let mut first = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let auth = claim(&mut first);
    assert_eq!(auth["ok"], true, "{auth}");
    assert_eq!(auth["result"]["expires_at"], issued["result"]["expires_at"]);
    let mut agent = Agent {
        pipe: first,
        auth: auth["result"].clone(),
    };
    assert_eq!(
        agent.query("field_value", &json!({"entry_id":entry,"id":field}))["result"]["value"],
        "retained-synthetic"
    );
    assert_eq!(
        agent.query("field_value", &json!({"entry_id":entry,"id":other}))["ok"],
        false
    );
    for (command, params) in [
        (
            "access_grant_create",
            json!({"scope":{"operation":"write","resources":[vault]},"lifetime_seconds":120,"label":"Denied"}),
        ),
        ("access_grant_list", json!({})),
        ("access_grant_revoke", json!({"all":true})),
    ] {
        assert_eq!(agent.query(command, &params)["ok"], false);
    }
    let mut second = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let auth2 = claim(&mut second);
    assert_eq!(auth2["ok"], true);
    assert_ne!(auth2["result"]["session"], auth["result"]["session"]);
    let mut other_agent = Agent {
        pipe: second,
        auth: auth2["result"].clone(),
    };
    agent.query(
        "access_cancel",
        &json!({"request_id":auth["result"]["request_id"]}),
    );
    assert_eq!(
        other_agent.query("field_value", &json!({"entry_id":entry,"id":field}))["ok"],
        true
    );
    let mut human = Agent::unlock(dir.path(), &vault);
    assert_eq!(
        human.query("access_grant_list", &json!({}))["result"][0]["grant_id"],
        *id
    );
    human.query("access_grant_revoke", &json!({"grant_id":id}));
    assert_eq!(
        other_agent.query("field_value", &json!({"entry_id":entry,"id":field}))["ok"],
        false
    );
    assert_eq!(claim(&mut agent.pipe)["ok"], false);
    assert_invalid_grant_files(&mut agent, path, file);
}

fn assert_invalid_grant_files(agent: &mut Agent, path: &std::path::Path, file: &Value) {
    #[cfg(windows)]
    let _ = file;
    // A malformed/wrong token and a publicly readable file fail closed.
    let wrong = path.with_file_name("wrong.json");
    std::fs::write(
        &wrong,
        r#"{"token":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        machine(&mut agent.pipe, "access_claim", json!({"grant_file":wrong}))["ok"],
        false
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            machine(&mut agent.pipe, "access_claim", json!({"grant_file":file}))["error"]["code"],
            "invalid_grant_file"
        );
    }
}

#[test]
fn explicit_human_lock_revokes_retained_access_without_locking_other_humans() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let vault = core.core(
        "create_vault",
        json!({"name":"Lock retained","password":"password123"}),
    )["id"]
        .clone();
    let mut human = Agent::unlock(dir.path(), &vault);
    let issued=human.query("access_grant_create",&json!({"scope":{"operation":"metadata","resources":[vault]},"lifetime_seconds":60,"label":"Lock fixture"}));
    let mut pipe = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let receipt = machine(
        &mut pipe,
        "access_claim",
        json!({"grant_file":issued["result"]["grant_file"]}),
    );
    assert_eq!(receipt["ok"], true, "{receipt}");
    let mut agent = Agent {
        pipe,
        auth: receipt["result"].clone(),
    };
    assert_eq!(human.query("vault_lock", &json!({}))["ok"], true);
    assert_eq!(agent.query("tree", &json!({}))["ok"], false);
    assert!(core.core("bootstrap", json!({}))["current"].is_object());
    assert_eq!(
        machine(
            &mut agent.pipe,
            "access_claim",
            json!({"grant_file":issued["result"]["grant_file"]})
        )["ok"],
        false
    );
}

struct SshReadFixture {
    vault: Value,
    entry: Value,
    field: Value,
    other: Value,
    key: Value,
    document: String,
}
fn ssh_read_fixture(core: &mut Pipe) -> SshReadFixture {
    let vault = core.core(
        "create_vault",
        json!({"name":"SSH export","password":"password123"}),
    )["id"]
        .clone();
    let private = ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
        .unwrap()
        .encrypt(&mut SysRng, "synthetic-key-passphrase")
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap();
    let document = private.trim().to_owned();
    let keys = core.core(
        "add_ssh_key",
        json!({"name":"Encrypted synthetic key","private_key":private.as_str()}),
    );
    let key = keys["ssh_keys"][0]["id"].clone();
    let other_private =
        ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
    let keys = core.core(
        "add_ssh_key",
        json!({"name":"Unrelated synthetic key","private_key":other_private.as_str()}),
    );
    let other_key = keys["ssh_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] != key)
        .unwrap()["id"]
        .clone();
    let data=core.core("add_entry",json!({"name":"SSH fixture","fields":[
        {"label":"Approved SSH","kind":"ssh","value":"","masked":false,"ssh":{"user":"qa","address":"example.invalid","port":2222,"key_id":key}},
        {"label":"Other SSH","kind":"ssh","value":"","masked":false,"ssh":{"user":"other","address":"unrelated.invalid","key_id":other_key}}
    ]}));
    SshReadFixture {
        vault,
        entry: data["nodes"][0]["id"].clone(),
        field: data["nodes"][0]["fields"][0]["id"].clone(),
        other: data["nodes"][0]["fields"][1]["id"].clone(),
        key,
        document,
    }
}
#[test]
fn approved_ssh_reads_export_only_the_referenced_stored_key_and_end_on_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let mut human = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let fixture = ssh_read_fixture(&mut human);
    let f = &fixture;
    let mut pipe = Pipe::start(env!("CARGO_BIN_EXE_keepy-cli"), dir.path(), &["session"]);
    let request=machine(&mut pipe,"access_request",json!({"vault_id":f.vault,"scope":{"operation":"read","resources":[f.field]},"lifetime_seconds":60,"label":"SSH read fixture"}))["result"]["request_id"].clone();
    human.core(
        "access_decide",
        json!({"request_id":request,"approve":true}),
    );
    let auth = machine(&mut pipe, "access_status", json!({"request_id":request}))["result"].clone();
    let mut agent = Agent { pipe, auth };
    let response = agent.query("ssh_credential", &json!({"entry_id":f.entry,"id":f.field}));
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(
        response["result"]["connection"],
        json!({"user":"qa","address":"example.invalid","port":2222,"key_id":f.key})
    );
    assert_eq!(response["result"]["key"]["private_key"], f.document);
    assert_eq!(response["result"]["key"]["id"], f.key);
    assert_eq!(response["result"]["key"]["encrypted"], true);
    assert!(
        ssh_key::PrivateKey::from_openssh(
            response["result"]["key"]["private_key"].as_str().unwrap()
        )
        .unwrap()
        .is_encrypted()
    );
    assert!(
        !agent
            .query("tree", &json!({}))
            .to_string()
            .contains("PRIVATE KEY")
    );
    assert!(
        !agent
            .query("field_value", &json!({"entry_id":f.entry,"id":f.field}))
            .to_string()
            .contains("PRIVATE KEY")
    );
    assert_eq!(agent.query("ssh_key_list", &json!({}))["result"], json!([]));
    for params in [
        json!({"entry_id":f.entry,"id":f.other}),
        json!({"entry_id":f.entry,"id":f.field,"key_id":f.key}),
    ] {
        let denied = agent.query("ssh_credential", &params);
        assert_eq!(denied["ok"], false);
        assert!(!denied.to_string().contains("PRIVATE KEY"));
    }
    human.core("access_revoke", json!({"request_id":request}));
    assert_eq!(
        agent.query("ssh_credential", &json!({"entry_id":f.entry,"id":f.field}))["ok"],
        false
    );
}
#[test]
fn raw_ssh_exports_enforce_field_scope_metadata_only_and_password_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut human = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    let f = ssh_read_fixture(&mut human);
    let mut raw = Pipe::start(env!("CARGO_BIN_EXE_keepy-core"), dir.path(), &[]);
    for operation in ["metadata", "read"] {
        let resources = if operation == "metadata" {
            json!([f.vault])
        } else {
            json!([f.field])
        };
        let pending=raw.core("access_request",json!({"vault_id":f.vault,"scope":{"operation":operation,"resources":resources},"lifetime_seconds":60,"label":"Raw SSH fixture"}));
        human.core(
            "access_decide",
            json!({"request_id":pending["request_id"],"approve":true}),
        );
        let request = json!({"id":1,"command":"read_ssh_credential","vault_id":f.vault,"entry_id":f.entry,"field_id":f.field});
        let response = raw.send(&request);
        if operation == "metadata" {
            assert!(response.get("error").is_some());
            assert!(
                !raw.core("bootstrap", json!({}))
                    .to_string()
                    .contains("example.invalid")
            );
            raw.core("access_cancel", json!({"request_id":pending["request_id"]}));
        } else {
            assert_eq!(response["result"]["key"]["private_key"], f.document);
            for request in [
                json!({"id":1,"command":"read_ssh_credential","vault_id":f.vault,"entry_id":f.entry,"field_id":f.other}),
                json!({"id":1,"command":"prepare_ssh","entry_id":f.entry,"field_id":f.field}),
            ] {
                assert!(raw.send(&request).get("error").is_some());
            }
            let override_key=raw.core("read_ssh_credential",json!({"vault_id":f.vault,"entry_id":f.entry,"field_id":f.field,"key_id":uuid::Uuid::new_v4()}));
            assert_eq!(override_key["key"]["id"], f.key);
            human.core("change_master_password",json!({"vault_id":f.vault,"current_password":"password123","new_password":"new-password123","confirmation":"new-password123"}));
            let response = raw.send(&request);
            assert!(response.get("error").is_some());
            assert!(!response.to_string().contains("PRIVATE KEY"));
        }
    }
}
