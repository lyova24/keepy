//! Local terminal and pipe clients of the same application service as the GUI.
mod access;
mod actions;
mod fields;
mod filter;
mod import;
mod keys;
mod manage;
mod moves;
mod nodes;
mod preferences;
mod run;
mod secrets;
mod tags;
mod terminal;
pub(crate) mod tree;

use crate::{app::AppError, broker::Remote, storage::StorageError};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, IsTerminal, Write};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const API_VERSION: u16 = 1;
const MAX_REQUEST: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Error {
    code: &'static str,
    message: String,
    exit: u8,
}
impl Error {
    fn new(code: &'static str, message: impl Into<String>, exit: u8) -> Self {
        Self {
            code,
            message: message.into(),
            exit,
        }
    }
    fn invalid() -> Self {
        Self::new(
            "invalid_request",
            "Invalid request; see keepy-cli capabilities.",
            2,
        )
    }
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::new(
            "io_error",
            "Input/output failed; check terminal, pipe or file permissions.",
            5,
        )
    }
}
impl From<StorageError> for Error {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::AlreadyRunning => Self::new(
                "storage_busy",
                "An older Keepy process owns this data directory. Quit that version and retry with matching GUI and CLI versions.",
                4,
            ),
            _ => Self::new(
                "storage_error",
                "Cannot open or persist Keepy data. Check permissions, free space and data-directory migration conflicts.",
                5,
            ),
        }
    }
}
impl From<AppError> for Error {
    fn from(error: AppError) -> Self {
        match error {
            AppError::Storage(e) => e.into(),
            AppError::Locked => Self::new(
                "locked",
                "Unlock the intended vault in this CLI session first.",
                3,
            ),
            AppError::Crypto(_) => Self::new(
                "authentication_failed",
                "Cannot unlock this vault; check the password and vault integrity.",
                3,
            ),
            AppError::Model(_) => Self::new("validation_failed", error.to_string(), 2),
            AppError::Import(_) => Self::new(
                "invalid_import",
                "The YAML document is invalid or unsupported.",
                2,
            ),
            _ => Self::new("operation_failed", error.to_string(), 2),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u16,
    id: u64,
    command: String,
    #[serde(default)]
    params: Value,
    vault_id: Option<Uuid>,
    session: Option<Uuid>,
}

pub(super) struct Sensitive(pub Value);
impl Drop for Sensitive {
    fn drop(&mut self) {
        clear_json(&mut self.0);
    }
}
fn clear_json(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(clear_json),
        Value::Object(o) => o.values_mut().for_each(clear_json),
        _ => {}
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        clear_json(&mut self.params);
    }
}

pub(super) struct Client {
    remote: Remote,
    authorization: Option<(Uuid, Uuid)>,
    selected_vault: Option<Uuid>,
    selected_node: Option<Uuid>,
    query: Zeroizing<String>,
    tag_filters: Vec<String>,
    passive: bool,
    last_touch: std::time::Instant,
}
impl Client {
    fn open() -> Result<Self, Error> {
        Ok(Self {
            remote: Remote::connect()?,
            authorization: None,
            selected_vault: None,
            selected_node: None,
            query: Zeroizing::new(String::new()),
            tag_filters: Vec::new(),
            passive: false,
            last_touch: std::time::Instant::now(),
        })
    }
    fn backend(&mut self, command: &str, params: &Value) -> Result<Value, Error> {
        self.remote.request(command, params)?.map_err(|message| {
            let (code, exit) = if message == "a vault must be unlocked first" {
                ("locked", 3)
            } else if message == "the password is incorrect or the vault is damaged" {
                ("authentication_failed", 3)
            } else {
                ("operation_failed", 2)
            };
            Error::new(code, message, exit)
        })
    }
    fn authorize(&mut self, request: &Request) -> Result<Uuid, Error> {
        let snapshot = Sensitive(self.backend("bootstrap", &json!({}))?);
        let current = snapshot.0["current"]
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok());
        if current.is_none() {
            self.authorization = None;
            self.selected_node = None;
            self.query.zeroize();
            self.tag_filters.clear();
        }
        match self.authorization {
            Some((vault, token))
                if request.vault_id == Some(vault)
                    && request.session == Some(token)
                    && current == Some(vault) =>
            {
                Ok(vault)
            }
            _ => Err(Error::new(
                "unauthorized_session",
                "Use this connection's current vault_id and session token from vault_unlock or vault_create.",
                3,
            )),
        }
    }
    fn select_vault(&mut self, params: &Value) -> Result<Uuid, Error> {
        check_keys(params, &["vault_id", "name"])?;
        let snapshot = Sensitive(self.backend("bootstrap", &json!({}))?);
        let vaults = snapshot.0["vaults"].as_array().ok_or_else(Error::invalid)?;
        if ["vault_id", "name"]
            .iter()
            .any(|key| params.get(key).is_some_and(|v| !v.is_string()))
        {
            return Err(Error::invalid());
        }
        let explicit = params.get("vault_id").and_then(Value::as_str);
        let name = params.get("name").and_then(Value::as_str);
        if explicit.is_some() && name.is_some() {
            return Err(Error::invalid());
        }
        let target = if let Some(id) = explicit {
            Uuid::parse_str(id).map_err(|_| Error::invalid())?
        } else if let Some(name) = name {
            let matching: Vec<_> = vaults
                .iter()
                .filter(|v| {
                    v["name"]
                        .as_str()
                        .is_some_and(|n| n.to_lowercase() == name.trim().to_lowercase())
                })
                .collect();
            if matching.len() != 1 {
                return Err(Error::new(
                    "ambiguous_or_missing_vault",
                    "Use a vault UUID from vault_list.",
                    2,
                ));
            }
            Uuid::parse_str(matching[0]["id"].as_str().ok_or_else(Error::invalid)?)
                .map_err(|_| Error::invalid())?
        } else {
            self.selected_vault.ok_or_else(|| {
                Error::new(
                    "vault_required",
                    "Select a vault first or supply vault_id.",
                    2,
                )
            })?
        };
        if !vaults
            .iter()
            .any(|v| v["id"].as_str().is_some_and(|s| s == target.to_string()))
        {
            return Err(Error::new(
                "vault_not_found",
                "Use a vault UUID from vault_list.",
                2,
            ));
        }
        Ok(target)
    }
    fn authentication_result(&mut self, view: &Value) -> Result<Value, Error> {
        let vault = Uuid::parse_str(view["id"].as_str().ok_or_else(Error::invalid)?)
            .map_err(|_| Error::invalid())?;
        let token = Uuid::new_v4();
        self.authorization = Some((vault, token));
        self.selected_vault = Some(vault);
        Ok(json!({"vault_id":vault,"session":token,"unlocked":true}))
    }
    fn execute(&mut self, request: &Request) -> Result<Value, Error> {
        let result = self.execute_inner(request);
        if result.is_ok()
            && !self.passive
            && !matches!(
                request.command.as_str(),
                "status"
                    | "capabilities"
                    | "vault_list"
                    | "preferences_get"
                    | "access_request"
                    | "access_status"
                    | "access_cancel"
            )
        {
            let _ = self.record_activity();
        }
        result
    }
    fn record_activity(&mut self) -> Result<(), Error> {
        if self.authorization.is_some()
            && self.last_touch.elapsed() >= std::time::Duration::from_secs(1)
        {
            self.backend("touch", &json!({}))?;
            self.last_touch = std::time::Instant::now();
        }
        Ok(())
    }
    fn poll(&mut self, command: &str, params: Value) -> Result<Value, Error> {
        self.passive = true;
        let result = self.request(command, params);
        self.passive = false;
        result
    }
    fn execute_inner(&mut self, request: &Request) -> Result<Value, Error> {
        if request.version != API_VERSION {
            return Err(Error::new(
                "unsupported_version",
                "Use protocol version 1.",
                2,
            ));
        }
        if request.vault_id.is_some() != request.session.is_some() {
            return Err(Error::invalid());
        }
        if !request.params.is_null() && !request.params.is_object() {
            return Err(Error::invalid());
        }
        match request.command.as_str() {
            "access_grant_create"
            | "access_grant_list"
            | "access_grant_revoke"
            | "access_claim" => access::grants(self, request),
            "access_request" | "access_status" | "access_cancel" => access::execute(self, request),
            "access_list" | "access_decide" | "access_revoke" => access::manage(self, request),
            "preferences_get" | "preferences_update" | "tray_tags_set" => {
                preferences::execute(self, request)
            }
            "activity" => {
                check_keys(&request.params, &[])?;
                self.authorize(request)?;
                Ok(Value::Null)
            }
            "vault_rename" | "vault_password_change" => manage::execute(self, request),
            "yaml_import" => import::execute(self, request),
            "ssh_connect" | "ssh_finish" | "field_copy" | "url_open" => {
                actions::execute(self, request)
            }
            "capabilities" => Ok(capabilities()),
            "ssh_key_list" | "ssh_key_add" | "ssh_key_update" | "ssh_key_delete"
            | "ssh_key_references" => keys::execute(self, request),
            "tags_get" | "tags_set" | "tag_names_set" => tags::execute(self, request),
            "search" => filter::execute(self, request),
            "field_value" | "field_values" | "ssh_credential" => secrets::execute(self, request),
            "node_move" | "field_move" => moves::execute(self, request),
            "field_create" | "field_update" | "field_delete" | "field_options" => {
                fields::execute(self, request)
            }
            "group_create" | "group_rename" | "group_delete" | "entry_create" | "entry_rename"
            | "entry_update" | "entry_delete" => nodes::execute(self, request),
            "tree" | "list" | "get" => {
                let view = tree::view(self, request)?;
                tree::query(&request.command, &request.params, &view.0)
            }
            "vault_list" | "vault_create" | "vault_select" | "vault_unlock" | "vault_lock" => {
                self.vault_command(request)
            }
            "status" => {
                let bootstrap = Sensitive(self.backend("bootstrap", &json!({}))?);
                let bootstrap = &bootstrap.0;
                if bootstrap["current"].is_null() {
                    self.authorization = None;
                    self.selected_node = None;
                    self.query.zeroize();
                    self.tag_filters.clear();
                }
                Ok(
                    json!({"unlocked":!bootstrap["current"].is_null(), "vault_id":bootstrap["current"].get("id"),"authorized":self.authorization.is_some(),"selected_vault":self.selected_vault}),
                )
            }
            _ => Err(Error::new(
                "unknown_command",
                "Unknown command; use capabilities for the supported command list.",
                2,
            )),
        }
    }
    fn vault_command(&mut self, request: &Request) -> Result<Value, Error> {
        match request.command.as_str() {
            "vault_list" => {
                check_keys(&request.params, &[])?;
                let mut snapshot = Sensitive(self.backend("bootstrap", &json!({}))?);
                Ok(snapshot.0["vaults"].take())
            }
            "vault_select" => {
                let target = self.select_vault(&request.params)?;
                self.authorization = None;
                self.selected_node = None;
                self.query.zeroize();
                self.tag_filters.clear();
                self.backend("lock_vault", &json!({}))?;
                self.selected_vault = Some(target);
                Ok(json!({"vault_id":target,"unlocked":false}))
            }
            "vault_create" => {
                check_keys(&request.params, &["name", "password", "confirmation"])?;
                let name = text(&request.params, "name")?;
                let password = text(&request.params, "password")?;
                if password != text(&request.params, "confirmation")? {
                    return Err(Error::new(
                        "password_mismatch",
                        "Password and confirmation do not match.",
                        2,
                    ));
                }
                self.authorization = None;
                self.selected_node = None;
                self.query.zeroize();
                self.tag_filters.clear();
                let view = Sensitive(
                    self.backend("create_vault", &json!({"name":name,"password":password}))?,
                );
                self.authentication_result(&view.0)
            }
            "vault_unlock" => {
                check_keys(&request.params, &["vault_id", "name", "password"])?;
                let password = text(&request.params, "password")?;
                let selector = Value::Object(
                    ["vault_id", "name"]
                        .iter()
                        .filter_map(|key| {
                            request
                                .params
                                .get(key)
                                .map(|v| ((*key).to_owned(), v.clone()))
                        })
                        .collect(),
                );
                let target = self.select_vault(&selector)?;
                self.authorization = None;
                self.selected_node = None;
                self.query.zeroize();
                self.tag_filters.clear();
                let view = Sensitive(self.backend(
                    "unlock_vault",
                    &json!({"vault_id":target,"password":password}),
                )?);
                self.authentication_result(&view.0)
            }
            "vault_lock" => {
                check_keys(&request.params, &[])?;
                if request.session.is_some() {
                    self.authorize(request)?;
                }
                self.authorization = None;
                self.selected_node = None;
                self.query.zeroize();
                self.tag_filters.clear();
                self.backend("lock_vault", &json!({}))?;
                Ok(json!({"unlocked":false}))
            }
            _ => Err(Error::invalid()),
        }
    }
    fn request(&mut self, command: &str, params: Value) -> Result<Value, Error> {
        self.execute(&Request {
            version: API_VERSION,
            id: 0,
            command: command.to_owned(),
            params,
            vault_id: self.authorization.map(|a| a.0),
            session: self.authorization.map(|a| a.1),
        })
    }
}
fn check_keys(params: &Value, allowed: &[&str]) -> Result<(), Error> {
    if params.is_null() && allowed.is_empty() {
        return Ok(());
    }
    let object = params.as_object().ok_or_else(Error::invalid)?;
    if object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::invalid());
    }
    Ok(())
}
fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, Error> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(Error::invalid)
}
fn capabilities() -> Value {
    json!({"version":API_VERSION,"application_version":env!("CARGO_PKG_VERSION"),"commands":["capabilities","status","vault_list","vault_create","vault_select","vault_unlock","vault_lock","tree","list","get","group_create","group_rename","group_delete","entry_create","entry_rename","entry_update","entry_delete","field_create","field_update","field_delete","field_options","node_move","field_move","field_value","field_values","ssh_credential","read","search","tags_get","tags_set","tag_names_set","access_grant_create","access_grant_list","access_grant_revoke","access_claim","access_request","access_status","access_cancel","access_list","access_decide","access_revoke","activity","preferences_get","preferences_update","tray_tags_set","vault_rename","vault_password_change","yaml_import","url_open","field_copy","ssh_connect","ssh_finish","ssh_key_list","ssh_key_add","ssh_key_update","ssh_key_delete","ssh_key_references"],"access_scopes":["metadata","read","write"],"approval_channels":["cli","gui"],"transport":"private stdin/stdout JSON lines","request_limit_bytes":MAX_REQUEST,"ownership":"shared local broker; independent per-connection authentication","authentication":"explicit authentication in this process; never inherited from GUI","exit_codes":{"0":"success","2":"usage/validation","3":"authentication/locked/session","4":"storage busy","5":"storage/IO"}})
}
fn response(id: u64, result: Result<Value, Error>) -> Sensitive {
    let mut object = serde_json::Map::new();
    object.insert("version".into(), json!(API_VERSION));
    object.insert("id".into(), json!(id));
    match result {
        Ok(value) => {
            object.insert("ok".into(), json!(true));
            object.insert("result".into(), value);
        }
        Err(error) => {
            object.insert("ok".into(), json!(false));
            object.insert(
                "error".into(),
                json!({"code":error.code,"message":error.message}),
            );
        }
    }
    Sensitive(Value::Object(object))
}
fn write_response(output: &mut impl Write, value: &Sensitive) -> Result<(), Error> {
    let encoded = Zeroizing::new(serde_json::to_vec(&value.0).map_err(|_| Error::invalid())?);
    output.write_all(&encoded)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
fn read_request(input: &mut impl BufRead) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let count = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        if bytes.len() + count > MAX_REQUEST {
            return Err(Error::new(
                "request_too_large",
                "Request exceeds 8 MiB; session closed.",
                2,
            ));
        }
        bytes.extend_from_slice(&chunk[..count]);
        input.consume(count);
        if bytes.ends_with(b"\n") {
            break;
        }
    }
    Ok((!bytes.is_empty()).then_some(bytes))
}
fn serve(
    client: &mut Client,
    mut input: impl BufRead,
    mut output: impl Write,
    once: Option<&str>,
) -> Result<u8, Error> {
    let mut exit = 0;
    loop {
        let Some(bytes) = read_request(&mut input)? else {
            return if once.is_some() {
                Err(Error::invalid())
            } else {
                Ok(exit)
            };
        };
        let parsed = if let Some(command) = once {
            serde_json::from_slice::<Value>(&bytes).map(|params| Request {
                version: API_VERSION,
                id: 1,
                command: command.to_owned(),
                params,
                vault_id: None,
                session: None,
            })
        } else {
            serde_json::from_slice::<Request>(&bytes)
        };
        let (id, result) = match parsed {
            Ok(request) => (request.id, client.execute(&request)),
            Err(_) => (0, Err(Error::invalid())),
        };
        exit = result.as_ref().err().map_or(0, |e| e.exit);
        write_response(&mut output, &response(id, result))?;
        if once.is_some() {
            return Ok(exit);
        }
    }
}
const HELP: &str = "keepy-cli — local Keepy terminal and agent client\n\nUsage:\n  keepy-cli [tui]           Interactive keyboard interface (TTY required)\n  keepy-cli grant           Pre-issue reusable, scoped agent access
  keepy-cli approve         Review/approve agent requests in your own terminal\n  keepy-cli session         Persistent JSON-lines session over stdin/stdout\n  keepy-cli capabilities    Protocol discovery without opening storage
  keepy-cli read            Authenticate + read one value from a private JSON input\n  keepy-cli run --config FILE -- EXECUTABLE [ARG ...]\n  keepy-cli COMMAND         One command, JSON params read from stdin\n  keepy-cli --help | --version\n\nArrow keys navigate; Enter selects; Escape goes back; Ctrl-C exits.\nNever place passwords, credentials or private keys in arguments.\nGUI and CLI authenticate separately and can run simultaneously.\nSee docs/CLI.md for authentication, protocol and exit statuses.\n";

/// Entrypoint shared by the packaged and development CLI executable.
pub fn main_entry() -> u8 {
    crate::diagnostics::install_panic_hook();
    let mut args_os = std::env::args_os();
    if args_os.nth(1).is_some_and(|command| command == "run") {
        return match run::execute(args_os) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("{}: {}", error.code, error.message);
                error.exit
            }
        };
    }
    if let Some(code) = crate::clipboard::run_helper_if_requested() {
        return code;
    }
    if let Some(code) = crate::ssh_session::run_terminal_helper_if_requested() {
        return u8::try_from(code).unwrap_or(1);
    }
    if std::env::args().nth(1).as_deref() == Some("--keepy-broker") {
        return match crate::broker::run_server() {
            Ok(()) => 0,
            Err(error) => {
                crate::diagnostics::report(
                    crate::diagnostics::ServiceEvent::ProtocolIo,
                    error.raw_os_error(),
                );
                5
            }
        };
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map_or("tui", String::as_str);
    let result = (|| -> Result<u8, Error> {
        if args.len() > 1 {
            return Err(Error::invalid());
        }
        match command {
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(0);
            }
            "--version" | "-V" => {
                println!("keepy-cli {}", env!("CARGO_PKG_VERSION"));
                return Ok(0);
            }
            "capabilities" => {
                write_response(&mut io::stdout().lock(), &response(0, Ok(capabilities())))?;
                return Ok(0);
            }
            "tui" | "approve" | "grant"
                if !io::stdin().is_terminal() || !io::stdout().is_terminal() =>
            {
                return Err(Error::new(
                    "tty_required",
                    "TUI needs a terminal; agents should use keepy-cli session.",
                    2,
                ));
            }
            _ => {}
        }
        let mut client = Client::open()?;
        if command == "read" {
            return secrets::read_once(&mut client, io::stdin().lock(), io::stdout().lock());
        }
        if command == "tui" {
            terminal::run(&mut client)?;
            Ok(0)
        } else if command == "grant" {
            terminal::grant(&mut client)?;
            Ok(0)
        } else if command == "approve" {
            terminal::approve(&mut client)?;
            Ok(0)
        } else {
            serve(
                &mut client,
                io::stdin().lock(),
                io::stdout().lock(),
                (command != "session").then_some(command),
            )
        }
    })();
    match result {
        Ok(code) => code,
        Err(error) => {
            // No command arguments, paths or payloads are included in diagnostics.
            eprintln!("{}: {}", error.code, error.message);
            if !matches!(command, "tui" | "approve" | "grant") {
                let _ = write_response(
                    &mut io::stdout().lock(),
                    &response(0, Err(Error::new(error.code, &error.message, error.exit))),
                );
            }
            error.exit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_is_bounded_and_errors_do_not_echo_inputs() {
        let input = b"{\"version\":1,\"id\":1,\"command\":\"status\",\"params\":\"SENSITIVE\"}\n";
        let request: Request = serde_json::from_slice(input).unwrap();
        assert!(
            !response(1, Err(Error::invalid()))
                .0
                .to_string()
                .contains("SENSITIVE")
        );
        assert_eq!(request.id, 1);
        assert!(read_request(&mut &vec![b'x'; MAX_REQUEST + 1][..]).is_err());
    }
}
