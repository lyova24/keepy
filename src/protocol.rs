use crate::{
    app::{AppError, AppState},
    core::{BiometricCredential, CryptoError, FieldInput, ModelError, TagColor, import_yaml},
    diagnostics::ServiceEvent,
    storage::{Settings, SettingsUpdate, StorageError},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    sync::Arc,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
const MAX_REQUEST_BYTES: usize = 72 * 1024 * 1024;
#[derive(Deserialize)]
struct Request {
    id: u64,
    expected_revision: Option<String>,
    expected_settings: Option<Settings>,
    #[serde(flatten)]
    command: Command,
}
#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub(crate) enum Command {
    AccessRequest {
        vault_id: Uuid,
        scope: crate::access::Scope,
        lifetime_seconds: u64,
        label: String,
        #[serde(default)]
        approval_channel: Option<String>,
    },
    AccessGrantCreate {
        vault_id: Uuid,
        scope: crate::access::Scope,
        lifetime_seconds: u64,
        label: String,
    },
    AccessGrantClaim {
        token: String,
    },
    AccessGrantList {
        vault_id: Uuid,
    },
    AccessGrantRevoke {
        vault_id: Uuid,
        grant_id: Option<Uuid>,
    },
    AccessStatus {
        request_id: Uuid,
    },
    AccessCancel {
        request_id: Uuid,
    },
    AccessUiPoll,
    AccessDecide {
        request_id: Uuid,
        approve: bool,
    },
    AccessRevoke {
        request_id: Uuid,
    },
    Bootstrap {
        #[serde(default)]
        desktop: bool,
    },
    Touch,
    LockVault,
    CreateVault {
        name: String,
        password: String,
    },
    UnlockVault {
        vault_id: Uuid,
        password: String,
    },
    UnlockVaultForRun {
        vault_id: Uuid,
        password: String,
    },
    RenameVault {
        vault_id: Uuid,
        name: String,
    },
    ChangeMasterPassword {
        vault_id: Uuid,
        current_password: String,
        new_password: String,
        confirmation: String,
    },
    BiometricBinding {
        vault_id: Uuid,
    },
    EnrollBiometric {
        vault_id: Uuid,
        password: String,
    },
    BeginBiometricUnlock {
        vault_id: Uuid,
    },
    UnlockBiometric {
        vault_id: Uuid,
        ticket: Uuid,
        credential: BiometricCredential,
    },
    AddGroup {
        #[serde(default)]
        return_id: bool,
        parent_id: Option<Uuid>,
        name: String,
        index: Option<usize>,
        #[serde(default)]
        tags: Vec<TagColor>,
    },
    AddEntry {
        #[serde(default)]
        return_id: bool,
        parent_id: Option<Uuid>,
        name: String,
        fields: Vec<FieldInput>,
        index: Option<usize>,
        #[serde(default)]
        tags: Vec<TagColor>,
    },
    UpdateEntry {
        entry_id: Uuid,
        name: String,
        fields: Vec<FieldInput>,
        tags: Option<Vec<TagColor>>,
    },
    RenameNode {
        node_id: Uuid,
        name: String,
        tags: Option<Vec<TagColor>>,
    },
    SetNodeTags {
        node_id: Uuid,
        tags: Vec<TagColor>,
    },
    SetFieldTags {
        entry_id: Uuid,
        field_id: Uuid,
        tags: Vec<TagColor>,
    },
    SetTagNames {
        vault_id: Uuid,
        names: std::collections::BTreeMap<TagColor, String>,
    },
    SetTrayTags {
        tags: Vec<TagColor>,
        vault_id: Uuid,
    },
    DeleteNode {
        node_id: Uuid,
    },
    MoveRelative {
        node_id: Uuid,
        parent_id: Option<Uuid>,
        target: crate::core::MoveTarget,
    },
    MoveFieldRelative {
        entry_id: Uuid,
        field_id: Uuid,
        target: crate::core::MoveTarget,
    },
    MoveNode {
        node_id: Uuid,
        parent_id: Option<Uuid>,
        index: usize,
    },
    PatchField {
        entry_id: Uuid,
        field_id: Option<Uuid>,
        patch: crate::core::FieldPatch,
    },
    DeleteField {
        entry_id: Uuid,
        field_id: Uuid,
    },
    MoveField {
        entry_id: Uuid,
        field_id: Uuid,
        index: usize,
    },
    ImportYamlFile {
        source: String,
        #[serde(default)]
        return_ids: bool,
    },
    ReadSshCredential {
        vault_id: Uuid,
        entry_id: Uuid,
        field_id: Uuid,
    },
    ReadFields {
        vault_id: Uuid,
        fields: Vec<(Uuid, Uuid)>,
    },
    ResolveRunFields {
        vault_id: Uuid,
        fields: Vec<(Uuid, Uuid)>,
        check_only: bool,
    },
    RevealField {
        entry_id: Uuid,
        field_id: Uuid,
    },
    CopyField {
        entry_id: Uuid,
        field_id: Uuid,
    },
    CopyToClipboard {
        entry_id: Uuid,
        field_id: Uuid,
    },
    OpenUrl {
        entry_id: Uuid,
        field_id: Uuid,
    },
    LaunchUrl {
        entry_id: Uuid,
        field_id: Uuid,
    },
    ConnectSsh {
        entry_id: Uuid,
        field_id: Uuid,
        passphrase: Option<String>,
    },
    PrepareSsh {
        entry_id: Uuid,
        field_id: Uuid,
        passphrase: Option<String>,
    },
    FinishSsh {
        lease_id: Uuid,
    },
    AddSshKey {
        #[serde(default)]
        return_id: bool,
        name: String,
        private_key: String,
    },
    UpdateSshKey {
        key_id: Uuid,
        name: String,
        private_key: Option<String>,
    },
    DeleteSshKey {
        key_id: Uuid,
    },
    UpdateSettings {
        settings: SettingsUpdate,
    },
    PatchSecuritySettings {
        auto_lock_seconds: Option<u64>,
        clipboard_clear_seconds: Option<u64>,
    },
}
struct CommandError {
    code: &'static str,
    message: String,
    service_event: Option<(ServiceEvent, Option<i32>)>,
}

impl CommandError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            service_event: None,
        }
    }

    fn access(message: String) -> Self {
        Self::new("access_denied", message)
    }
}

impl From<AppError> for CommandError {
    fn from(error: AppError) -> Self {
        let code = match &error {
            AppError::StateUnavailable => "state_unavailable",
            AppError::StaleDraft => "stale_draft",
            AppError::ClipboardUnavailable => "clipboard_unavailable",
            AppError::UrlLaunchFailed => "url_launch_failed",
            AppError::Locked => "vault_locked",
            AppError::VaultNotFound => "vault_not_found",
            AppError::DuplicateVaultName => "duplicate_vault_name",
            AppError::InvalidVaultName
            | AppError::WeakPassword
            | AppError::PasswordConfirmationMismatch
            | AppError::UnchangedPassword => "invalid_vault_input",
            AppError::VaultIdMismatch => "vault_metadata_mismatch",
            AppError::InvalidBiometricRequest => "biometric_request_invalid",
            AppError::Storage(StorageError::AlreadyRunning) => "storage_busy",
            AppError::Storage(StorageError::InvalidSettings) => "storage_invalid_settings",
            AppError::Storage(
                StorageError::InvalidConfig(_)
                | StorageError::UnsupportedConfig
                | StorageError::InvalidVaultMetadata,
            ) => "storage_invalid_config",
            AppError::Storage(_) => "storage_error",
            AppError::Crypto(CryptoError::InvalidPasswordOrDamagedVault) => "authentication_failed",
            AppError::Crypto(CryptoError::InvalidBiometricCredential) => {
                "biometric_credential_invalid"
            }
            AppError::Crypto(_) => "vault_crypto_error",
            AppError::Model(ModelError::SshKeyInUse(_)) => "ssh_key_in_use",
            AppError::Model(_) => "validation_failed",
            AppError::Import(_) | AppError::InvalidYaml => "import_failed",
            AppError::InvalidUrl => "invalid_url",
            AppError::InvalidEnvironmentField => "invalid_environment_field",
            AppError::InvalidSshField => "ssh_field_invalid",
            AppError::SshPassphraseRequired => "ssh_passphrase_required",
            AppError::InvalidSshPassphrase => "ssh_passphrase_invalid",
            AppError::SshSessionActive => "ssh_session_active",
            AppError::SshSession(_) => "ssh_session_failed",
        };
        Self::new(code, error.to_string())
    }
}

impl From<serde_json::Error> for CommandError {
    fn from(error: serde_json::Error) -> Self {
        Self::new("response_encoding_failed", error.to_string())
    }
}

fn execute(state: &Arc<AppState>, command: Command) -> Result<Value, CommandError> {
    crate::access::check(state, &command).map_err(CommandError::access)?;
    if matches!(
        command,
        Command::AccessRequest { .. }
            | Command::AccessGrantClaim { .. }
            | Command::AccessStatus { .. }
            | Command::AccessCancel { .. }
            | Command::AccessGrantCreate { .. }
            | Command::AccessGrantList { .. }
            | Command::AccessGrantRevoke { .. }
            | Command::AccessUiPoll
            | Command::AccessDecide { .. }
            | Command::AccessRevoke { .. }
    ) {
        return execute_access(state, command).map_err(CommandError::access);
    }
    if matches!(
        command,
        Command::PatchSecuritySettings { .. } | Command::UpdateSettings { .. }
    ) {
        return execute_settings(state, command);
    }
    if matches!(
        command,
        Command::ConnectSsh { .. } | Command::PrepareSsh { .. } | Command::FinishSsh { .. }
    ) {
        return execute_ssh(state, command);
    }
    if matches!(
        command,
        Command::ReadFields { .. }
            | Command::ResolveRunFields { .. }
            | Command::ReadSshCredential { .. }
    ) {
        return execute_read(state, command);
    }
    execute_application(state, command)
}
fn execute_read(state: &AppState, command: Command) -> Result<Value, CommandError> {
    match command {
        Command::ReadSshCredential {
            vault_id,
            entry_id,
            field_id,
        } => state
            .read_ssh_credential(vault_id, entry_id, field_id)
            .map_err(CommandError::from),
        Command::ReadFields { vault_id, fields } => state
            .read_fields(vault_id, &fields)
            .map_err(CommandError::from),
        Command::ResolveRunFields {
            vault_id,
            fields,
            check_only,
        } => state
            .resolve_run_fields(vault_id, &fields, check_only)
            .map_err(CommandError::from),
        _ => Err(CommandError::new(
            "invalid_request",
            "Invalid read command.",
        )),
    }
}
fn execute_application(state: &Arc<AppState>, command: Command) -> Result<Value, CommandError> {
    let result = match command {
        Command::Bootstrap { desktop } => {
            if desktop {
                state.mark_desktop();
            }
            return serde_json::to_value(state.bootstrap()?)
                .map(|value| crate::access::project(state, value))
                .map_err(CommandError::from);
        }
        Command::Touch => {
            state.touch();
            state.access.delegated_activity(state);
            Ok(Value::Null)
        }
        Command::CopyToClipboard { entry_id, field_id } => {
            state.copy_to_clipboard(entry_id, field_id)?;
            Ok(Value::Null)
        }
        Command::LockVault => {
            let delegated = state
                .access_id
                .lock()
                .map_err(|_| CommandError::new("state_unavailable", "service unavailable"))?
                .is_some();
            if !delegated && let Some(vault) = state.bootstrap()?.current {
                state
                    .access
                    .revoke_grant(state, vault.id, None)
                    .map_err(CommandError::access)?;
            }
            state.lock();
            Ok(Value::Null)
        }
        Command::RevealField { entry_id, field_id } | Command::CopyField { entry_id, field_id } => {
            let value = Zeroizing::new(state.field_value(entry_id, field_id)?);
            serde_json::to_value(value.as_str())
        }
        command @ (Command::CreateVault { .. }
        | Command::UnlockVault { .. }
        | Command::UnlockVaultForRun { .. }
        | Command::RenameVault { .. }
        | Command::ChangeMasterPassword { .. }) => return execute_vault_identity(state, command),
        Command::BiometricBinding { vault_id } => {
            serde_json::to_value(state.biometric_binding(vault_id)?)
        }
        Command::EnrollBiometric { vault_id, password } => {
            let password = Zeroizing::new(password);
            serde_json::to_value(state.enroll_biometric(vault_id, password.as_bytes())?)
        }
        Command::BeginBiometricUnlock { vault_id } => {
            serde_json::to_value(state.begin_biometric_unlock(vault_id)?)
        }
        Command::UnlockBiometric {
            vault_id,
            ticket,
            credential,
        } => serde_json::to_value(state.unlock_biometric(vault_id, ticket, &credential)?),
        Command::OpenUrl { entry_id, field_id } => {
            serde_json::to_value(state.open_url(entry_id, field_id)?)
        }
        Command::LaunchUrl { entry_id, field_id } => {
            state.launch_url(entry_id, field_id)?;
            Ok(Value::Null)
        }
        Command::SetTagNames { vault_id, names } => {
            serde_json::to_value(state.set_tag_names(vault_id, names)?)
        }
        Command::SetTrayTags { vault_id, tags } => {
            serde_json::to_value(state.set_tray_tags(vault_id, tags)?)
        }
        command => return execute_mutation(state, command),
    };
    result.map_err(CommandError::from)
}
fn execute_access(state: &Arc<AppState>, command: Command) -> Result<Value, String> {
    match command {
        Command::AccessRequest {
            vault_id,
            scope,
            lifetime_seconds,
            label,
            approval_channel,
        } => state.access.request(
            state,
            vault_id,
            scope,
            lifetime_seconds,
            label,
            approval_channel.unwrap_or_else(|| "cli".into()),
        ),
        Command::AccessGrantCreate {
            vault_id,
            scope,
            lifetime_seconds,
            label,
        } => state
            .access
            .create_grant(state, vault_id, scope, lifetime_seconds, label),
        Command::AccessGrantClaim { token } => {
            let token = Zeroizing::new(token);
            state.access.claim_grant(state, &token)
        }
        Command::AccessGrantList { vault_id } => state.access.list_grants(state, vault_id),
        Command::AccessGrantRevoke { vault_id, grant_id } => {
            state.access.revoke_grant(state, vault_id, grant_id)
        }
        Command::AccessStatus { request_id } => state.access.status(state, request_id, false),
        Command::AccessCancel { request_id } => state.access.status(state, request_id, true),
        Command::AccessUiPoll => state.access.list(state),
        Command::AccessDecide {
            request_id,
            approve,
        } => state.access.decide(state, request_id, approve),
        Command::AccessRevoke { request_id } => state.access.revoke(state, request_id),
        _ => Err("invalid access command".into()),
    }
}
fn execute_settings(state: &AppState, command: Command) -> Result<Value, CommandError> {
    match command {
        Command::UpdateSettings { settings } => state.save_settings(settings),
        Command::PatchSecuritySettings {
            auto_lock_seconds,
            clipboard_clear_seconds,
        } => state.patch_security_settings(auto_lock_seconds, clipboard_clear_seconds),
        _ => {
            return Err(CommandError::new(
                "invalid_request",
                "invalid settings command",
            ));
        }
    }?;
    Ok(Value::Null)
}
fn execute_ssh(state: &Arc<AppState>, command: Command) -> Result<Value, CommandError> {
    match command {
        Command::ConnectSsh {
            entry_id,
            field_id,
            passphrase,
        } => {
            let passphrase = passphrase.map(Zeroizing::new);
            state.connect_ssh(
                entry_id,
                field_id,
                passphrase.as_deref().map(String::as_str),
            )?;
            Ok(Value::Null)
        }
        Command::PrepareSsh {
            entry_id,
            field_id,
            passphrase,
        } => {
            let passphrase = passphrase.map(Zeroizing::new);
            state
                .prepare_ssh(
                    entry_id,
                    field_id,
                    passphrase.as_deref().map(String::as_str),
                )
                .map_err(CommandError::from)
        }
        Command::FinishSsh { lease_id } => {
            state.finish_ssh(lease_id)?;
            Ok(Value::Null)
        }
        _ => Err(CommandError::new("invalid_request", "invalid SSH command")),
    }
}
fn execute_vault_identity(state: &AppState, command: Command) -> Result<Value, CommandError> {
    let result = match command {
        Command::CreateVault { name, password } => {
            let password = Zeroizing::new(password);
            serde_json::to_value(state.create_vault(&name, password.as_bytes())?)
        }
        Command::UnlockVault { vault_id, password } => {
            let password = Zeroizing::new(password);
            serde_json::to_value(state.unlock_vault(vault_id, password.as_bytes())?)
        }
        Command::UnlockVaultForRun { vault_id, password } => {
            let password = Zeroizing::new(password);
            state.unlock_vault_for_run(vault_id, password.as_bytes())?;
            Ok(Value::Null)
        }
        Command::RenameVault { vault_id, name } => {
            serde_json::to_value(state.rename_vault(vault_id, &name)?)
        }
        Command::ChangeMasterPassword {
            vault_id,
            current_password,
            new_password,
            confirmation,
        } => {
            change_password_request(
                state,
                vault_id,
                current_password,
                new_password,
                confirmation,
            )?;
            Ok(Value::Null)
        }
        _ => unreachable!("only vault identity commands are routed here"),
    };
    result.map_err(CommandError::from)
}

fn change_password_request(
    state: &AppState,
    vault_id: Uuid,
    current_password: String,
    new_password: String,
    confirmation: String,
) -> Result<(), CommandError> {
    let current = Zeroizing::new(current_password);
    let new = Zeroizing::new(new_password);
    let confirmation = Zeroizing::new(confirmation);
    state
        .change_master_password(
            vault_id,
            current.as_bytes(),
            new.as_bytes(),
            confirmation.as_bytes(),
        )
        .map_err(CommandError::from)
}

fn execute_mutation(state: &Arc<AppState>, command: Command) -> Result<Value, CommandError> {
    let mut receipt = None;
    let view = state.mutate(|data| {
        receipt = apply_mutation(data, command)?;
        Ok(())
    })?;
    if let Some(receipt) = receipt {
        Ok(receipt)
    } else {
        serde_json::to_value(view).map_err(CommandError::from)
    }
}
fn apply_mutation(
    data: &mut crate::core::VaultData,
    command: Command,
) -> Result<Option<Value>, crate::app::AppError> {
    if matches!(command, Command::AddGroup { .. } | Command::AddEntry { .. }) {
        return apply_create(data, command);
    }
    match command {
        Command::PatchField {
            entry_id,
            field_id,
            patch,
        } => {
            let id = data.patch_field(entry_id, field_id, patch)?;
            return Ok(Some(json!({"id":id,"parent_id":entry_id,"type":"field"})));
        }
        Command::DeleteField { entry_id, field_id } => data.delete_field(entry_id, field_id)?,
        Command::UpdateEntry {
            entry_id,
            name,
            fields,
            tags,
        } => {
            if tags.is_some() {
                data.replace_entry_with_tags(entry_id, &name, fields, tags)?;
            } else {
                data.replace_entry(entry_id, &name, fields)?;
            }
        }
        Command::RenameNode {
            node_id,
            name,
            tags,
        } => {
            if tags.is_some() {
                data.rename_node_with_tags(node_id, &name, tags)?;
            } else {
                data.rename_node(node_id, &name)?;
            }
        }
        Command::SetFieldTags {
            entry_id,
            field_id,
            tags,
        } => data.set_field_tags(entry_id, field_id, tags)?,
        Command::SetNodeTags { node_id, tags } => data.set_node_tags(node_id, tags)?,
        Command::DeleteNode { node_id } => data.delete_node(node_id)?,
        Command::MoveRelative {
            node_id,
            parent_id,
            target,
        } => data.move_relative(node_id, parent_id, &target)?,
        Command::MoveFieldRelative {
            entry_id,
            field_id,
            target,
        } => data.move_field_relative(entry_id, field_id, &target)?,
        Command::MoveNode {
            node_id,
            parent_id,
            index,
        } => data.move_node(node_id, parent_id, index)?,
        Command::MoveField {
            entry_id,
            field_id,
            index,
        } => data.move_field(entry_id, field_id, index)?,
        Command::ImportYamlFile { source, return_ids } => {
            return import_mutation(data, source, return_ids);
        }
        Command::AddSshKey {
            name,
            private_key,
            return_id,
        } => {
            let key = Zeroizing::new(private_key);
            let id = data.add_ssh_key(&name, &key)?;
            if return_id {
                return Ok(Some(
                    serde_json::to_value(crate::view::SshKeyView::from(
                        data.ssh_key(id)
                            .ok_or(crate::core::ModelError::SshKeyNotFound)?,
                    ))
                    .map_err(|_| crate::app::AppError::StateUnavailable)?,
                ));
            }
        }
        Command::UpdateSshKey {
            key_id,
            name,
            private_key,
        } => {
            let key = private_key.map(Zeroizing::new);
            data.update_ssh_key(key_id, &name, key.as_deref().map(String::as_str))?;
        }
        Command::DeleteSshKey { key_id } => data.delete_ssh_key(key_id)?,
        _ => unreachable!("commands handled above"),
    }
    Ok(None)
}
fn import_mutation(
    data: &mut crate::core::VaultData,
    source: String,
    return_ids: bool,
) -> Result<Option<Value>, crate::app::AppError> {
    let source = Zeroizing::new(source);
    let nodes = import_yaml(&source).map_err(|_| crate::app::AppError::InvalidYaml)?;
    let count = nodes.len();
    let ids: Vec<_> = nodes.iter().take(128).map(crate::core::Node::id).collect();
    data.extend_root(nodes);
    Ok(return_ids.then(||json!({"root_ids":ids,"root_count":count,"truncated":count>128,"destination":"vault_root","mode":"append"})))
}
fn apply_create(
    data: &mut crate::core::VaultData,
    command: Command,
) -> Result<Option<Value>, crate::app::AppError> {
    let mut receipt = None;
    match command {
        Command::AddGroup {
            return_id,
            parent_id,
            name,
            index,
            tags,
        } => {
            let id = if tags.is_empty() {
                data.add_group(parent_id, &name)?
            } else {
                data.add_group_with_tags(parent_id, &name, tags)?
            };
            if let Some(index) = index {
                data.move_node(id, parent_id, index)?;
            }
            if return_id {
                receipt = Some(json!({"id":id,"parent_id":parent_id,"type":"group","name":name}));
            }
        }
        Command::AddEntry {
            return_id,
            parent_id,
            name,
            fields,
            index,
            tags,
        } => {
            let id = if tags.is_empty() {
                data.add_entry(parent_id, &name, fields)?
            } else {
                data.add_entry_with_tags(parent_id, &name, fields, tags)?
            };
            if let Some(index) = index {
                data.move_node(id, parent_id, index)?;
            }
            if return_id {
                receipt = Some(json!({"id":id,"parent_id":parent_id,"type":"entry","name":name}));
            }
        }
        _ => unreachable!("creation commands only"),
    }
    Ok(receipt)
}

pub(crate) fn serve_shared(
    input: impl BufRead,
    output: impl Write,
    state: &Arc<AppState>,
    gate: &std::sync::Mutex<()>,
) -> io::Result<()> {
    serve_responses(
        input,
        output,
        |command, revision, settings| {
            if state.refresh_current().is_err() {
                state.lock();
                if !matches!(
                    command,
                    Command::Bootstrap { .. }
                        | Command::LockVault
                        | Command::UnlockVault { .. }
                        | Command::UnlockVaultForRun { .. }
                        | Command::CreateVault { .. }
                        | Command::AccessRequest { .. }
                        | Command::AccessGrantClaim { .. }
                        | Command::AccessStatus { .. }
                        | Command::AccessCancel { .. }
                        | Command::AccessUiPoll
                ) {
                    return Err(CommandError::new(
                        "vault_changed",
                        "Vault changed or could not be refreshed; unlock again.",
                    ));
                }
            }
            state.check_preconditions(revision.as_deref(), settings.as_ref())?;
            execute(state, command)
        },
        Some(gate),
        Some(state),
    )
}

#[cfg(test)]
pub fn serve(input: impl BufRead, output: impl Write, state: &Arc<AppState>) -> io::Result<()> {
    serve_responses(
        input,
        output,
        |command, revision, settings| {
            state.check_preconditions(revision.as_deref(), settings.as_ref())?;
            execute(state, command)
        },
        None,
        None,
    )
}

pub(crate) fn serve_failure(
    input: impl BufRead,
    output: impl Write,
    message: &str,
    service_event: Option<(ServiceEvent, Option<i32>)>,
) -> io::Result<()> {
    serve_responses(
        input,
        output,
        |_, _, _| {
            let mut error = CommandError::new("service_unavailable", message);
            error.service_event = service_event;
            Err(error)
        },
        None,
        None,
    )
}

pub(crate) fn serve_startup_config_failure(
    input: impl BufRead,
    output: impl Write,
    error: &StorageError,
) -> io::Result<()> {
    serve_failure(
        input,
        output,
        "The vault service could not read Keepy configuration. Check the data directory and storage permissions.",
        Some((
            ServiceEvent::StartupConfig,
            crate::diagnostics::storage_os_code(error),
        )),
    )
}

fn serve_responses(
    mut input: impl BufRead,
    mut output: impl Write,
    mut execute_command: impl FnMut(
        Command,
        Option<String>,
        Option<Settings>,
    ) -> Result<Value, CommandError>,
    gate: Option<&std::sync::Mutex<()>>,
    state: Option<&AppState>,
) -> io::Result<()> {
    loop {
        let mut bytes = Zeroizing::new(Vec::new());
        while !bytes.ends_with(b"\n") {
            let available = input.fill_buf()?;
            if available.is_empty() {
                break;
            }
            let count = available
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(available.len(), |index| index + 1);
            if bytes.len() + count > MAX_REQUEST_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            bytes.extend_from_slice(&available[..count]);
            input.consume(count);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let _serialized = gate
            .map(std::sync::Mutex::lock)
            .transpose()
            .map_err(|_| io::Error::other("service unavailable"))?;
        let mut protected = false;
        let response = SensitiveResponse(match serde_json::from_slice::<Request>(&bytes) {
            Ok(request) => {
                protected = state.is_some_and(|s| s.access_id.lock().is_ok_and(|id| id.is_some()))
                    && !matches!(
                        request.command,
                        Command::AccessRequest { .. }
                            | Command::AccessGrantClaim { .. }
                            | Command::AccessStatus { .. }
                            | Command::AccessCancel { .. }
                            | Command::LockVault
                            | Command::UnlockVault { .. }
                            | Command::UnlockVaultForRun { .. }
                            | Command::CreateVault { .. }
                    );
                match execute_command(
                    request.command,
                    request.expected_revision,
                    request.expected_settings,
                ) {
                    Ok(value) => json!({"id":request.id,"result":value}),
                    Err(error) => {
                        let mut response =
                            json!({"id":request.id,"error":error.message,"error_code":error.code});
                        if let Some((event, os_code)) = error.service_event {
                            response["service_event"] = json!(event.code());
                            if let Some(os_code) = os_code {
                                response["os_code"] = json!(os_code);
                            }
                        }
                        response
                    }
                }
            }
            Err(_) => json!({"id": 0, "error": "invalid request", "error_code": "invalid_request"}),
        });
        let mut encoded = Zeroizing::new(serde_json::to_vec(&response.0)?);
        if protected && state.is_some_and(|s| s.access.scope(s).is_err()) {
            encoded.zeroize();
            encoded.extend_from_slice(&serde_json::to_vec(
                &json!({"id":response.0["id"],"error":"Agent grant expired or was revoked.","error_code":"access_denied"}),
            )?);
        }
        output.write_all(&encoded)?;
        output.write_all(b"\n")?;
        output.flush()?;
        encoded.zeroize();
    }
}

// Includes dedicated enrollment responses and explicitly revealed field values.
// Clear the JSON-owned strings even if writing the pipe fails.
struct SensitiveResponse(Value);
impl Drop for SensitiveResponse {
    fn drop(&mut self) {
        fn clear(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(items) => items.iter_mut().for_each(clear),
                Value::Object(items) => items.values_mut().for_each(clear),
                _ => {}
            }
        }
        clear(&mut self.0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AppConfig, AppStorage};

    #[test]
    fn startup_failure_reaches_native_client_without_executing_actions() {
        let input =
            b"{\"id\":1,\"command\":\"bootstrap\"}\n{\"id\":2,\"command\":\"lock_vault\"}\n";
        let message =
            "The vault service could not initialize Keepy storage: conflicting data folders";
        let mut output = Vec::new();
        serve_failure(&input[..], &mut output, message, None).unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(responses.len(), 2);
        for (index, response) in responses.iter().enumerate() {
            assert_eq!(response["id"], index + 1);
            assert_eq!(response["error"], message);
            assert_eq!(response["error_code"], "service_unavailable");
            assert!(response.get("result").is_none());
        }
    }

    #[test]
    fn pipe_errors_provide_fixed_diagnostic_codes() {
        let directory = tempfile::tempdir().unwrap();
        let storage = AppStorage::new(directory.path(), directory.path()).unwrap();
        let state = Arc::new(AppState::new(storage, AppConfig::default()));
        let input = concat!(
            "{\"id\":1,\"command\":\"add_group\",\"name\":\"private-sentinel\"}\n",
            "{\"id\":2,\"command\":\"private-sentinel\"}\n",
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, &state).unwrap();
        let output = String::from_utf8(output).unwrap();
        let responses = output
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            responses[0],
            json!({
                "id": 1,
                "error": "a vault must be unlocked first",
                "error_code": "vault_locked",
            })
        );
        assert_eq!(responses[1]["error_code"], "invalid_request");
        assert!(!output.contains("private-sentinel"));

        let error = CommandError::from(AppError::Model(ModelError::SshKeyInUse(
            "private-sentinel".into(),
        )));
        assert_eq!(error.code, "ssh_key_in_use");
        assert!(error.message.contains("private-sentinel"));
    }

    fn run_command(state: &Arc<AppState>, command: Value) -> Result<Value, String> {
        execute(state, serde_json::from_value(command).unwrap()).map_err(|error| error.message)
    }

    #[test]
    fn biometric_pipe_enrollment_unlock_and_cancellation_are_vault_bound() {
        let fixture = tagged_fixture();
        let state = &fixture.state;
        let id = &fixture.vault_id;
        assert!(
            run_command(
                state,
                json!({"command":"enroll_biometric", "vault_id":id,"password":"wrong"})
            )
            .is_err()
        );
        let credential = run_command(
            state,
            json!({"command":"enroll_biometric", "vault_id":id,"password":"password123"}),
        )
        .unwrap();
        let before = run_command(state, json!({"command":"bootstrap"})).unwrap();
        assert!(
            !serde_json::to_string(&before)
                .unwrap()
                .contains("wrapping_key")
        );
        assert!(before["current"]["nodes"][0]["children"][0]["fields"][0]["value"].is_null());
        let binding =
            run_command(state, json!({"command":"biometric_binding", "vault_id":id})).unwrap();
        assert_eq!(binding, credential["binding"]);
        run_command(state, json!({"command":"lock_vault"})).unwrap();
        assert!(
            run_command(
                state,
                json!({"command":"enroll_biometric", "vault_id":id,"password":"password123"})
            )
            .is_err()
        );

        let ticket = run_command(
            state,
            json!({"command":"begin_biometric_unlock", "vault_id":id}),
        )
        .unwrap();
        let unlock = json!({"command":"unlock_biometric","vault_id":id,"ticket":ticket,"credential":credential});
        let restored = run_command(state, unlock.clone()).unwrap();
        assert_eq!(restored, before["current"]);
        assert!(
            run_command(state, unlock).is_err(),
            "A completed ticket cannot be reused"
        );
        let ticket = run_command(
            state,
            json!({"command":"begin_biometric_unlock", "vault_id":id}),
        )
        .unwrap();
        run_command(state, json!({"command":"lock_vault"})).unwrap();
        assert!(run_command(state, json!({"command":"unlock_biometric","vault_id":id,"ticket":ticket,"credential":credential})).is_err());
        assert!(run_command(state, json!({"command":"bootstrap"})).unwrap()["current"].is_null());

        let ticket = run_command(
            state,
            json!({"command":"begin_biometric_unlock", "vault_id":id}),
        )
        .unwrap();
        run_command(
            state,
            json!({"command":"create_vault","name":"Other","password":"other-password"}),
        )
        .unwrap();
        assert!(run_command(state, json!({"command":"unlock_biometric","vault_id":id,"ticket":ticket,"credential":credential})).is_err());
        assert!(
            run_command(
                state,
                json!({"command":"enroll_biometric", "vault_id":id,"password":"password123"})
            )
            .is_err()
        );
    }

    struct TaggedFixture {
        directory: tempfile::TempDir,
        state: Arc<AppState>,
        vault_id: Value,
        group_id: Value,
        entry_id: Value,
        field_id: Value,
    }

    fn tagged_fixture() -> TaggedFixture {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(AppState::new(
            AppStorage::new(directory.path(), directory.path()).unwrap(),
            AppConfig::default(),
        ));
        let created = run_command(
            &state,
            json!({"command": "create_vault", "name": "Test", "password": "password123"}),
        )
        .unwrap();
        let vault_id = created["id"].clone();
        let group = run_command(&state, json!({"command": "add_group", "name": "Legacy"})).unwrap();
        let group_id = group["nodes"][0]["id"].clone();
        assert_eq!(group["nodes"][0]["tags"], json!([]));
        let tags = run_command(
            &state,
            json!({"command": "set_node_tags", "node_id": group_id, "tags": ["blue", "green"]}),
        )
        .unwrap();
        assert_eq!(tags["nodes"][0]["tags"], json!(["blue", "green"]));
        let entry = run_command(
            &state,
            json!({
                "command": "add_entry", "parent_id": group_id, "name": "Server", "tags": ["red"],
                "fields": [{"label": "Password", "value": "synthetic-secret", "kind": "secret", "masked": true}]
            }),
        )
        .unwrap();
        let entry_id = entry["nodes"][0]["children"][0]["id"].clone();
        let field_id = entry["nodes"][0]["children"][0]["fields"][0]["id"].clone();
        TaggedFixture {
            directory,
            state,
            vault_id,
            group_id,
            entry_id,
            field_id,
        }
    }

    #[test]
    fn tag_protocol_preserves_legacy_edits_rejects_duplicates_and_persists_updates() {
        let TaggedFixture {
            directory: _directory,
            state,
            vault_id,
            group_id,
            entry_id,
            field_id,
        } = tagged_fixture();
        let renamed = run_command(
            &state,
            json!({"command": "rename_node", "node_id": group_id, "name": "Renamed"}),
        )
        .unwrap();
        assert_eq!(renamed["nodes"][0]["tags"], json!(["blue", "green"]));
        let updated = run_command(
            &state,
            json!({
                "command": "update_entry", "entry_id": entry_id, "name": "Updated",
                "fields": [{"id": field_id, "label": "Password", "value": "synthetic-secret", "kind": "secret", "masked": true}]
            }),
        )
        .unwrap();
        assert_eq!(updated["nodes"][0]["children"][0]["tags"], json!(["red"]));
        let before = serde_json::to_value(state.bootstrap().unwrap().current.unwrap()).unwrap();
        let duplicate = run_command(
            &state,
            json!({
                "command": "update_entry", "entry_id": entry_id, "name": "Invalid", "fields": [],
                "tags": ["yellow", "yellow"]
            }),
        );
        assert_eq!(duplicate.unwrap_err(), "tag colors must be unique");
        assert_eq!(
            serde_json::to_value(state.bootstrap().unwrap().current.unwrap()).unwrap(),
            before
        );
        assert_eq!(
            run_command(
                &state,
                json!({"command": "reveal_field", "entry_id": entry_id, "field_id": field_id})
            )
            .unwrap(),
            "synthetic-secret"
        );
        let mut output = Vec::new();
        let unknown = format!(
            "{}\n",
            json!({"id": 1, "command": "set_node_tags", "node_id": entry_id, "tags": ["pink"]})
        );
        serve(unknown.as_bytes(), &mut output, &state).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&output).unwrap()["error"],
            "invalid request"
        );
        assert_eq!(
            serde_json::to_value(state.bootstrap().unwrap().current.unwrap()).unwrap(),
            before
        );
        let updated_tags = run_command(
            &state,
            json!({"command": "rename_node", "node_id": group_id, "name": "Renamed", "tags": ["gray"]}),
        )
        .unwrap();
        assert_eq!(updated_tags["nodes"][0]["tags"], json!(["gray"]));
        let cleared = run_command(
            &state,
            json!({
                "command": "update_entry", "entry_id": entry_id, "name": "Updated", "tags": [],
                "fields": [{"id": field_id, "label": "Password", "value": "synthetic-secret", "kind": "secret", "masked": true}]
            }),
        )
        .unwrap();
        assert_eq!(cleared["nodes"][0]["children"][0]["tags"], json!([]));
        run_command(&state, json!({"command": "lock_vault"})).unwrap();
        assert_eq!(
            run_command(
                &state,
                json!({"command": "set_node_tags", "node_id": group_id, "tags": []})
            )
            .unwrap_err(),
            "a vault must be unlocked first"
        );
        let reopened = run_command(
            &state,
            json!({"command": "unlock_vault", "vault_id": vault_id, "password": "password123"}),
        )
        .unwrap();
        assert_eq!(reopened, cleared);
        assert_eq!(
            run_command(
                &state,
                json!({"command": "reveal_field", "entry_id": entry_id, "field_id": field_id})
            )
            .unwrap(),
            "synthetic-secret"
        );
    }

    #[test]
    fn pipe_protocol_rejects_actions_after_lock() {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(AppState::new(
            AppStorage::new(directory.path(), directory.path()).unwrap(),
            AppConfig::default(),
        ));
        let request = b"{\"id\":1,\"command\":\"create_vault\",\"name\":\"Test\",\"password\":\"password123\"}\n{\"id\":2,\"command\":\"lock_vault\"}\n{\"id\":3,\"command\":\"add_group\",\"name\":\"Blocked\"}\n";
        let mut output = Vec::new();
        serve(&request[..], &mut output, &state).unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(responses[0]["result"]["id"].is_string());
        assert_eq!(responses[2]["error"], "a vault must be unlocked first");
        assert!(state.bootstrap().unwrap().current.is_none());
    }
    #[test]
    fn tray_tags_are_vault_bound_validated_encrypted_and_persisted() {
        let fixture = tagged_fixture();
        let state = &fixture.state;
        let view = run_command(
            state,
            json!({"command":"set_tray_tags", "vault_id":fixture.vault_id, "tags":["blue", "red"]}),
        )
        .unwrap();
        assert_eq!(view["tray_tags"], json!(["blue", "red"]));
        assert!(run_command(state, json!({"command":"set_tray_tags", "vault_id":fixture.vault_id, "tags":["red", "red"]})).is_err());
        assert_eq!(
            run_command(state, json!({"command":"bootstrap"})).unwrap()["current"],
            view
        );
        assert!(
            serde_json::from_value::<Command>(
                json!({"command":"set_tray_tags", "vault_id":fixture.vault_id, "tags":["unknown"]})
            )
            .is_err()
        );
        let other = run_command(state, json!({"command":"create_vault", "name":"Other tray vault", "password":"other-password"})).unwrap();
        assert_eq!(other["tray_tags"], json!([]));
        assert!(
            run_command(
                state,
                json!({"command":"set_tray_tags", "vault_id":fixture.vault_id, "tags":["green"]})
            )
            .is_err()
        );
        assert_eq!(run_command(state, json!({"command":"unlock_vault", "vault_id":fixture.vault_id, "password":"password123"})).unwrap(), view);
        run_command(state, json!({"command":"lock_vault"})).unwrap();
        let locked = run_command(state, json!({"command":"bootstrap"})).unwrap();
        assert!(locked["current"].is_null());
        assert!(
            run_command(
                state,
                json!({"command":"set_tray_tags", "vault_id":fixture.vault_id, "tags":[]})
            )
            .is_err()
        );
        let storage = AppStorage::new(fixture.directory.path(), fixture.directory.path()).unwrap();
        let config = storage.load_config().unwrap();
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("tray_tags")
        );
        let restarted = Arc::new(AppState::new(storage, config));
        assert_eq!(run_command(&restarted, json!({"command":"unlock_vault", "vault_id":fixture.vault_id, "password":"password123"})).unwrap(), view);
    }
    #[test]
    fn field_tags_persist_preserve_legacy_edits_and_reject_invalid_changes() {
        let fixture = tagged_fixture();
        let state = &fixture.state;
        let initial = run_command(state, json!({"command":"bootstrap"})).unwrap();
        assert_eq!(
            initial["current"]["nodes"][0]["children"][0]["fields"][0]["tags"],
            json!([])
        );
        let view = run_command(state, json!({"command":"set_field_tags", "entry_id":fixture.entry_id, "field_id":fixture.field_id, "tags":["blue", "red"]})).unwrap();
        let field = &view["nodes"][0]["children"][0]["fields"][0];
        assert_eq!(field["tags"], json!(["blue", "red"]));
        assert!(field["value"].is_null());
        for (entry, field, tags) in [
            (
                fixture.entry_id.clone(),
                fixture.field_id.clone(),
                json!(["red", "red"]),
            ),
            (fixture.entry_id.clone(), json!(Uuid::new_v4()), json!([])),
            (json!(Uuid::new_v4()), fixture.field_id.clone(), json!([])),
        ] {
            assert!(run_command(state, json!({"command":"set_field_tags", "entry_id":entry, "field_id":field, "tags":tags})).is_err());
            assert_eq!(
                run_command(state, json!({"command":"bootstrap"})).unwrap()["current"],
                view
            );
        }
        assert!(serde_json::from_value::<Command>(json!({"command":"set_field_tags", "entry_id":fixture.entry_id, "field_id":fixture.field_id, "tags":["unknown"]})).is_err());
        let edited = run_command(state, json!({"command":"update_entry", "entry_id":fixture.entry_id, "name":"Legacy edit", "fields":[{
            "id":fixture.field_id, "label":"Password", "value":"synthetic-secret", "kind":"secret", "masked":true
        }]})).unwrap();
        assert_eq!(
            edited["nodes"][0]["children"][0]["fields"][0]["tags"],
            json!(["blue", "red"])
        );
        let copied = run_command(state, json!({"command":"copy_field", "entry_id":fixture.entry_id, "field_id":fixture.field_id})).unwrap();
        assert_eq!(copied, json!("synthetic-secret"));
        assert!(run_command(state, json!({"command":"update_entry", "entry_id":fixture.entry_id, "name":"Bad update", "fields":[{
            "id":fixture.field_id, "label":"Password", "value":"different", "kind":"secret", "masked":true, "tags":["green", "green"]
        }]})).is_err());
        assert_eq!(
            run_command(state, json!({"command":"bootstrap"})).unwrap()["current"],
            edited
        );
        run_command(state, json!({"command":"lock_vault"})).unwrap();
        assert!(run_command(state, json!({"command":"set_field_tags", "entry_id":fixture.entry_id, "field_id":fixture.field_id, "tags":[]})).is_err());
        let storage = AppStorage::new(fixture.directory.path(), fixture.directory.path()).unwrap();
        let config = storage.load_config().unwrap();
        let restarted = Arc::new(AppState::new(storage, config));
        let restored = run_command(&restarted, json!({"command":"unlock_vault", "vault_id":fixture.vault_id, "password":"password123"})).unwrap();
        assert_eq!(restored, edited);
        let cleared = run_command(&restarted, json!({"command":"set_field_tags", "entry_id":fixture.entry_id, "field_id":fixture.field_id, "tags":[]})).unwrap();
        assert_eq!(
            cleared["nodes"][0]["children"][0]["fields"][0]["tags"],
            json!([])
        );
    }
    #[test]
    fn tag_name_protocol_is_encrypted_vault_bound_and_preserves_assignments() {
        let fixture = tagged_fixture();
        let state = &fixture.state;
        let before = run_command(state, json!({"command":"bootstrap"})).unwrap()["current"].clone();
        assert_eq!(before["tag_names"], json!({}));
        let named = run_command(state, json!({"command":"set_tag_names","vault_id":fixture.vault_id,"names":{"green":"  Production ","red":"Personal"}})).unwrap();
        assert_eq!(
            named["tag_names"],
            json!({"green":"Production","red":"Personal"})
        );
        assert_eq!(named["nodes"], before["nodes"]);
        assert!(run_command(state, json!({"command":"set_tag_names","vault_id":fixture.vault_id,"names":{"green":"Blue"}})).is_err());
        assert_eq!(
            run_command(state, json!({"command":"bootstrap"})).unwrap()["current"],
            named
        );
        let other = run_command(
            state,
            json!({"command":"create_vault","name":"Other names","password":"password123"}),
        )
        .unwrap();
        assert_eq!(other["tag_names"], json!({}));
        assert!(
            run_command(
                state,
                json!({"command":"set_tag_names","vault_id":fixture.vault_id,"names":{}})
            )
            .is_err()
        );
        assert_eq!(
            run_command(state, json!({"command":"bootstrap"})).unwrap()["current"],
            other
        );
        run_command(state, json!({"command":"lock_vault"})).unwrap();
        assert!(
            run_command(
                state,
                json!({"command":"set_tag_names","vault_id":fixture.vault_id,"names":{}})
            )
            .is_err()
        );
        let storage = AppStorage::new(fixture.directory.path(), fixture.directory.path()).unwrap();
        let config = storage.load_config().unwrap();
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("Production")
        );
        assert!(
            !String::from_utf8_lossy(&storage.read_vault(&config.vaults[0]).unwrap())
                .contains("Production")
        );
        let restarted = Arc::new(AppState::new(storage, config));
        assert_eq!(run_command(&restarted,json!({"command":"unlock_vault","vault_id":fixture.vault_id,"password":"password123"})).unwrap(), named);
        let reset = run_command(&restarted,json!({"command":"set_tag_names","vault_id":fixture.vault_id,"names":{"green":"","red":"Red"}})).unwrap();
        assert_eq!(reset["tag_names"], json!({}));
        assert_eq!(reset["nodes"], before["nodes"]);
    }
}
