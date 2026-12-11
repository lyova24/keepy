use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use ssh_key::PrivateKey;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    core::{
        BiometricCredential, CredentialField, FieldKind, SshConnection, UnlockedVault, VaultData,
        VaultEnvelope,
    },
    ssh_session::{EphemeralAgent, SshSessionError, TerminalLauncher, monitor_terminal},
    storage::{AppConfig, AppStorage, Settings, SettingsUpdate, StorageError, VaultRecord},
    view::VaultView,
};

const MIN_PASSWORD_CHARS: usize = 8;

struct Session {
    record: VaultRecord,
    vault: UnlockedVault,
}

pub struct AppState {
    pub(crate) access: Arc<crate::access::AccessHub>,
    pub(crate) access_id: Mutex<Option<Uuid>>,
    generation: std::sync::atomic::AtomicU64,
    desktop: std::sync::atomic::AtomicBool,
    storage: AppStorage,
    config: Mutex<AppConfig>,
    session: Mutex<Option<Session>>,
    last_activity: Mutex<Instant>,
    active_ssh: Mutex<HashMap<(Uuid, Uuid), ActiveSshSession>>,
    biometric_request: Mutex<Option<BiometricRequest>>,
    clipboard: Mutex<Option<crate::clipboard::ClipboardLease>>,
}

struct BiometricRequest {
    vault_id: Uuid,
    ticket: Uuid,
    started: Instant,
}

struct ActiveSshSession {
    id: Uuid,
    agent: EphemeralAgent,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshSessionEnded {
    entry_id: Uuid,
    field_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct Bootstrap {
    pub vaults: Vec<VaultSummary>,
    pub settings: Settings,
    pub current: Option<VaultView>,
    pub active_ssh: Vec<SshSessionEnded>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultSummary {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error(
        "Data changed in another client. Your draft was kept. Cancel and reopen the editor to review the latest data before saving."
    )]
    StaleDraft,
    #[error("clipboard is unavailable; install the matching keepy-pasteboard helper")]
    ClipboardUnavailable,
    #[error("default browser could not be opened")]
    UrlLaunchFailed,
    #[error("YAML is invalid or unsupported; no data was imported")]
    InvalidYaml,
    #[error("application state is unavailable")]
    StateUnavailable,
    #[error("a vault must be unlocked first")]
    Locked,
    #[error("vault does not exist")]
    VaultNotFound,
    #[error("a vault with this name already exists")]
    DuplicateVaultName,
    #[error("vault name must contain between 1 and 80 characters without control characters")]
    InvalidVaultName,
    #[error("master password must contain at least 8 characters")]
    WeakPassword,
    #[error("new password and confirmation do not match")]
    PasswordConfirmationMismatch,
    #[error("choose a new password different from the current password")]
    UnchangedPassword,
    #[error("vault metadata does not match the encrypted file")]
    VaultIdMismatch,
    #[error("Touch ID request expired or was cancelled. Try again or use the master password.")]
    InvalidBiometricRequest,
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Crypto(#[from] crate::core::CryptoError),
    #[error(transparent)]
    Model(#[from] crate::core::ModelError),
    #[error(transparent)]
    Import(#[from] crate::core::ImportError),
    #[error("URL fields must use http:// or https://")]
    InvalidUrl,
    #[error("environment mappings require text, secret or URL fields without NUL characters")]
    InvalidEnvironmentField,
    #[error("SSH field is incomplete or unavailable")]
    InvalidSshField,
    #[error("SSH key passphrase is required")]
    SshPassphraseRequired,
    #[error("SSH key passphrase is incorrect")]
    InvalidSshPassphrase,
    #[error("this SSH connection is already active")]
    SshSessionActive,
    #[error(transparent)]
    SshSession(#[from] SshSessionError),
}

impl AppState {
    /// Broker gate serializes refresh + command + persistence across all clients.
    /// Each connection keeps its own password-verified session and idle timer.
    pub(crate) fn refresh_current(&self) -> Result<(), AppError> {
        let mut config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        *config = self.storage.load_config()?;
        let mut guard = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        if let Some(session) = guard.as_mut() {
            let record = config
                .vaults
                .iter()
                .find(|r| r.id == session.record.id)
                .cloned();
            let result = (|| -> Result<(), AppError> {
                let record = record.ok_or(AppError::VaultNotFound)?;
                let envelope = VaultEnvelope::from_bytes(&self.storage.read_vault(&record)?)?;
                session.vault.refresh(envelope)?;
                session.record = record;
                Ok(())
            })();
            if let Err(error) = result {
                *guard = None;
                drop(guard);
                drop(config);
                self.lock();
                return Err(error);
            }
        }
        drop(guard);
        drop(config);
        self.expire_if_idle();
        let access_id = *self
            .access_id
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        if let Some(id) = access_id
            && !self.access.valid(id)
        {
            self.lock();
        }
        Ok(())
    }

    pub fn new(storage: AppStorage, config: AppConfig) -> Self {
        Self {
            access: Arc::new(crate::access::AccessHub::default()),
            access_id: Mutex::new(None),
            generation: std::sync::atomic::AtomicU64::new(0),
            desktop: std::sync::atomic::AtomicBool::new(false),
            storage,
            config: Mutex::new(config),
            session: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
            active_ssh: Mutex::new(HashMap::new()),
            biometric_request: Mutex::new(None),
            clipboard: Mutex::new(None),
        }
    }

    pub fn touch(&self) {
        if let Ok(mut last) = self.last_activity.lock() {
            *last = Instant::now();
        }
    }
    pub(crate) fn check_preconditions(
        &self,
        revision: Option<&str>,
        settings: Option<&Settings>,
    ) -> Result<(), AppError> {
        if let Some(expected) = settings
            && self
                .config
                .lock()
                .map_err(|_| AppError::StateUnavailable)?
                .settings
                != *expected
        {
            return Err(AppError::StaleDraft);
        }
        if let Some(expected) = revision {
            let session = self
                .session
                .lock()
                .map_err(|_| AppError::StateUnavailable)?;
            if session.as_ref().ok_or(AppError::Locked)?.vault.revision() != expected {
                return Err(AppError::StaleDraft);
            }
        }
        Ok(())
    }

    pub fn spawn_idle_monitor(self: &Arc<Self>, gate: Arc<Mutex<()>>) {
        let state = Arc::downgrade(self);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(1));
                let Some(state) = state.upgrade() else {
                    break;
                };
                if let Ok(_guard) = gate.lock() {
                    if state.refresh_current().is_err() {
                        state.lock();
                    }
                    state.expire_if_idle();
                }
            }
        });
    }

    pub(crate) fn mark_desktop(&self) {
        self.desktop
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn idle_lock_settings(&self) -> (u64, bool) {
        self.config.lock().map_or((300, false), |config| {
            let desktop_exempt = self.desktop.load(std::sync::atomic::Ordering::Relaxed)
                && !config.settings.desktop_idle_lock_enabled;
            (config.settings.auto_lock_seconds, desktop_exempt)
        })
    }

    fn idle_elapsed(&self, timeout: u64) -> bool {
        let elapsed = self
            .last_activity
            .lock()
            .map_or(timeout, |last| last.elapsed().as_secs());
        elapsed >= timeout
    }

    pub(crate) fn desktop_consent_idle_expired(&self) -> bool {
        let (timeout, desktop_exempt) = self.idle_lock_settings();
        desktop_exempt && self.idle_elapsed(timeout)
    }

    fn expire_if_idle(&self) -> bool {
        let (timeout, desktop_exempt) = self.idle_lock_settings();
        if desktop_exempt && self.access_id.lock().is_ok_and(|id| id.is_none()) {
            return false;
        }
        self.idle_elapsed(timeout) && self.lock()
    }

    pub fn lock(&self) -> bool {
        let locked = self.session.lock().is_ok_and(|mut session| {
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            session.take().is_some()
        });
        if let Ok(mut request) = self.biometric_request.lock() {
            *request = None;
        }
        self.stop_ssh_sessions();
        if let Ok(mut clipboard) = self.clipboard.lock() {
            clipboard.take();
        }
        locked
    }

    pub(crate) fn with_access(mut self, access: Arc<crate::access::AccessHub>) -> Self {
        self.access = access;
        self
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub(crate) fn matches_session(&self, vault: Uuid, generation: u64) -> bool {
        self.session.lock().is_ok_and(|session| {
            session.as_ref().is_some_and(|s| s.record.id == vault)
                && self.generation() == generation
        })
    }
    pub(crate) fn retained_session(&self, vault: Uuid) -> Result<Arc<Self>, AppError> {
        let keeper = Arc::new(
            Self::new(self.storage.clone(), self.storage.load_config()?)
                .with_access(self.access.clone()),
        );
        self.grant_session_to(&keeper, vault, Uuid::new_v4())?;
        *keeper
            .access_id
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = None;
        Ok(keeper)
    }
    pub(crate) fn grant_session_to(
        &self,
        target: &Self,
        vault: Uuid,
        id: Uuid,
    ) -> Result<(), AppError> {
        let source = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let source = source
            .as_ref()
            .filter(|s| s.record.id == vault)
            .ok_or(AppError::Locked)?;
        target.lock();
        *target
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(Session {
            record: source.record.clone(),
            vault: source.vault.approved_session_copy(),
        });
        *target
            .access_id
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(id);
        target.touch();
        Ok(())
    }

    pub fn copy_to_clipboard(&self, entry_id: Uuid, field_id: Uuid) -> Result<(), AppError> {
        let seconds = self
            .config
            .lock()
            .map_err(|_| AppError::StateUnavailable)?
            .settings
            .clipboard_clear_seconds;
        let mut lease = self
            .clipboard
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let value = Zeroizing::new(self.field_value(entry_id, field_id)?);
        lease.take();
        *lease = Some(
            crate::clipboard::ClipboardLease::copy(&value, seconds)
                .map_err(|_| AppError::ClipboardUnavailable)?,
        );
        Ok(())
    }

    fn stop_ssh_sessions(&self) {
        let sessions = self
            .active_ssh
            .lock()
            .map(|mut active| std::mem::take(&mut *active))
            .unwrap_or_default();
        for session in sessions.into_values() {
            session.agent.stop();
        }
    }

    pub fn bootstrap(&self) -> Result<Bootstrap, AppError> {
        let config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        let current = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?
            .as_ref()
            .map(|session| VaultView::from_unlocked(&session.vault));
        Ok(Bootstrap {
            vaults: config.vaults.iter().map(VaultSummary::from).collect(),
            settings: config.settings.clone(),
            current,
            active_ssh: self
                .active_ssh
                .lock()
                .map_err(|_| AppError::StateUnavailable)?
                .iter()
                .filter(|(_, session)| !session.agent.is_finished())
                .map(|((entry_id, field_id), _)| SshSessionEnded {
                    entry_id: *entry_id,
                    field_id: *field_id,
                })
                .collect(),
        })
    }

    pub fn create_vault(&self, name: &str, password: &[u8]) -> Result<VaultView, AppError> {
        self.lock();
        self.touch();
        let name = validate_vault_name(name)?;
        validate_password(password)?;

        let mut config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        if config
            .vaults
            .iter()
            .any(|record| same_vault_name(&record.name, &name))
        {
            return Err(AppError::DuplicateVaultName);
        }

        let vault = VaultEnvelope::create(password, VaultData::default())?;
        let id = vault.vault_id();
        let record = VaultRecord {
            id,
            name,
            file_name: format!("{id}.bok"),
        };
        self.storage
            .write_vault(&record, &vault.envelope().to_bytes()?)?;
        config.vaults.push(record.clone());
        if let Err(error) = self.storage.save_config(&config) {
            config.vaults.retain(|candidate| candidate.id != id);
            self.storage.remove_vault(&record);
            return Err(error.into());
        }
        drop(config);

        let view = VaultView::from_unlocked(&vault);
        *self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(Session { record, vault });
        *self
            .access_id
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = None;
        Ok(view)
    }

    pub fn unlock_vault(&self, vault_id: Uuid, password: &[u8]) -> Result<VaultView, AppError> {
        self.unlock(vault_id, password, VaultView::from_unlocked)
    }

    pub(crate) fn unlock_vault_for_run(
        &self,
        vault_id: Uuid,
        password: &[u8],
    ) -> Result<(), AppError> {
        self.unlock(vault_id, password, |_| ())
    }

    fn unlock<T>(
        &self,
        vault_id: Uuid,
        password: &[u8],
        result: impl FnOnce(&UnlockedVault) -> T,
    ) -> Result<T, AppError> {
        self.lock();
        self.touch();
        let record = self
            .config
            .lock()
            .map_err(|_| AppError::StateUnavailable)?
            .vaults
            .iter()
            .find(|record| record.id == vault_id)
            .cloned()
            .ok_or(AppError::VaultNotFound)?;
        let envelope = VaultEnvelope::from_bytes(&self.storage.read_vault(&record)?)?;
        if envelope.vault_id() != record.id {
            return Err(AppError::VaultIdMismatch);
        }
        let vault = envelope.unlock(password)?;
        let result = result(&vault);
        *self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(Session { record, vault });
        *self
            .access_id
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = None;
        Ok(result)
    }

    pub fn rename_vault(&self, vault_id: Uuid, name: &str) -> Result<VaultSummary, AppError> {
        let name = validate_vault_name(name)?;
        // Match bootstrap's config -> session lock order. No visible state is
        // changed until the registry has been committed successfully.
        let mut config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        let mut session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let current = session
            .as_mut()
            .filter(|s| s.record.id == vault_id)
            .ok_or(AppError::Locked)?;
        if config
            .vaults
            .iter()
            .any(|record| record.id != vault_id && same_vault_name(&record.name, &name))
        {
            return Err(AppError::DuplicateVaultName);
        }
        if current.record.name == name {
            return Ok(VaultSummary::from(&current.record));
        }
        let mut next = config.clone();
        let record = next
            .vaults
            .iter_mut()
            .find(|record| record.id == vault_id)
            .ok_or(AppError::VaultNotFound)?;
        record.name = name;
        let record = record.clone();
        self.storage.save_config(&next)?;
        *config = next;
        current.record = record;
        self.touch();
        Ok(VaultSummary::from(&current.record))
    }

    pub fn change_master_password(
        &self,
        vault_id: Uuid,
        current_password: &[u8],
        new_password: &[u8],
        confirmation: &[u8],
    ) -> Result<(), AppError> {
        validate_password(new_password)?;
        if new_password != confirmation {
            return Err(AppError::PasswordConfirmationMismatch);
        }
        if new_password == current_password {
            return Err(AppError::UnchangedPassword);
        }
        // Serialize with lock/biometric unlock; a stale form can never target
        // whichever vault happens to be open when the request is received.
        let mut pending = self
            .biometric_request
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let mut session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let current = session
            .as_ref()
            .filter(|s| s.record.id == vault_id)
            .ok_or(AppError::Locked)?;
        let next = current
            .vault
            .prepare_password_change(current_password, new_password)?;
        self.storage
            .write_vault(&current.record, &next.to_bytes()?)?;
        // Only a successful atomic write invalidates the session and old
        // biometric binding. On failure the previous session stays usable.
        *session = None;
        *pending = None;
        drop(session);
        drop(pending);
        self.lock();
        Ok(())
    }

    fn biometric_envelope(&self, vault_id: Uuid) -> Result<(VaultRecord, VaultEnvelope), AppError> {
        let record = self
            .config
            .lock()
            .map_err(|_| AppError::StateUnavailable)?
            .vaults
            .iter()
            .find(|record| record.id == vault_id)
            .cloned()
            .ok_or(AppError::VaultNotFound)?;
        let envelope = VaultEnvelope::from_bytes(&self.storage.read_vault(&record)?)?;
        if envelope.vault_id() != vault_id {
            return Err(AppError::VaultIdMismatch);
        }
        Ok((record, envelope))
    }

    pub fn biometric_binding(&self, vault_id: Uuid) -> Result<String, AppError> {
        Ok(self.biometric_envelope(vault_id)?.1.biometric_binding()?)
    }

    pub fn enroll_biometric(
        &self,
        vault_id: Uuid,
        password: &[u8],
    ) -> Result<BiometricCredential, AppError> {
        let session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let current = session
            .as_ref()
            .filter(|s| s.record.id == vault_id)
            .ok_or(AppError::Locked)?;
        // Verify the current on-disk wrapping, not a stale in-memory envelope.
        let envelope = VaultEnvelope::from_bytes(&self.storage.read_vault(&current.record)?)?;
        if envelope.vault_id() != vault_id {
            return Err(AppError::VaultIdMismatch);
        }
        self.touch();
        Ok(envelope.biometric_credential(password)?)
    }

    pub fn begin_biometric_unlock(&self, vault_id: Uuid) -> Result<Uuid, AppError> {
        self.lock();
        self.biometric_envelope(vault_id)?;
        self.touch();
        let ticket = Uuid::new_v4();
        *self
            .biometric_request
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(BiometricRequest {
            vault_id,
            ticket,
            started: Instant::now(),
        });
        Ok(ticket)
    }

    pub fn unlock_biometric(
        &self,
        vault_id: Uuid,
        ticket: Uuid,
        credential: &BiometricCredential,
    ) -> Result<VaultView, AppError> {
        // The lock also serializes installation of the session against locking.
        let mut pending = self
            .biometric_request
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let request = pending
            .take()
            .filter(|r| {
                r.vault_id == vault_id
                    && r.ticket == ticket
                    && r.started.elapsed() < Duration::from_secs(60)
            })
            .ok_or(AppError::InvalidBiometricRequest)?;
        let (record, envelope) = self.biometric_envelope(request.vault_id)?;
        let vault = envelope.unlock_biometric(credential)?;
        let view = VaultView::from_unlocked(&vault);
        *self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)? = Some(Session { record, vault });
        self.touch();
        Ok(view)
    }

    pub fn mutate<F>(&self, operation: F) -> Result<VaultView, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<(), AppError>,
    {
        self.mutate_current(None, operation)
    }

    pub fn set_tag_names(
        &self,
        vault_id: Uuid,
        names: std::collections::BTreeMap<crate::core::TagColor, String>,
    ) -> Result<VaultView, AppError> {
        self.mutate_current(Some(vault_id), |data| {
            data.set_tag_names(names)?;
            Ok(())
        })
    }

    pub fn set_tray_tags(
        &self,
        vault_id: Uuid,
        tags: Vec<crate::core::TagColor>,
    ) -> Result<VaultView, AppError> {
        self.mutate_current(Some(vault_id), |data| {
            data.set_tray_tags(tags)?;
            Ok(())
        })
    }

    fn mutate_current<F>(
        &self,
        expected_vault: Option<Uuid>,
        operation: F,
    ) -> Result<VaultView, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<(), AppError>,
    {
        let mut session_guard = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let session = session_guard
            .as_mut()
            .filter(|session| expected_vault.is_none_or(|id| id == session.record.id))
            .ok_or(AppError::Locked)?;
        let mut next_data = session.vault.data().clone();
        operation(&mut next_data)?;
        let next_envelope = session.vault.prepare_update(&next_data)?;
        self.storage
            .write_vault(&session.record, &next_envelope.to_bytes()?)?;
        session.vault.commit(next_data, next_envelope);
        Ok(VaultView::from_unlocked(&session.vault))
    }

    pub(crate) fn read_ssh_credential(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        field_id: Uuid,
    ) -> Result<serde_json::Value, AppError> {
        let session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let current = session
            .as_ref()
            .filter(|s| s.record.id == vault_id)
            .ok_or(AppError::Locked)?;
        let data = current.vault.data();
        let field = data
            .field(entry_id, field_id)
            .ok_or(crate::core::ModelError::FieldNotFound)?;
        let connection = field
            .ssh
            .as_ref()
            .filter(|_| field.kind == FieldKind::Ssh)
            .ok_or(AppError::InvalidSshField)?;
        let key = data
            .ssh_keys
            .iter()
            .find(|k| k.id == connection.key_id)
            .ok_or(crate::core::ModelError::SshKeyNotFound)?;
        Ok(
            serde_json::json!({"entry_id":entry_id,"id":field_id,"kind":"ssh","connection":connection,"key":key}),
        )
    }
    pub(crate) fn read_fields(
        &self,
        vault_id: Uuid,
        fields: &[(Uuid, Uuid)],
    ) -> Result<serde_json::Value, AppError> {
        self.with_read_fields(vault_id, fields, |_, resolved| {
            let values = fields
                .iter()
                .zip(resolved)
                .map(|((entry_id, _), field)| {
                    let mut row =
                        serde_json::json!({"entry_id":entry_id,"id":field.id,"kind":field.kind});
                    row["value"] = if field.kind == FieldKind::Ssh {
                        serde_json::to_value(&field.ssh).unwrap_or_default()
                    } else {
                        serde_json::Value::String(field.value.clone())
                    };
                    row
                })
                .collect();
            Ok(serde_json::Value::Array(values))
        })
    }

    pub(crate) fn resolve_run_fields(
        &self,
        vault_id: Uuid,
        fields: &[(Uuid, Uuid)],
        check_only: bool,
    ) -> Result<serde_json::Value, AppError> {
        self.with_read_fields(vault_id, fields, |revision, resolved| {
            if resolved
                .iter()
                .any(|field| field.kind == FieldKind::Ssh || field.value.contains('\0'))
            {
                return Err(AppError::InvalidEnvironmentField);
            }
            if check_only {
                return Ok(serde_json::Value::Null);
            }
            let values: Vec<_> = resolved.into_iter().map(|field| &field.value).collect();
            Ok(serde_json::json!({"revision":revision,"values":values}))
        })
    }

    fn with_read_fields<T>(
        &self,
        vault_id: Uuid,
        fields: &[(Uuid, Uuid)],
        use_fields: impl FnOnce(&str, Vec<&CredentialField>) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        if fields.is_empty() || fields.len() > 128 {
            return Err(crate::core::ModelError::FieldNotFound.into());
        }
        let session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let current = session
            .as_ref()
            .filter(|s| s.record.id == vault_id)
            .ok_or(AppError::Locked)?;
        let data = current.vault.data();
        // Validate the complete request before copying any sensitive value.
        let resolved: Vec<_> = fields
            .iter()
            .map(|(entry, field)| {
                data.field(*entry, *field)
                    .ok_or(crate::core::ModelError::FieldNotFound)
            })
            .collect::<Result<_, _>>()?;
        use_fields(current.vault.revision(), resolved)
    }
    pub fn field_value(&self, entry_id: Uuid, field_id: Uuid) -> Result<String, AppError> {
        self.session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?
            .as_ref()
            .ok_or(AppError::Locked)?
            .vault
            .data()
            .field(entry_id, field_id)
            .map(|field| field.value.clone())
            .ok_or(AppError::Model(crate::core::ModelError::NodeNotFound))
    }

    pub fn open_url(&self, entry_id: Uuid, field_id: Uuid) -> Result<String, AppError> {
        self.dispatch_url(entry_id, field_id, |url| Ok(url.to_owned()))
    }

    pub fn launch_url(&self, entry_id: Uuid, field_id: Uuid) -> Result<(), AppError> {
        self.dispatch_url(entry_id, field_id, |url| {
            crate::clipboard::ClipboardLease::open_url(url)
                .map_err(|_| AppError::UrlLaunchFailed)?;
            Ok(())
        })
    }

    fn dispatch_url<T>(
        &self,
        entry_id: Uuid,
        field_id: Uuid,
        launch: impl FnOnce(&str) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let url = session
            .as_ref()
            .ok_or(AppError::Locked)?
            .vault
            .data()
            .field(entry_id, field_id)
            .filter(|field| field.kind == FieldKind::Url)
            .map(|field| field.value.trim())
            .ok_or(AppError::InvalidUrl)?;
        if !valid_external_url(url) {
            return Err(AppError::InvalidUrl);
        }
        launch(url)
    }

    pub fn connect_ssh(
        self: &Arc<Self>,
        entry_id: Uuid,
        field_id: Uuid,
        passphrase: Option<&str>,
    ) -> Result<(), AppError> {
        let mut active = self
            .active_ssh
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let (connection, private_key, key_name) = self.ssh_connection(entry_id, field_id)?;
        active.retain(|_, session| !session.agent.is_finished());
        if active.contains_key(&(entry_id, field_id)) {
            return Err(AppError::SshSessionActive);
        }

        let private_key = unlock_ssh_private_key(private_key.as_str(), passphrase)?;

        let agent = EphemeralAgent::start(private_key, key_name)?;
        let terminal = TerminalLauncher::detect()?;
        let child = terminal.launch_ssh(
            agent.socket_path(),
            agent.identity_path(),
            &connection.user,
            &connection.address,
            connection.port,
        )?;
        let session_key = (entry_id, field_id);
        let session_id = Uuid::new_v4();
        let cancel = agent.cancellation_sender();
        let socket_path = agent.socket_path().to_owned();
        active.insert(
            session_key,
            ActiveSshSession {
                id: session_id,
                agent,
            },
        );
        drop(active);
        let state = Arc::downgrade(self);
        monitor_terminal(child, cancel, socket_path, move || {
            if let Some(state) = state.upgrade()
                && let Ok(mut active) = state.active_ssh.lock()
                && active
                    .get(&session_key)
                    .is_some_and(|session| session.id == session_id)
            {
                active.remove(&session_key);
            }
        });
        Ok(())
    }

    pub fn prepare_ssh(
        &self,
        entry_id: Uuid,
        field_id: Uuid,
        passphrase: Option<&str>,
    ) -> Result<serde_json::Value, AppError> {
        let mut active = self
            .active_ssh
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let (connection, key, name) = self.ssh_connection(entry_id, field_id)?;
        active.retain(|_, session| !session.agent.is_finished());
        if active.contains_key(&(entry_id, field_id)) {
            return Err(AppError::SshSessionActive);
        }
        let agent = EphemeralAgent::start(unlock_ssh_private_key(&key, passphrase)?, name)?;
        let args: Vec<_> = crate::ssh_session::ssh_arguments(
            agent.socket_path(),
            agent.identity_path(),
            &connection.user,
            &connection.address,
            connection.port,
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        let id = Uuid::new_v4();
        active.insert((entry_id, field_id), ActiveSshSession { id, agent });
        self.touch();
        Ok(
            serde_json::json!({"lease_id":id,"program":crate::platform::ssh_program(),"args":args,"expires_in":300}),
        )
    }

    pub fn finish_ssh(&self, id: Uuid) -> Result<(), AppError> {
        let mut active = self
            .active_ssh
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        active.retain(|_, session| session.id != id);
        Ok(())
    }

    fn ssh_connection(
        &self,
        entry_id: Uuid,
        field_id: Uuid,
    ) -> Result<(SshConnection, Zeroizing<String>, String), AppError> {
        let session = self
            .session
            .lock()
            .map_err(|_| AppError::StateUnavailable)?;
        let data = session.as_ref().ok_or(AppError::Locked)?.vault.data();
        let field = data
            .field(entry_id, field_id)
            .ok_or(AppError::InvalidSshField)?;
        if field.kind != FieldKind::Ssh {
            return Err(AppError::InvalidSshField);
        }
        let connection = field.ssh.clone().ok_or(AppError::InvalidSshField)?;
        let key = data
            .ssh_key(connection.key_id)
            .ok_or(AppError::InvalidSshField)?;
        Ok((
            connection,
            Zeroizing::new(key.private_key.clone()),
            key.name.clone(),
        ))
    }

    pub fn save_settings(&self, update: SettingsUpdate) -> Result<(), AppError> {
        let mut config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        let mut settings = config.settings.clone();
        settings.apply(update);
        let previous = std::mem::replace(&mut config.settings, settings);
        if let Err(error) = self.storage.save_config(&config) {
            config.settings = previous;
            return Err(error.into());
        }
        Ok(())
    }

    pub fn patch_security_settings(
        &self,
        auto_lock_seconds: Option<u64>,
        clipboard_clear_seconds: Option<u64>,
    ) -> Result<(), AppError> {
        let mut config = self.config.lock().map_err(|_| AppError::StateUnavailable)?;
        let mut next = config.clone();
        if let Some(seconds) = auto_lock_seconds {
            next.settings.auto_lock_seconds = seconds;
        }
        if let Some(seconds) = clipboard_clear_seconds {
            next.settings.clipboard_clear_seconds = seconds;
        }
        next.settings.validate()?;
        self.storage.save_config(&next)?;
        *config = next;
        Ok(())
    }
}

impl From<&VaultRecord> for VaultSummary {
    fn from(record: &VaultRecord) -> Self {
        Self {
            id: record.id,
            name: record.name.clone(),
        }
    }
}

fn validate_vault_name(name: &str) -> Result<String, AppError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(AppError::InvalidVaultName);
    }
    Ok(name.to_owned())
}

fn same_vault_name(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

fn validate_password(password: &[u8]) -> Result<(), AppError> {
    let password = std::str::from_utf8(password).map_err(|_| AppError::WeakPassword)?;
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::WeakPassword);
    }
    Ok(())
}

fn unlock_ssh_private_key(encoded: &str, passphrase: Option<&str>) -> Result<PrivateKey, AppError> {
    let parsed =
        PrivateKey::from_openssh(encoded.as_bytes()).map_err(|_| AppError::InvalidSshField)?;
    if !parsed.is_encrypted() {
        return Ok(parsed);
    }
    let passphrase = passphrase
        .filter(|value| !value.is_empty())
        .ok_or(AppError::SshPassphraseRequired)?;
    parsed
        .decrypt(passphrase.as_bytes())
        .map_err(|_| AppError::InvalidSshPassphrase)
}

fn valid_external_url(url: &str) -> bool {
    let Some(remainder) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || authority.matches('@').count() > 1
    {
        return false;
    }
    let bytes = url.as_bytes();
    if bytes.iter().enumerate().any(|(i, b)| {
        *b == b'%'
            && (bytes.get(i + 1).is_none_or(|c| !c.is_ascii_hexdigit())
                || bytes.get(i + 2).is_none_or(|c| !c.is_ascii_hexdigit()))
    }) {
        return false;
    }
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(ip) = host_port.strip_prefix('[') {
        let Some((ip, tail)) = ip.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (
            ip,
            if tail.is_empty() {
                None
            } else {
                let Some(port) = tail.strip_prefix(':') else {
                    return false;
                };
                Some(port)
            },
        )
    } else {
        let (host, port) = host_port
            .split_once(':')
            .map_or((host_port, None), |(h, p)| (h, Some(p)));
        if !host.trim_end_matches('.').split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.chars().all(|c| c.is_alphanumeric() || c == '-')
        }) {
            return false;
        }
        (host, port)
    };
    !host.is_empty() && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
}

#[cfg(test)]
mod tests {
    use getrandom::{SysRng, rand_core::UnwrapErr};
    use ssh_key::{Algorithm, LineEnding, PrivateKey};
    use tempfile::tempdir;

    use super::*;
    use crate::core::FieldInput;

    #[test]
    fn inactivity_expires_the_session_and_activity_resets_the_deadline() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(directory.path(), directory.path()).unwrap();
        let mut config = AppConfig::default();
        config.settings.lock_on_computer_lock = false;
        let state = AppState::new(storage, config);
        state.create_vault("Idle", b"test-password").unwrap();
        *state.last_activity.lock().unwrap() = Instant::now()
            .checked_sub(Duration::from_secs(301))
            .unwrap();
        state.touch();
        assert!(!state.expire_if_idle());
        *state.last_activity.lock().unwrap() = Instant::now()
            .checked_sub(Duration::from_secs(301))
            .unwrap();
        assert!(state.expire_if_idle());
        assert!(state.bootstrap().unwrap().current.is_none());
    }

    #[test]
    fn passive_refresh_does_not_renew_activity_and_expiry_is_checked_before_commands() {
        let directory = tempdir().unwrap();
        let state = AppState::new(
            AppStorage::new(directory.path(), directory.path()).unwrap(),
            AppConfig::default(),
        );
        state.create_vault("Idle", b"password123").unwrap();
        state.patch_security_settings(Some(60), Some(5)).unwrap();
        *state.last_activity.lock().unwrap() =
            Instant::now().checked_sub(Duration::from_secs(59)).unwrap();
        let before = *state.last_activity.lock().unwrap();
        state.refresh_current().unwrap();
        state.bootstrap().unwrap();
        assert_eq!(*state.last_activity.lock().unwrap(), before);
        state.touch();
        state.refresh_current().unwrap();
        assert!(state.bootstrap().unwrap().current.is_some());
        *state.last_activity.lock().unwrap() =
            Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
        state.refresh_current().unwrap();
        assert!(state.bootstrap().unwrap().current.is_none());
    }

    #[test]
    fn desktop_never_preserves_the_saved_interval_and_only_exempts_the_desktop_session() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(directory.path(), directory.path()).unwrap();
        let mut config = AppConfig::default();
        config.settings.auto_lock_seconds = 127;
        config.settings.desktop_idle_lock_enabled = false;
        storage.save_config(&config).unwrap();

        let desktop = Arc::new(AppState::new(storage.clone(), config));
        let mut response = Vec::new();
        crate::protocol::serve_shared(
            &b"{\"id\":1,\"command\":\"bootstrap\",\"desktop\":true}\n"[..],
            &mut response,
            &desktop,
            &Mutex::new(()),
        )
        .unwrap();
        let bootstrap: serde_json::Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(bootstrap["result"]["settings"]["auto_lock_seconds"], 127);
        assert_eq!(
            bootstrap["result"]["settings"]["desktop_idle_lock_enabled"],
            false
        );

        let vault = desktop
            .create_vault("Desktop", b"test-password")
            .unwrap()
            .id;
        let retained = desktop.retained_session(vault).unwrap();
        let cli = AppState::new(storage.clone(), storage.load_config().unwrap());
        cli.unlock_vault(vault, b"test-password").unwrap();
        for state in [&*desktop, &*retained, &cli] {
            *state.last_activity.lock().unwrap() = Instant::now()
                .checked_sub(Duration::from_secs(128))
                .unwrap();
            state.refresh_current().unwrap();
        }
        assert!(desktop.bootstrap().unwrap().current.is_some());
        assert!(retained.bootstrap().unwrap().current.is_none());
        assert!(cli.bootstrap().unwrap().current.is_none());
        assert!(desktop.lock());
        assert!(desktop.bootstrap().unwrap().current.is_none());

        desktop.unlock_vault(vault, b"test-password").unwrap();
        desktop
            .save_settings(serde_json::from_str(r#"{"desktop_idle_lock_enabled":true}"#).unwrap())
            .unwrap();
        *desktop.last_activity.lock().unwrap() = Instant::now()
            .checked_sub(Duration::from_secs(128))
            .unwrap();
        desktop.refresh_current().unwrap();
        let restored = desktop.bootstrap().unwrap();
        assert!(restored.current.is_none());
        assert_eq!(restored.settings.auto_lock_seconds, 127);
    }

    #[test]
    fn desktop_never_keeps_approver_and_agent_inactivity_checks_for_consent() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(directory.path(), directory.path()).unwrap();
        let mut config = AppConfig::default();
        config.settings.desktop_idle_lock_enabled = false;
        storage.save_config(&config).unwrap();
        let desktop = Arc::new(AppState::new(storage.clone(), config.clone()));
        desktop.mark_desktop();
        let vault = desktop
            .create_vault("Desktop", b"test-password")
            .unwrap()
            .id;
        let hub = &desktop.access;
        hub.list(&desktop).unwrap();

        for approver_idle in [true, false] {
            let agent =
                Arc::new(AppState::new(storage.clone(), config.clone()).with_access(hub.clone()));
            agent.mark_desktop();
            let request = hub
                .request(
                    &agent,
                    vault,
                    crate::access::Scope {
                        operation: "metadata".into(),
                        resources: vec![vault],
                    },
                    3600,
                    "Test".into(),
                    "gui".into(),
                )
                .unwrap();
            let id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
            hub.decide(&desktop, id, true).unwrap();
            assert!(hub.valid(id));
            let idle = if approver_idle { &desktop } else { &agent };
            *idle.last_activity.lock().unwrap() = Instant::now()
                .checked_sub(Duration::from_secs(301))
                .unwrap();
            idle.refresh_current().unwrap();
            assert!(!hub.valid(id));
            assert!(agent.bootstrap().unwrap().current.is_none());
            assert!(desktop.bootstrap().unwrap().current.is_some());
        }
    }

    #[test]
    fn accepts_master_passwords_from_eight_characters() {
        assert!(validate_password(b"12345678").is_ok());
        assert!(validate_password(b"1234567").is_err());
    }

    #[test]
    fn biometric_tickets_expire_and_cannot_cross_vaults_or_service_restarts() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(directory.path(), directory.path()).unwrap();
        let state = AppState::new(storage.clone(), AppConfig::default());
        let first = state.create_vault("First", b"test-password").unwrap().id;
        let credential = state.enroll_biometric(first, b"test-password").unwrap();
        let second = state.create_vault("Second", b"other-password").unwrap().id;
        let ticket = state.begin_biometric_unlock(first).unwrap();
        state
            .biometric_request
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .started -= Duration::from_secs(61);
        assert!(state.unlock_biometric(first, ticket, &credential).is_err());
        let ticket = state.begin_biometric_unlock(second).unwrap();
        assert!(state.unlock_biometric(second, ticket, &credential).is_err());
        assert!(state.bootstrap().unwrap().current.is_none());
        let ticket = state.begin_biometric_unlock(first).unwrap();
        let restarted = AppState::new(storage.clone(), storage.load_config().unwrap());
        assert!(
            restarted
                .unlock_biometric(first, ticket, &credential)
                .is_err()
        );
        let fresh = restarted.begin_biometric_unlock(first).unwrap();
        assert_eq!(
            restarted
                .unlock_biometric(first, fresh, &credential)
                .unwrap()
                .id,
            first
        );
    }

    #[test]
    fn external_urls_are_limited_to_valid_http_destinations() {
        assert!(valid_external_url("https://example.com/path"));
        assert!(valid_external_url("http://localhost:8080"));
        assert!(!valid_external_url("javascript:alert(1)"));
        assert!(!valid_external_url("https:///missing-host"));
        assert!(!valid_external_url("https://example.com/bad path"));
        assert!(valid_external_url("https://[::1]:8080/path?q=%20"));
        for invalid in [
            "https://?token=x",
            "http://host:0",
            "http://host:bad",
            "https://[bad]",
            "https://host/%ZZ",
            "https://host/\u{1b}",
            "https://bad..host",
        ] {
            assert!(!valid_external_url(invalid));
        }
    }

    #[test]
    fn url_dispatch_revalidates_masked_fields_and_redacts_launch_errors() {
        let directory = tempdir().unwrap();
        let state = AppState::new(
            AppStorage::new(directory.path(), directory.path()).unwrap(),
            AppConfig::default(),
        );
        state.create_vault("URLs", b"password123").unwrap();
        let entry = state
            .mutate(|data| {
                data.add_entry(
                    None,
                    "Fixture",
                    vec![FieldInput {
                        id: None,
                        label: "URL".into(),
                        value: "https://example.test/private?token=synthetic".into(),
                        kind: FieldKind::Url,
                        masked: true,
                        ssh: None,
                        tags: None,
                    }],
                )?;
                Ok(())
            })
            .unwrap();
        let entry = &entry.nodes[0];
        let json = serde_json::to_value(entry).unwrap();
        let id = Uuid::parse_str(json["id"].as_str().unwrap()).unwrap();
        let field = Uuid::parse_str(json["fields"][0]["id"].as_str().unwrap()).unwrap();
        let result = state.dispatch_url(id, field, |url| {
            assert!(url.starts_with("https://"));
            Err::<(), _>(AppError::UrlLaunchFailed)
        });
        assert_eq!(
            result.unwrap_err().to_string(),
            "default browser could not be opened"
        );
        state.lock();
        assert!(matches!(
            state.dispatch_url::<()>(id, field, |_| panic!("must not launch")),
            Err(AppError::Locked)
        ));
    }

    #[test]
    fn encrypted_ssh_keys_require_the_correct_in_memory_passphrase() {
        let encrypted = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
            .unwrap()
            .encrypt(&mut SysRng, b"correct horse")
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();

        assert!(matches!(
            unlock_ssh_private_key(encrypted.as_str(), None),
            Err(AppError::SshPassphraseRequired)
        ));
        assert!(matches!(
            unlock_ssh_private_key(encrypted.as_str(), Some("wrong")),
            Err(AppError::InvalidSshPassphrase)
        ));
        assert!(unlock_ssh_private_key(encrypted.as_str(), Some("correct horse")).is_ok());
    }

    #[test]
    fn creates_and_reopens_multiple_independent_vaults() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(
            directory.path().join("config"),
            directory.path().join("data"),
        )
        .unwrap();
        let state = AppState::new(storage.clone(), AppConfig::default());

        let first = state
            .create_vault("Work", b"a sufficiently long password")
            .unwrap();
        state
            .mutate(|data| {
                data.add_entry(
                    None,
                    "Example service",
                    vec![FieldInput {
                        tags: None,
                        id: None,
                        label: "Token".to_owned(),
                        value: "synthetic-test-value".to_owned(),
                        kind: crate::core::FieldKind::Secret,
                        masked: true,
                        ssh: None,
                    }],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(state.lock());

        let second = state
            .create_vault("Personal", b"another sufficiently long password")
            .unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(storage.load_config().unwrap().vaults.len(), 2);

        state.lock();
        let reopened = state
            .unlock_vault(first.id, b"a sufficiently long password")
            .unwrap();
        assert_eq!(reopened.nodes.len(), 1);
    }

    #[test]
    fn locking_the_vault_stops_active_ephemeral_ssh_agents() {
        let directory = tempdir().unwrap();
        let storage = AppStorage::new(
            directory.path().join("config"),
            directory.path().join("data"),
        )
        .unwrap();
        let state = AppState::new(storage, AppConfig::default());
        state
            .create_vault("Work", b"a sufficiently long password")
            .unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let agent = EphemeralAgent::start_for_test(&directory.path().join("runtime"), key).unwrap();
        let socket = agent.socket_path().to_owned();
        state.active_ssh.lock().unwrap().insert(
            (Uuid::new_v4(), Uuid::new_v4()),
            ActiveSshSession {
                id: Uuid::new_v4(),
                agent,
            },
        );

        assert!(state.lock());

        assert!(!socket.exists());
        assert!(state.active_ssh.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
#[path = "app/vault_management_tests.rs"]
mod vault_management_tests;
