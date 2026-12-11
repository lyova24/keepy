//! Consent belongs to a specific live service connection, never to a UID/token alone.
mod grants;

use crate::{app::AppState, protocol::Command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub operation: String,
    pub resources: Vec<Uuid>,
}
struct Consent {
    id: Uuid,
    owner: Weak<AppState>,
    owner_generation: u64,
    vault: Uuid,
    scope: Scope,
    label: String,
    channel: String,
    lifetime: u64,
    phase: String,
    deadline: Instant,
    expires_at: u64,
    approver: Weak<AppState>,
    approver_generation: u64,
}
#[derive(Default)]
pub(crate) struct AccessHub {
    requests: Mutex<Vec<Consent>>,
    ui: Mutex<Vec<(Weak<AppState>, Instant)>>,
    grants: Mutex<Vec<grants::Grant>>,
}
fn epoch_after(seconds: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + seconds
}
impl Consent {
    fn expire(&mut self) {
        if !matches!(self.phase.as_str(), "pending" | "approved") {
            return;
        }
        let owner = self.owner.upgrade();
        let invalid = Instant::now() >= self.deadline
            || owner
                .as_ref()
                .is_none_or(|s| s.generation() != self.owner_generation)
            || (self.phase == "approved"
                && (owner
                    .as_ref()
                    .is_none_or(|s| !s.matches_session(self.vault, self.owner_generation))
                    || self.approver.upgrade().is_none_or(|s| {
                        !s.matches_session(self.vault, self.approver_generation)
                            || s.desktop_consent_idle_expired()
                    })));
        if invalid {
            self.phase = "expired".into();
            if let Some(owner) = owner
                && owner.generation() == self.owner_generation
            {
                owner.lock();
            }
        }
    }
    fn view(&self) -> Value {
        json!({"request_id":self.id,"vault_id":self.vault,"scope":self.scope,"label":self.label,"approval_channel":self.channel,"lifetime_seconds":self.lifetime,"state":self.phase,"expires_at":self.expires_at})
    }
}
impl AccessHub {
    fn validate_scope(
        vault: Uuid,
        scope: &Scope,
        lifetime: u64,
        label: &str,
    ) -> Result<(), String> {
        if !(15..=3600).contains(&lifetime)
            || label.chars().count() > 80
            || label.chars().any(char::is_control)
            || scope.resources.is_empty()
            || scope.resources.len() > 128
            || !["metadata", "read", "write"].contains(&scope.operation.as_str())
            || (matches!(scope.operation.as_str(), "metadata" | "write")
                && scope.resources != [vault])
        {
            return Err("Unsupported scope: metadata/write require the vault UUID; read accepts exact field UUIDs or the vault UUID. Lifetime is 15–3600 seconds.".into());
        }
        Ok(())
    }
    pub fn valid(&self, id: Uuid) -> bool {
        self.requests.lock().is_ok_and(|mut requests| {
            requests.iter_mut().find(|r| r.id == id).is_some_and(|r| {
                r.expire();
                r.phase == "approved"
            })
        })
    }
    pub fn request(
        &self,
        owner: &Arc<AppState>,
        vault: Uuid,
        scope: Scope,
        lifetime: u64,
        label: String,
        channel: String,
    ) -> Result<Value, String> {
        Self::validate_scope(vault, &scope, lifetime, &label)?;
        if !["cli", "gui"].contains(&channel.as_str()) {
            return Err("Unsupported approval channel.".into());
        }
        let previous = *owner.access_id.lock().map_err(|_| "service unavailable")?;
        if let Some(id) = previous {
            if self.valid(id) {
                return Err("Cancel the active grant before requesting access again.".into());
            }
            *owner.access_id.lock().map_err(|_| "service unavailable")? = None;
        }
        if owner
            .bootstrap()
            .map_err(|e| e.to_string())?
            .current
            .is_some()
        {
            return Err("Lock this connection before requesting agent access.".into());
        }
        let mut ui = self.ui.lock().map_err(|_| "service unavailable")?;
        ui.retain(|(s, t)| s.strong_count() > 0 && t.elapsed() < Duration::from_secs(10));
        if channel == "gui" && ui.is_empty() {
            return Ok(
                json!({"state":"unavailable","message":"Open the matching Keepy desktop app, then retry. Approval is available under Agent Access."}),
            );
        }
        drop(ui);
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        for request in requests.iter_mut() {
            request.expire();
        }
        requests.retain(|r| {
            r.owner.strong_count() > 0
                && (matches!(r.phase.as_str(), "pending" | "approved")
                    || r.deadline.elapsed().as_secs() < 600)
        });
        if requests.len() >= 128
            || requests
                .iter()
                .any(|r| r.owner.ptr_eq(&Arc::downgrade(owner)) && r.phase == "pending")
        {
            return Err("A request is already pending or the consent queue is full.".into());
        }
        owner.touch();
        let consent = Consent {
            id: Uuid::new_v4(),
            owner: Arc::downgrade(owner),
            owner_generation: owner.generation(),
            vault,
            scope,
            label,
            channel,
            lifetime,
            phase: "pending".into(),
            deadline: Instant::now() + Duration::from_secs(120),
            expires_at: epoch_after(120),
            approver: Weak::new(),
            approver_generation: 0,
        };
        let view = consent.view();
        requests.push(consent);
        Ok(view)
    }
    pub fn status(&self, owner: &Arc<AppState>, id: Uuid, cancel: bool) -> Result<Value, String> {
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let r = requests
            .iter_mut()
            .find(|r| r.id == id && r.owner.ptr_eq(&Arc::downgrade(owner)))
            .ok_or("Request is unavailable on this connection.")?;
        r.expire();
        if cancel {
            r.phase = "cancelled".into();
            if owner.generation() == r.owner_generation {
                owner.lock();
            }
        }
        Ok(r.view())
    }
    pub fn list(&self, ui: &Arc<AppState>) -> Result<Value, String> {
        if ui
            .access_id
            .lock()
            .map_err(|_| "service unavailable")?
            .is_some()
        {
            return Err("Agent connections cannot act as an approval UI.".into());
        }
        let mut surfaces = self.ui.lock().map_err(|_| "service unavailable")?;
        surfaces.retain(|(s, _)| s.strong_count() > 0 && !s.ptr_eq(&Arc::downgrade(ui)));
        surfaces.push((Arc::downgrade(ui), Instant::now()));
        drop(surfaces);
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let mut views: Vec<_> = requests
            .iter_mut()
            .rev()
            .map(|r| {
                r.expire();
                r.view()
            })
            .collect();
        views.sort_by_key(|r| match r["state"].as_str() {
            Some("pending") => 0,
            Some("approved") => 1,
            _ => 2,
        });
        Ok(json!(views))
    }
    pub fn decide(&self, ui: &Arc<AppState>, id: Uuid, approve: bool) -> Result<Value, String> {
        if ui
            .access_id
            .lock()
            .map_err(|_| "service unavailable")?
            .is_some()
        {
            return Err("Agents cannot approve access.".into());
        }
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let r = requests
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("Request is unavailable.")?;
        r.expire();
        if r.phase != "pending" {
            return Err("Request is no longer pending.".into());
        }
        if !approve {
            r.phase = "denied".into();
            return Ok(r.view());
        }
        let view = ui
            .bootstrap()
            .map_err(|e| e.to_string())?
            .current
            .ok_or("Unlock the requested vault in Keepy first.")?;
        if view.id != r.vault {
            return Err("Unlock the requested vault in Keepy first.".into());
        }
        if r.scope.resources != [r.vault] {
            let rows = crate::cli::tree::flatten(
                &serde_json::to_value(view).map_err(|_| "service unavailable")?,
            );
            if !r.scope.resources.iter().all(|id| {
                rows.iter()
                    .any(|row| row["type"] == "field" && row["id"] == id.to_string())
            }) {
                return Err("Requested field no longer exists in this vault.".into());
            }
        }
        let owner = r.owner.upgrade().ok_or("Requesting client disconnected.")?;
        if Arc::ptr_eq(ui, &owner) {
            return Err("Approval must come from a separate Keepy UI connection.".into());
        }
        ui.grant_session_to(&owner, r.vault, r.id)
            .map_err(|e| e.to_string())?;
        r.owner_generation = owner.generation();
        r.approver = Arc::downgrade(ui);
        r.approver_generation = ui.generation();
        r.phase = "approved".into();
        r.deadline = Instant::now() + Duration::from_secs(r.lifetime);
        r.expires_at = epoch_after(r.lifetime);
        ui.touch();
        Ok(r.view())
    }
    pub fn revoke(&self, ui: &Arc<AppState>, id: Uuid) -> Result<Value, String> {
        if ui
            .access_id
            .lock()
            .map_err(|_| "service unavailable")?
            .is_some()
        {
            return Err("Agents cannot manage grants.".into());
        }
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let r = requests
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("Grant is unavailable.")?;
        let current = ui
            .bootstrap()
            .map_err(|e| e.to_string())?
            .current
            .ok_or("Unlock the grant's vault first.")?;
        if current.id != r.vault {
            return Err("Unlock the grant's vault first.".into());
        }
        r.phase = "revoked".into();
        if let Some(owner) = r.owner.upgrade()
            && owner.generation() == r.owner_generation
        {
            owner.lock();
        }
        Ok(r.view())
    }
    pub fn scope(&self, state: &AppState) -> Result<Option<(Uuid, Scope)>, String> {
        let id = *state.access_id.lock().map_err(|_| "service unavailable")?;
        let Some(id) = id else {
            return Ok(None);
        };
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let r = requests
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("Agent grant expired.")?;
        r.expire();
        if r.phase != "approved" {
            return Err("Agent grant expired or was revoked; request approval again.".into());
        }
        Ok(Some((r.vault, r.scope.clone())))
    }
}

pub(crate) fn check(state: &AppState, command: &Command) -> Result<(), String> {
    if matches!(
        command,
        Command::AccessRequest { .. }
            | Command::AccessGrantClaim { .. }
            | Command::AccessStatus { .. }
            | Command::AccessCancel { .. }
            | Command::Bootstrap { .. }
            | Command::Touch
            | Command::LockVault
            | Command::UnlockVault { .. }
            | Command::UnlockVaultForRun { .. }
            | Command::CreateVault { .. }
    ) {
        return Ok(());
    }
    let Some((vault, scope)) = state.access.scope(state)? else {
        return Ok(());
    };
    if let Command::ReadFields { vault_id, fields }
    | Command::ResolveRunFields {
        vault_id, fields, ..
    } = command
    {
        if matches!(scope.operation.as_str(), "read" | "write")
            && *vault_id == vault
            && (scope.resources == [vault]
                || fields
                    .iter()
                    .all(|(_, field)| scope.resources.contains(field)))
        {
            return Ok(());
        }
    } else if let Command::ReadSshCredential {
        vault_id, field_id, ..
    } = command
    {
        if matches!(scope.operation.as_str(), "read" | "write")
            && *vault_id == vault
            && (scope.resources == [vault] || scope.resources.contains(field_id))
        {
            return Ok(());
        }
    } else if scope.operation == "write"
        && matches!(
            command,
            Command::AddGroup { .. }
                | Command::AddEntry { .. }
                | Command::UpdateEntry { .. }
                | Command::RenameNode { .. }
                | Command::SetNodeTags { .. }
                | Command::SetFieldTags { .. }
                | Command::SetTagNames { .. }
                | Command::SetTrayTags { .. }
                | Command::DeleteNode { .. }
                | Command::MoveRelative { .. }
                | Command::MoveFieldRelative { .. }
                | Command::MoveNode { .. }
                | Command::PatchField { .. }
                | Command::DeleteField { .. }
                | Command::MoveField { .. }
                | Command::ImportYamlFile { .. }
                | Command::AddSshKey { .. }
                | Command::UpdateSshKey { .. }
                | Command::DeleteSshKey { .. }
        )
    {
        return Ok(());
    }
    Err("Operation is outside the approved agent scope.".into())
}
// Metadata contains no credential values. Exact-field grants expose only their ancestors.
fn retain_nodes(nodes: &mut Value, ids: Option<&[Uuid]>, metadata_only: bool) {
    if let Some(nodes) = nodes.as_array_mut() {
        nodes.retain_mut(|node| {
            if node["type"] == "group" {
                retain_nodes(&mut node["children"], ids, metadata_only);
                return ids.is_none() || node["children"].as_array().is_some_and(|a| !a.is_empty());
            }
            if let Some(fields) = node["fields"].as_array_mut() {
                fields.retain_mut(|f| {
                    f["value"] = Value::Null;
                    if metadata_only {
                        f["ssh"] = Value::Null;
                    }
                    ids.is_none_or(|ids| {
                        f["id"]
                            .as_str()
                            .and_then(|s| Uuid::parse_str(s).ok())
                            .is_some_and(|id| ids.contains(&id))
                    })
                });
                !fields.is_empty() || ids.is_none()
            } else {
                false
            }
        });
    }
}

pub(crate) fn project(state: &AppState, mut value: Value) -> Value {
    let (vault, scope) = match state.access.scope(state) {
        Ok(None) => return value,
        Ok(Some(scope)) => scope,
        Err(_) => {
            value["current"] = Value::Null;
            return value;
        }
    };
    let ids = (scope.resources != [vault]).then_some(scope.resources.as_slice());
    let metadata_only = scope.operation == "metadata";
    retain_nodes(&mut value["current"]["nodes"], ids, metadata_only);
    if ids.is_some() || metadata_only {
        value["current"]["ssh_keys"] = json!([]);
        value["current"]["tray_tags"] = json!([]);
        value["current"]["tag_names"] = json!({});
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AppConfig, AppStorage};
    #[test]
    fn pending_and_granted_deadlines_cancel_and_password_changes_invalidate_consent() {
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::new(dir.path(), dir.path()).unwrap();
        let hub = Arc::new(AccessHub::default());
        let ui =
            Arc::new(AppState::new(storage.clone(), AppConfig::default()).with_access(hub.clone()));
        let vault = ui.create_vault("Consent", b"password123").unwrap().id;
        let agent = Arc::new(
            AppState::new(storage.clone(), storage.load_config().unwrap()).with_access(hub.clone()),
        );
        hub.list(&ui).unwrap();
        let scope = Scope {
            operation: "read".into(),
            resources: vec![vault],
        };
        let request = hub
            .request(
                &agent,
                vault,
                scope.clone(),
                15,
                "test".into(),
                "gui".into(),
            )
            .unwrap();
        let id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
        hub.requests.lock().unwrap()[0].deadline = Instant::now();
        assert_eq!(hub.status(&agent, id, false).unwrap()["state"], "expired");
        let request = hub
            .request(
                &agent,
                vault,
                scope.clone(),
                15,
                "test".into(),
                "gui".into(),
            )
            .unwrap();
        let id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
        hub.decide(&ui, id, true).unwrap();
        assert!(hub.valid(id));
        hub.requests
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.id == id)
            .unwrap()
            .deadline = Instant::now();
        assert!(!hub.valid(id));
        assert!(agent.bootstrap().unwrap().current.is_none());
        let request = hub
            .request(
                &agent,
                vault,
                scope.clone(),
                15,
                "test".into(),
                "gui".into(),
            )
            .unwrap();
        let id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
        assert_eq!(hub.status(&agent, id, true).unwrap()["state"], "cancelled");
        assert!(hub.decide(&ui, id, true).is_err());
        let request = hub
            .request(&agent, vault, scope, 15, "test".into(), "gui".into())
            .unwrap();
        let id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
        hub.decide(&ui, id, true).unwrap();
        ui.change_master_password(
            vault,
            b"password123",
            b"new-password123",
            b"new-password123",
        )
        .unwrap();
        // A disconnect can race generation capture: a matching counter alone is insufficient.
        hub.requests
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.id == id)
            .unwrap()
            .approver_generation = ui.generation();
        assert!(!hub.valid(id));
        assert!(agent.bootstrap().unwrap().current.is_none());
    }
}
