//! Reusable bearer capabilities retain a broker-owned session, never an unlock key on disk.
use super::{AccessHub, Scope, epoch_after};
use crate::app::AppState;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) struct Grant {
    id: Uuid,
    hash: [u8; 32],
    keeper: Arc<AppState>,
    generation: u64,
    vault: Uuid,
    scope: Scope,
    label: String,
    lifetime: u64,
    deadline: Instant,
    expires_at: u64,
}
impl Grant {
    fn live(&self) -> bool {
        Instant::now() < self.deadline && self.keeper.matches_session(self.vault, self.generation)
    }
    fn view(&self) -> Value {
        json!({"grant_id":self.id,"vault_id":self.vault,"scope":self.scope,"label":self.label,"lifetime_seconds":self.lifetime,"expires_at":self.expires_at})
    }
}
impl Drop for Grant {
    fn drop(&mut self) {
        self.keeper.lock();
    }
}
impl AccessHub {
    fn human_vault(human: &AppState, vault: Uuid) -> Result<(), String> {
        if human
            .access_id
            .lock()
            .map_err(|_| "service unavailable")?
            .is_some()
            || human
                .bootstrap()
                .map_err(|e| e.to_string())?
                .current
                .is_none_or(|v| v.id != vault)
        {
            return Err("Unlock this vault in a human CLI first.".into());
        }
        Ok(())
    }
    pub fn create_grant(
        &self,
        human: &Arc<AppState>,
        vault: Uuid,
        scope: Scope,
        lifetime: u64,
        label: String,
    ) -> Result<Value, String> {
        Self::human_vault(human, vault)?;
        Self::validate_scope(vault, &scope, lifetime, &label)?;
        // Validate exact fields before retaining a session.
        let view = human
            .bootstrap()
            .map_err(|e| e.to_string())?
            .current
            .ok_or("Vault is locked.")?;
        if scope.resources != [vault] {
            let rows = crate::cli::tree::flatten(
                &serde_json::to_value(view).map_err(|_| "service unavailable")?,
            );
            if !scope.resources.iter().all(|id| {
                rows.iter()
                    .any(|r| r["type"] == "field" && r["id"] == id.to_string())
            }) {
                return Err("Requested field no longer exists in this vault.".into());
            }
        }
        let mut grants = self.grants.lock().map_err(|_| "service unavailable")?;
        grants.retain(Grant::live);
        if grants.len() >= 64 {
            return Err("Revoke an existing reusable grant first.".into());
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(bytes.as_mut());
        let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref()));
        let keeper = human.retained_session(vault).map_err(|e| e.to_string())?;
        let grant = Grant {
            id: Uuid::new_v4(),
            hash: Sha256::digest(token.as_bytes()).into(),
            generation: keeper.generation(),
            keeper,
            vault,
            scope,
            label,
            lifetime,
            deadline: Instant::now() + Duration::from_secs(lifetime),
            expires_at: epoch_after(lifetime),
        };
        let mut result = grant.view();
        result["token"] = json!(token.as_str());
        grants.push(grant);
        Ok(result)
    }
    pub fn claim_grant(&self, owner: &Arc<AppState>, token: &str) -> Result<Value, String> {
        if token.len() != 43 {
            return Err("Grant is unavailable or expired.".into());
        }
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut grants = self.grants.lock().map_err(|_| "service unavailable")?;
        grants.retain(Grant::live);
        let grant = grants
            .iter()
            .find(|g| bool::from(g.hash.ct_eq(&hash)))
            .ok_or("Grant is unavailable or expired.")?;
        let pending = self.request(
            owner,
            grant.vault,
            grant.scope.clone(),
            grant.lifetime,
            grant.label.clone(),
            "cli".into(),
        )?;
        let id = Uuid::parse_str(
            pending["request_id"]
                .as_str()
                .ok_or("service unavailable")?,
        )
        .map_err(|_| "service unavailable")?;
        self.decide(&grant.keeper, id, true)?;
        let mut requests = self.requests.lock().map_err(|_| "service unavailable")?;
        let consent = requests
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("service unavailable")?;
        consent.deadline = grant.deadline;
        consent.expires_at = grant.expires_at;
        grant.keeper.touch();
        Ok(consent.view())
    }
    pub fn list_grants(&self, human: &AppState, vault: Uuid) -> Result<Value, String> {
        Self::human_vault(human, vault)?;
        let mut grants = self.grants.lock().map_err(|_| "service unavailable")?;
        grants.retain(Grant::live);
        Ok(grants
            .iter()
            .filter(|g| g.vault == vault)
            .map(Grant::view)
            .collect())
    }
    pub fn revoke_grant(
        &self,
        human: &AppState,
        vault: Uuid,
        id: Option<Uuid>,
    ) -> Result<Value, String> {
        Self::human_vault(human, vault)?;
        let mut grants = self.grants.lock().map_err(|_| "service unavailable")?;
        grants.retain(|g| g.vault != vault || id.is_some_and(|id| g.id != id));
        Ok(Value::Null)
    }
    pub fn retained(&self) -> bool {
        self.grants.lock().is_ok_and(|mut grants| {
            grants.retain(Grant::live);
            !grants.is_empty()
        })
    }
    pub fn spawn_retained_monitor(self: &Arc<Self>, gate: Arc<Mutex<()>>) {
        let hub = Arc::downgrade(self);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(hub) = hub.upgrade() else {
                    break;
                };
                if let Ok(_guard) = gate.lock()
                    && let Ok(mut grants) = hub.grants.lock()
                {
                    for grant in grants.iter() {
                        if grant.keeper.refresh_current().is_err() {
                            grant.keeper.lock();
                        }
                    }
                    grants.retain(Grant::live);
                }
            }
        });
    }
    pub fn delegated_activity(&self, state: &AppState) {
        let Ok(id) = state.access_id.lock().map(|id| *id) else {
            return;
        };
        let Ok(mut requests) = self.requests.lock() else {
            return;
        };
        if let Some(r) = requests.iter_mut().find(|r| Some(r.id) == id) {
            r.expire();
            if r.phase == "approved"
                && let Some(approver) = r.approver.upgrade()
            {
                drop(requests);
                if self
                    .grants
                    .lock()
                    .is_ok_and(|grants| grants.iter().any(|g| Arc::ptr_eq(&g.keeper, &approver)))
                {
                    approver.touch();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AppConfig, AppStorage};
    #[test]
    fn retained_grants_expire_lock_and_password_changes_invalidate_all_claims() {
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::new(dir.path(), dir.path()).unwrap();
        let hub = Arc::new(AccessHub::default());
        let human =
            Arc::new(AppState::new(storage.clone(), AppConfig::default()).with_access(hub.clone()));
        let vault = human.create_vault("Reusable", b"password123").unwrap().id;
        let scope = Scope {
            operation: "metadata".into(),
            resources: vec![vault],
        };
        let agent = Arc::new(
            AppState::new(storage.clone(), storage.load_config().unwrap()).with_access(hub.clone()),
        );
        let issued = hub
            .create_grant(&human, vault, scope.clone(), 60, "Synthetic".into())
            .unwrap();
        let claim = hub
            .claim_grant(&agent, issued["token"].as_str().unwrap())
            .unwrap();
        let id = Uuid::parse_str(claim["request_id"].as_str().unwrap()).unwrap();
        assert!(hub.valid(id));
        hub.grants.lock().unwrap()[0].deadline = Instant::now();
        assert!(!hub.retained());
        assert!(!hub.valid(id));
        assert!(
            hub.claim_grant(&agent, issued["token"].as_str().unwrap())
                .is_err()
        );
        let issued = hub
            .create_grant(&human, vault, scope.clone(), 60, "Synthetic".into())
            .unwrap();
        let claim = hub
            .claim_grant(&agent, issued["token"].as_str().unwrap())
            .unwrap();
        let id = Uuid::parse_str(claim["request_id"].as_str().unwrap()).unwrap();
        // User locking retained access invalidates every claim, not unrelated human sessions.
        hub.revoke_grant(&human, vault, None).unwrap();
        assert!(!hub.valid(id));
        assert!(human.bootstrap().unwrap().current.is_some());
        let issued = hub
            .create_grant(&human, vault, scope, 60, "Synthetic".into())
            .unwrap();
        let claim = hub
            .claim_grant(&agent, issued["token"].as_str().unwrap())
            .unwrap();
        let id = Uuid::parse_str(claim["request_id"].as_str().unwrap()).unwrap();
        human
            .change_master_password(
                vault,
                b"password123",
                b"new-password123",
                b"new-password123",
            )
            .unwrap();
        assert!(
            hub.grants.lock().unwrap()[0]
                .keeper
                .refresh_current()
                .is_err()
        );
        assert!(!hub.retained());
        assert!(!hub.valid(id));
    }
}
