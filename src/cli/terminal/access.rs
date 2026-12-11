use super::super::{Sensitive, tree};
use super::{Client, Error, Input, KeyCode, Terminal, Value, draw, form, json, message};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REFRESH_INTERVAL: Duration = Duration::from_millis(500);

fn requests(client: &mut Client) -> Result<Vec<Value>, Error> {
    client
        .backend("access_ui_poll", &json!({}))?
        .as_array()
        .cloned()
        .ok_or_else(Error::invalid)
}

pub(super) fn manage(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let mut rows = Vec::<Value>::new();
    let mut selected_id = None;
    let mut refreshed: Option<Instant> = None;
    loop {
        if refreshed.is_none_or(|time| time.elapsed() >= REFRESH_INTERVAL) {
            rows = requests(client)?
                .into_iter()
                .filter(|r| matches!(r["state"].as_str(), Some("pending" | "approved")))
                .collect();
            refreshed = Some(Instant::now());
        }
        let mut index = rows
            .iter()
            .position(|row| row["request_id"].as_str() == selected_id.as_deref())
            .unwrap_or(0);
        let mut lines = rows
            .iter()
            .map(|row| {
                format!(
                    "{} · {} · {}",
                    row["state"].as_str().unwrap_or_default(),
                    row["label"].as_str().unwrap_or_default(),
                    row["scope"]["operation"].as_str().unwrap_or_default()
                )
            })
            .collect::<Vec<_>>();
        if lines.is_empty() {
            lines.push("Waiting for agent requests… No GUI is required.".into());
        }
        let status = super::NOTICE.with(|value| {
            value
                .borrow()
                .as_ref()
                .filter(|(_, time)| time.elapsed() < Duration::from_secs(3))
                .map_or_else(
                    || "↑↓ select · Enter review · Esc back".into(),
                    |(text, _)| text.clone(),
                )
        });
        draw(
            "Agent access — labels are unverified",
            &lines,
            index,
            &status,
        )?;
        let key = term.key()?;
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        match key {
            KeyCode::Up => index = index.saturating_sub(1),
            KeyCode::Down => index = (index + 1).min(rows.len().saturating_sub(1)),
            KeyCode::Enter if !rows.is_empty() => {
                if let Err(error) = review(term, client, &rows[index]) {
                    message(term, "Cannot manage request", &error.message)?;
                }
                refreshed = None;
            }
            KeyCode::Esc | KeyCode::Char('\u{3}') => return Ok(()),
            _ => {}
        }
        selected_id = rows
            .get(index)
            .and_then(|r| r["request_id"].as_str())
            .map(str::to_owned);
    }
}
pub(super) fn authenticate(
    term: &Terminal,
    client: &mut Client,
    vault: &Value,
) -> Result<bool, Error> {
    if client.request("status", json!({}))?["vault_id"] == *vault {
        return Ok(true);
    }
    let Some(mut params) = form(
        term,
        "Unlock vault",
        vec![Input::new("password", "Master password", true, "")],
    )?
    else {
        return Ok(false);
    };
    params["vault_id"] = vault.clone();
    client.request("vault_unlock", params)?;
    Ok(true)
}
fn review(term: &Terminal, client: &mut Client, row: &Value) -> Result<(), Error> {
    let pending = row["state"] == "pending";
    let mut unlocked = client.request("status", json!({}))?["vault_id"] == row["vault_id"];
    let mut scope = scope_lines(client, row, unlocked)?;
    let mut selection = None;
    let mut previous_start = 0;
    let mut refreshed: Option<Instant> = None;
    loop {
        if refreshed.is_none_or(|time| time.elapsed() >= REFRESH_INTERVAL) {
            let latest = requests(client)?
                .into_iter()
                .find(|other| other["request_id"] == row["request_id"]);
            let state = latest.as_ref().and_then(|item| item["state"].as_str());
            if state != row["state"].as_str() {
                return message(term, "Request ended", request_end_reason(state));
            }
            if unlocked && client.request("status", json!({}))?["vault_id"] != row["vault_id"] {
                unlocked = false;
                scope = scope_lines(client, row, false)?;
                selection = None;
            }
            refreshed = Some(Instant::now());
        }
        let mut lines = scope.lines.clone();
        lines.insert(2, deadline_line(row));
        if !pending {
            lines.push("Access ends when the approving session locks or exits.".into());
        }
        let mut lines = wrap_lines(lines)?;
        let actions_start = lines.len();
        let index = selection.get_or_insert(actions_start);
        if *index >= previous_start && previous_start > 0 {
            *index = actions_start + (*index - previous_start);
        }
        previous_start = actions_start;
        lines.push("Back".into());
        let action = match (pending, unlocked) {
            (true, true) if scope.missing_fields => "Approval unavailable",
            (true, true) => "Approve access",
            (true, false) => "Unlock to approve",
            (false, true) => "Revoke access",
            (false, false) => "Unlock to revoke",
        };
        lines.push(action.into());
        if pending {
            lines.push("Deny request".into());
        }
        *index = (*index).min(lines.len() - 1);
        let selected = index;
        draw(
            "Review agent access",
            &lines,
            *selected,
            "↑↓ review/select · Enter act · Esc back",
        )?;
        let key = term.key()?;
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        match key {
            KeyCode::Up => *selected = selected.saturating_sub(1),
            KeyCode::Down => *selected = (*selected + 1).min(lines.len() - 1),
            KeyCode::Home => *selected = 0,
            KeyCode::End => *selected = lines.len() - 1,
            KeyCode::PageUp => *selected = selected.saturating_sub(15),
            KeyCode::PageDown => *selected = (*selected + 15).min(lines.len() - 1),
            KeyCode::Esc | KeyCode::Char('\u{3}') => return Ok(()),
            KeyCode::Enter if *selected == actions_start => return Ok(()),
            KeyCode::Enter if *selected == actions_start + 1 && !unlocked => {
                if authenticate(term, client, &row["vault_id"])? {
                    unlocked = true;
                    scope = scope_lines(client, row, true)?;
                }
                selection = None;
                refreshed = None;
            }
            KeyCode::Enter if *selected > actions_start => {
                if pending {
                    let approve = *selected == actions_start + 1;
                    if approve && scope.missing_fields {
                        continue;
                    }
                    client.backend(
                        "access_decide",
                        &json!({"request_id":row["request_id"],"approve":approve}),
                    )?;
                    super::notice(if approve {
                        "Approved — keep this terminal open"
                    } else {
                        "Denied"
                    });
                } else {
                    client.backend("access_revoke", &json!({"request_id":row["request_id"]}))?;
                    super::notice("Access revoked");
                }
                return Ok(());
            }
            _ => {}
        }
    }
}

fn request_end_reason(state: Option<&str>) -> &'static str {
    match state {
        Some("expired") => "The request or access expired. Ask the agent to request access again.",
        Some("cancelled") => "The agent cancelled this request.",
        Some("approved" | "denied" | "revoked") => "This request was already handled.",
        _ => "This request is no longer available.",
    }
}

fn deadline_line(row: &Value) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let remaining = row["expires_at"].as_u64().unwrap_or(0).saturating_sub(now);
    let label = if row["state"] == "pending" {
        "Request expires"
    } else {
        "Access expires"
    };
    format!("{label} in {remaining}s")
}

struct ScopeReview {
    lines: Vec<String>,
    missing_fields: bool,
}

fn scope_lines(
    client: &mut Client,
    row: &Value,
    resolve_fields: bool,
) -> Result<ScopeReview, Error> {
    let vaults = client.request("vault_list", json!({}))?;
    let vault_name = vaults
        .as_array()
        .and_then(|v| v.iter().find(|v| v["id"] == row["vault_id"]))
        .and_then(|v| v["name"].as_str())
        .unwrap_or("Unknown vault");
    let operation = row["scope"]["operation"].as_str().unwrap_or_default();
    let scope = row["scope"]["resources"]
        .as_array()
        .ok_or_else(Error::invalid)?;
    let whole_vault = scope.as_slice() == [row["vault_id"].clone()];
    let description = match operation {
        "metadata" => {
            "Browse names, types, paths and IDs only. No credential values, SSH details or writes."
        }
        "read" if whole_vault => {
            "Read all credentials, including saved private keys. No writes or OS actions."
        }
        "read" => {
            "Read selected values, including saved private keys for SSH credentials. No writes or OS actions."
        }
        "write" => {
            "Read and modify ALL vault data, including private SSH keys. No security administration or OS actions."
        }
        _ => "Unsupported operation — cannot approve.",
    };
    let mut lines = vec![
        format!("Vault: {vault_name}"),
        format!(
            "Agent label (unverified): {}",
            row["label"].as_str().unwrap_or_default()
        ),
    ];
    if whole_vault {
        lines.push(
            if operation == "metadata" {
                "Scope: structure of the entire vault"
            } else {
                "Scope: ALL credentials in this vault"
            }
            .into(),
        );
    } else {
        let fields = if scope.len() == 1 { "field" } else { "fields" };
        lines.push(format!("Scope: read {} credential {fields}", scope.len()));
    }
    lines.push(format!(
        "Access duration: up to {}s",
        row["lifetime_seconds"]
    ));
    lines.push(description.into());
    let mut missing_fields = false;
    if !whole_vault && resolve_fields {
        let snapshot = Sensitive(client.backend("bootstrap", &json!({}))?);
        let vault = &snapshot.0["current"];
        if vault["id"] != row["vault_id"] {
            return Err(Error::new("locked", "Unlock the requested vault again.", 3));
        }
        for (id, path) in scope.iter().zip(reviewed_field_paths(vault, scope)) {
            missing_fields |= path.is_none();
            let path = path.as_deref().unwrap_or("Requested field is missing");
            lines.push(format!("{path} — {}", id.as_str().unwrap_or_default()));
        }
    }
    Ok(ScopeReview {
        lines,
        missing_fields,
    })
}

fn reviewed_field_paths(vault: &Value, scope: &[Value]) -> Vec<Option<String>> {
    let rows = tree::flatten(vault);
    scope
        .iter()
        .map(|id| {
            let field = rows
                .iter()
                .find(|row| row["type"] == "field" && row["id"] == *id)?;
            let parts = field["path"].as_array()?;
            Some(
                parts
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" / "),
            )
        })
        .collect()
}

fn wrap_lines(lines: Vec<String>) -> Result<Vec<String>, Error> {
    let width = usize::from(crossterm::terminal::size()?.0)
        .saturating_sub(4)
        .max(1);
    Ok(lines
        .into_iter()
        .flat_map(|line| {
            let characters = line.chars().collect::<Vec<_>>();
            let mut remaining = characters.as_slice();
            let mut rows = Vec::new();
            while remaining.len() > width {
                let split = remaining[..=width]
                    .iter()
                    .rposition(|c| c.is_whitespace())
                    .filter(|index| *index != 0)
                    .unwrap_or(width);
                rows.push(remaining[..split].iter().collect::<String>());
                remaining = &remaining[split..];
                while remaining.first().is_some_and(|c| c.is_whitespace()) {
                    remaining = &remaining[1..];
                }
            }
            rows.push(remaining.iter().collect());
            rows
        })
        .collect())
}

pub(super) fn reusable(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    if client.request("status", json!({}))?["authorized"] != true {
        let vaults = client.request("vault_list", json!({}))?;
        let vaults = vaults.as_array().ok_or_else(Error::invalid)?;
        if vaults.is_empty() {
            return message(term, "No vaults", "Create a vault first.");
        }
        let selected = if vaults.len() == 1 {
            Some(0)
        } else {
            super::menu(
                term,
                "Select a vault",
                &vaults
                    .iter()
                    .map(|v| v["name"].as_str().unwrap_or_default().to_owned())
                    .collect::<Vec<_>>(),
            )?
        };
        let Some(index) = selected else {
            return Ok(());
        };
        if !authenticate(term, client, &vaults[index]["id"])? {
            return Ok(());
        }
    }
    if client.request("status", json!({}))?["authorized"] != true {
        return Ok(());
    }
    while let Some(choice) = super::menu(
        term,
        "Reusable agent grants",
        &[
            "Create a scoped grant".into(),
            "List / revoke grants".into(),
            "Back".into(),
        ],
    )? {
        let result = match choice {
            0 => create(term, client),
            1 => revoke(term, client),
            _ => break,
        };
        if let Err(error) = result {
            message(term, "Cannot manage reusable grant", &error.message)?;
        }
    }
    Ok(())
}
fn create(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let Some(kind) = super::menu(
        term,
        "Choose permission",
        &[
            "Metadata: names and IDs only".into(),
            "Read selected credential fields".into(),
            "Read ALL credentials in this vault".into(),
            "Read and WRITE all vault data".into(),
        ],
    )?
    else {
        return Ok(());
    };
    let vault = client.request("status", json!({}))?["vault_id"].clone();
    let resources = if kind == 1 {
        let Some(fields) = select_fields(term, client)? else {
            return Ok(());
        };
        fields
    } else {
        vec![vault.clone()]
    };
    let operation = match kind {
        0 => "metadata",
        3 => "write",
        _ => "read",
    };
    let Some(params) = form(
        term,
        "Reusable grant details",
        vec![
            Input::new("label", "Agent label (unverified)", false, "Agent"),
            Input::new(
                "lifetime_seconds",
                "Duration in seconds (15–3600)",
                false,
                "300",
            ),
        ],
    )?
    else {
        return Ok(());
    };
    let seconds = params["lifetime_seconds"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| (15..=3600).contains(v))
        .ok_or_else(Error::invalid)?;
    let scope = json!({"operation":operation,"resources":resources});
    let row = json!({"vault_id":vault,"scope":scope,"label":params["label"],"lifetime_seconds":seconds,"expires_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()+seconds,"state":"approved"});
    if !confirm_grant(
        term,
        client,
        &row,
        "Create reusable grant — review",
        "Create private grant file",
    )? {
        return Ok(());
    }
    let result = client.request(
        "access_grant_create",
        json!({"scope":scope,"label":params["label"],"lifetime_seconds":seconds}),
    )?;
    message(
        term,
        "Reusable grant created",
        &format!(
            "Grant file:\n{}\n\nAn agent claims with access_claim {{grant_file}}. Keep this bearer file private. The issuing terminal may close. Access ends on expiry, vault lock, revoke or broker restart.",
            result["grant_file"].as_str().unwrap_or_default()
        ),
    )
}
fn confirm_grant(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
    title: &str,
    action: &str,
) -> Result<bool, Error> {
    let mut lines = scope_lines(client, row, true)?.lines;
    lines.insert(2, deadline_line(row));
    lines.push("Retained in the local broker; no unlock after broker restart.".into());
    let mut lines = wrap_lines(lines)?;
    let cancel = lines.len();
    lines.push("Cancel".into());
    lines.push(action.into());
    Ok(super::menu_selected(term, title, &lines, cancel)? == Some(cancel + 1))
}

fn revoke(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let rows = client.request("access_grant_list", json!({}))?;
    let rows = rows.as_array().ok_or_else(Error::invalid)?;
    if rows.is_empty() {
        return message(
            term,
            "Reusable grants",
            "No active reusable grants for this vault.",
        );
    }
    let lines = rows
        .iter()
        .map(|r| {
            format!(
                "{} · {} · {}",
                r["label"].as_str().unwrap_or_default(),
                r["scope"]["operation"].as_str().unwrap_or_default(),
                r["grant_id"].as_str().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>();
    let Some(index) = super::menu(term, "Select a reusable grant to review", &lines)? else {
        return Ok(());
    };
    let mut row = rows[index].clone();
    row["state"] = json!("approved");
    if confirm_grant(
        term,
        client,
        &row,
        "Revoke reusable grant — review",
        "Revoke grant and all its claims",
    )? {
        client.request("access_grant_revoke", json!({"grant_id":row["grant_id"]}))?;
        message(
            term,
            "Access revoked",
            "This file can no longer be claimed. Existing claims are also revoked.",
        )?;
    }
    Ok(())
}

fn select_fields(term: &Terminal, client: &mut Client) -> Result<Option<Vec<Value>>, Error> {
    let tree = client.request("tree", json!({"max_items":10000}))?;
    let fields = tree["items"]
        .as_array()
        .ok_or_else(Error::invalid)?
        .iter()
        .filter(|r| r["type"] == "field")
        .collect::<Vec<_>>();
    if fields.is_empty() {
        message(
            term,
            "No credential fields",
            "Create a credential before granting access.",
        )?;
        return Ok(None);
    }
    let mut picked = std::collections::HashSet::new();
    let mut selected = 0;
    loop {
        let lines = fields
            .iter()
            .enumerate()
            .map(|(i, r)| {
                format!(
                    "[{}] {}",
                    if picked.contains(&i) { "x" } else { " " },
                    r["path"]
                        .as_array()
                        .unwrap_or(&Vec::new())
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" / ")
                )
            })
            .collect::<Vec<_>>();
        draw(
            "Select fields for agent read",
            &lines,
            selected,
            "↑↓ select · Space toggle · Enter confirm · Esc cancel",
        )?;
        let key = term.key()?;
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        match key {
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(fields.len() - 1),
            KeyCode::Char(' ') => {
                if !picked.remove(&selected) {
                    picked.insert(selected);
                }
            }
            KeyCode::Esc => return Ok(None),
            KeyCode::Enter if !picked.is_empty() => break,
            _ => {}
        }
    }
    Ok(Some(
        fields
            .iter()
            .enumerate()
            .filter(|(i, _)| picked.contains(i))
            .map(|(_, r)| r["id"].clone())
            .collect::<Vec<_>>(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_requested_fields_beyond_the_cli_tree_limit() {
        let mut nodes = vec![json!({"type":"entry","name":"Earlier entry"}); 10_000];
        nodes.push(json!({"type":"entry","name":"Target entry","fields":[{"id":"target","label":"Token"}]}));
        let vault = json!({"id":"vault","nodes":nodes});
        assert_eq!(
            reviewed_field_paths(&vault, &[json!("target"), json!("missing")]),
            vec![Some("Target entry / Token".into()), None]
        );
    }
}
