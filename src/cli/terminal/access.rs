use super::{Client, Error, Input, KeyCode, Terminal, Value, draw, form, json, message};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) fn manage(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let mut rows = Vec::<Value>::new();
    let mut selected_id = None;
    let mut refreshed: Option<Instant> = None;
    loop {
        if refreshed.is_none_or(|time| time.elapsed() >= Duration::from_millis(500)) {
            let requests = client.backend("access_ui_poll", &json!({}))?;
            rows = requests
                .as_array()
                .ok_or_else(Error::invalid)?
                .iter()
                .filter(|r| matches!(r["state"].as_str(), Some("pending" | "approved")))
                .cloned()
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
                .map(|(text, _)| format!("{text} · "))
                .unwrap_or_default()
        });
        draw(
            "Agent access — labels are unverified",
            &lines,
            index,
            &format!(
                "{status}↑↓ select · Enter review · Esc back · grants end on approving vault lock/exit"
            ),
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
    if !authenticate(term, client, &row["vault_id"])? {
        return Ok(());
    }
    let scope = scope_lines(client, row)?;
    let mut selected = None;
    let mut previous_start = 0;
    loop {
        let mut lines = wrap_lines(scope.clone())?;
        let actions_start = lines.len();
        let index = selected.get_or_insert(actions_start);
        if *index >= previous_start && previous_start > 0 {
            *index = actions_start + (*index - previous_start);
        }
        previous_start = actions_start;
        lines.push("Back".into());
        if row["state"] == "pending" {
            lines.extend(["Approve access".into(), "Deny request".into()]);
        } else {
            lines.push("Revoke access".into());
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
            KeyCode::Enter if *selected > actions_start => {
                if row["state"] == "pending" {
                    client.backend("access_decide", &json!({"request_id":row["request_id"],"approve":*selected == actions_start+1}))?;
                    super::notice(if *selected == actions_start + 1 {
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
pub(super) fn scope_lines(client: &mut Client, row: &Value) -> Result<Vec<String>, Error> {
    let vaults = client.request("vault_list", json!({}))?;
    let vault_name = vaults
        .as_array()
        .and_then(|v| v.iter().find(|v| v["id"] == row["vault_id"]))
        .and_then(|v| v["name"].as_str())
        .unwrap_or("Unknown vault");
    let operation = row["scope"]["operation"].as_str().unwrap_or_default();
    let description = match operation {
        "metadata" => {
            "Browse names, types, paths and IDs only. No credential values, SSH details or writes."
        }
        "read" => {
            "Read selected values, including saved private keys for SSH credentials. No writes or OS actions."
        }
        "write" => {
            "Read and modify ALL vault data, including private SSH keys. No security administration or OS actions."
        }
        _ => "Unsupported operation — cannot approve.",
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let remaining = row["expires_at"].as_u64().unwrap_or(0).saturating_sub(now);
    let mut lines = vec![
        format!(
            "Agent label (unverified): {}",
            row["label"].as_str().unwrap_or_default()
        ),
        format!("Vault: {vault_name}"),
        description.into(),
        format!("Duration: up to {} seconds", row["lifetime_seconds"]),
        format!(
            "{} in {remaining} seconds",
            if row["state"] == "pending" {
                "Request expires"
            } else {
                "Access expires"
            }
        ),
    ];
    let scope = row["scope"]["resources"]
        .as_array()
        .ok_or_else(Error::invalid)?;
    if scope.as_slice() == [row["vault_id"].clone()] {
        lines.push(
            if operation == "metadata" {
                "Scope: structure of the entire vault"
            } else {
                "Scope: ALL credentials in this vault"
            }
            .into(),
        );
    } else {
        let tree = client.request("tree", json!({"max_items":10000}))?;
        for id in scope {
            let field = tree["items"]
                .as_array()
                .and_then(|items| items.iter().find(|r| r["id"] == *id));
            let path = field.and_then(|f| f["path"].as_array()).map_or_else(
                || "Missing field".into(),
                |parts| {
                    parts
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" / ")
                },
            );
            lines.push(format!("{path} — {}", id.as_str().unwrap_or_default()));
        }
    }
    lines.push(format!(
        "Request: {}",
        row["request_id"].as_str().unwrap_or_default()
    ));
    Ok(lines)
}

fn wrap_lines(lines: Vec<String>) -> Result<Vec<String>, Error> {
    let width = usize::from(crossterm::terminal::size()?.0)
        .saturating_sub(4)
        .max(1);
    Ok(lines
        .into_iter()
        .flat_map(|line| {
            line.chars()
                .collect::<Vec<_>>()
                .chunks(width)
                .map(|chunk| chunk.iter().collect::<String>())
                .collect::<Vec<_>>()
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
    let mut lines = scope_lines(client, row)?;
    lines.retain(|s| !s.starts_with("Request:"));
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
