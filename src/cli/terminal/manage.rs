use super::{Client, Error, Input, Terminal, form_guard, json, menu_guard, show_result};
pub(super) fn vault(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let Some(choice) = menu_guard(
        term,
        "Current vault management",
        &[
            "Rename vault".into(),
            "Change master password".into(),
            "Back".into(),
        ],
        0,
        Some(client),
    )?
    else {
        return Ok(());
    };
    let fields = match choice {
        0 => {
            let vaults = client.request("vault_list", json!({}))?;
            let current = client.authorization.map(|(id, _)| id.to_string());
            let name = vaults
                .as_array()
                .and_then(|v| v.iter().find(|v| v["id"].as_str() == current.as_deref()))
                .and_then(|v| v["name"].as_str())
                .unwrap_or_default();
            vec![Input::new("name", "Vault name", false, name)]
        }
        1 => vec![
            Input::new("current_password", "Current password", true, ""),
            Input::new("new_password", "New password", true, ""),
            Input::new("confirmation", "Confirm new password", true, ""),
        ],
        _ => return Ok(()),
    };
    if let Some(params) = form_guard(
        term,
        if choice == 0 {
            "Rename current vault"
        } else {
            "Change password — confirmation locks this vault"
        },
        fields,
        Some(client),
    )? {
        show_result(
            term,
            client.request(
                if choice == 0 {
                    "vault_rename"
                } else {
                    "vault_password_change"
                },
                params,
            ),
        )?;
    }
    Ok(())
}

pub(super) fn preferences(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let Some(choice) = menu_guard(
        term,
        "Preferences",
        &[
            "Local security intervals (shared with GUI)".into(),
            "Encrypted vault tray tags".into(),
            "Back".into(),
        ],
        0,
        Some(client),
    )?
    else {
        return Ok(());
    };
    if choice == 2 {
        return Ok(());
    }
    let current = client.request("preferences_get", json!({}))?;
    if choice == 0 {
        let fields = vec![
            Input::new(
                "auto_lock_seconds",
                "Inactivity lock (60–86400 seconds)",
                false,
                &current["local_shared"]["auto_lock_seconds"].to_string(),
            ),
            Input::new(
                "clipboard_clear_seconds",
                "Clear clipboard (5–3600 seconds)",
                false,
                &current["local_shared"]["clipboard_clear_seconds"].to_string(),
            ),
        ];
        if let Some(mut params) = form_guard(term, "Local security settings", fields, Some(client))?
        {
            for key in ["auto_lock_seconds", "clipboard_clear_seconds"] {
                params[key] = json!(
                    params[key]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .ok_or_else(Error::invalid)?
                );
            }
            show_result(term, client.request("preferences_update", params))?;
        }
    } else {
        let colors = current["tray_tags"]
            .as_array()
            .ok_or_else(Error::invalid)?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        if let Some(colors) = super::tags::palette(
            term,
            client,
            current["tag_options"]
                .as_array()
                .ok_or_else(Error::invalid)?,
            &colors,
        )? {
            show_result(
                term,
                client.request("tray_tags_set", json!({"tags":colors})),
            )?;
        }
    }
    Ok(())
}
