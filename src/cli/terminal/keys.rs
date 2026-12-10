use super::{
    Client, Error, Input, Terminal, Value, form_guard, json, menu_guard, message, show_result,
};
fn key_form(
    term: &Terminal,
    client: &mut Client,
    key: Option<&Value>,
    file: bool,
) -> Result<bool, Error> {
    let mut fields = vec![Input::new(
        "name",
        "Key name",
        false,
        key.and_then(|k| k["name"].as_str()).unwrap_or_default(),
    )];
    fields.push(if file {
        Input::new("source_path", "OpenSSH private key source path", false, "")
    } else {
        Input::new(
            "private_key",
            "Private key (paste; blank keeps saved)",
            true,
            "",
        )
        .multiline()
    });
    let Some(mut params) = form_guard(term, "SSH key", fields, Some(client))? else {
        return Ok(false);
    };
    if let Some(key) = key {
        params["id"] = key["id"].clone();
    }
    let result = client.request(
        if key.is_some() {
            "ssh_key_update"
        } else {
            "ssh_key_add"
        },
        params,
    );
    show_result(term, result)?;
    Ok(true)
}
fn saved(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let keys = client.request("ssh_key_list", json!({}))?;
    let keys = keys.as_array().ok_or_else(Error::invalid)?;
    if keys.is_empty() {
        return message(term, "No SSH keys", "Add or import a named key first.");
    }
    let labels: Vec<_> = keys
        .iter()
        .map(|k| {
            format!(
                "{} — {} ({})",
                k["name"].as_str().unwrap_or_default(),
                k["algorithm"].as_str().unwrap_or_default(),
                k["fingerprint"].as_str().unwrap_or_default()
            )
        })
        .collect();
    let Some(index) = menu_guard(term, "Saved SSH keys", &labels, 0, Some(client))? else {
        return Ok(());
    };
    let key = &keys[index];
    let Some(action) = menu_guard(
        term,
        key["name"].as_str().unwrap_or("SSH key"),
        &[
            "Details".into(),
            "References".into(),
            "Rename".into(),
            "Replace pasted key".into(),
            "Replace from file".into(),
            "Delete key".into(),
            "Back".into(),
        ],
        0,
        Some(client),
    )?
    else {
        return Ok(());
    };
    match action {
        0 => super::show_details(term, Ok(key.clone()))?,
        1 => super::show_details(
            term,
            client.request("ssh_key_references", json!({"id":key["id"]})),
        )?,
        2 => {
            if let Some(mut params) = form_guard(
                term,
                "Rename SSH key",
                vec![Input::new(
                    "name",
                    "Key name",
                    false,
                    key["name"].as_str().unwrap_or_default(),
                )],
                Some(client),
            )? {
                params["id"] = key["id"].clone();
                show_result(term, client.request("ssh_key_update", params))?;
            }
        }
        3 | 4 => {
            key_form(term, client, Some(key), action == 4)?;
        }
        5 => delete_key(term, client, key)?,
        _ => {}
    }
    Ok(())
}
pub(super) fn manage(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    loop {
        let choice = menu_guard(
            term,
            "Vault SSH keys",
            &[
                "Saved keys".into(),
                "Add pasted private key".into(),
                "Import from file".into(),
                "Back".into(),
            ],
            0,
            Some(client),
        )?;
        let result = match choice {
            Some(0) => saved(term, client),
            Some(1) => key_form(term, client, None, false).map(|_| ()),
            Some(2) => key_form(term, client, None, true).map(|_| ()),
            _ => return Ok(()),
        };
        if let Err(error) = result {
            message(term, "Cannot manage SSH keys", &error.message)?;
            if error.exit == 3 {
                return Ok(());
            }
        }
    }
}

fn delete_key(term: &Terminal, client: &mut Client, key: &Value) -> Result<(), Error> {
    if menu_guard(
        term,
        "Delete SSH key?",
        &[
            "Cancel".into(),
            format!(
                "Delete {} ({})",
                key["name"].as_str().unwrap_or_default(),
                key["fingerprint"].as_str().unwrap_or_default()
            ),
        ],
        0,
        Some(client),
    )? == Some(1)
    {
        show_result(
            term,
            client.request("ssh_key_delete", json!({"id":key["id"],"confirm":true})),
        )?;
    }
    Ok(())
}
