use super::{Client, Error, Input, KeyCode, Terminal, Value, form_guard, json, show_result};

pub(super) fn primary(term: &Terminal, client: &mut Client, row: &Value) -> Result<bool, Error> {
    match row["kind"].as_str() {
        Some("ssh") => ssh(term, client, row),
        Some("url") => url(term, client, row),
        _ => copy(term, client, row),
    }
}
pub(super) fn choose(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
) -> Result<Option<KeyCode>, Error> {
    let mut actions = Vec::new();
    if row["type"] == "field" {
        if row["kind"] == "ssh" {
            actions.push(("Connect SSH", KeyCode::Char('s')));
        }
        if row["kind"] == "url" {
            actions.push(("Open in browser", KeyCode::Char('o')));
        }
        actions.extend([
            ("Copy value", KeyCode::Char('y')),
            ("Reveal for manual copying", KeyCode::Char('v')),
            ("Edit field", KeyCode::Char('e')),
        ]);
    } else {
        actions.extend([
            ("Create folder", KeyCode::Char('g')),
            ("Create entry", KeyCode::Char('n')),
        ]);
        if row["type"] == "entry" {
            actions.push(("Add field", KeyCode::Char('a')));
        }
        if row["type"] != "vault" {
            actions.push(("Rename", KeyCode::Char('r')));
        }
    }
    actions.extend([
        ("Tags", KeyCode::Char('t')),
        ("Move / reorder", KeyCode::Char('m')),
    ]);
    if row["type"] != "vault" {
        actions.push(("Delete", KeyCode::Delete));
    }
    let labels = actions
        .iter()
        .map(|(label, _)| (*label).to_owned())
        .collect::<Vec<_>>();
    Ok(super::menu_guard(term, "Actions", &labels, 0, Some(client))?.map(|i| actions[i].1))
}
pub(super) fn import(term: &Terminal, client: &mut Client) -> Result<(), Error> {
    let Some(choice) = super::menu_guard(
        term,
        "Import YAML — append at vault root",
        &[
            "Selected file".into(),
            "Paste YAML (protected input)".into(),
            "Cancel".into(),
        ],
        0,
        Some(client),
    )?
    else {
        return Ok(());
    };
    let fields = match choice {
        0 => vec![Input::new("source_path", "YAML file path", false, "")],
        1 => vec![Input::new("source", "YAML (multiline paste)", true, "").multiline()],
        _ => return Ok(()),
    };
    if let Some(params) = form_guard(
        term,
        "Import YAML — append at vault root",
        fields,
        Some(client),
    )? {
        show_result(term, client.request("yaml_import", params))?;
    }
    Ok(())
}
pub(super) fn url(_term: &Terminal, client: &mut Client, row: &Value) -> Result<bool, Error> {
    if row["type"] != "field" || row["kind"] != "url" {
        return Err(Error::new(
            "url_field_required",
            "Select a URL field first.",
            2,
        ));
    }
    client.request(
        "url_open",
        json!({"entry_id":row["parent_id"],"id":row["id"],"confirm":true}),
    )?;
    super::notice("Opened in browser");
    Ok(false)
}
pub(super) fn copy(term: &Terminal, client: &mut Client, row: &Value) -> Result<bool, Error> {
    if row["type"] != "field" {
        return Err(Error::new("field_required", "Select a field first.", 2));
    }
    match client.request(
        "field_copy",
        json!({"entry_id":row["parent_id"],"id":row["id"]}),
    ) {
        Ok(_) => super::notice("Copied to clipboard"),
        Err(error) => {
            let title = format!("Clipboard unavailable: {}", error.message);
            if super::menu_guard(
                term,
                &title,
                &["Back".into(), "Reveal for manual copying".into()],
                0,
                Some(client),
            )? == Some(1)
            {
                super::secrets::reveal(term, client, row)?;
            }
        }
    }
    Ok(false)
}
pub(super) fn ssh(term: &Terminal, client: &mut Client, row: &Value) -> Result<bool, Error> {
    if row["type"] != "field" || row["kind"] != "ssh" {
        return Err(Error::new(
            "ssh_field_required",
            "Select an SSH field first.",
            2,
        ));
    }
    let params = json!({"entry_id":row["parent_id"],"id":row["id"],"io":"external"});
    match client.request("ssh_connect", params.clone()) {
        Ok(lease) => return run_ssh(term, client, &lease),
        Err(error) if error.message == "SSH key passphrase is required" => {}
        Err(error) => return Err(error),
    }
    if let Some(input) = form_guard(
        term,
        "Connect SSH — encrypted key passphrase",
        vec![Input::new(
            "passphrase",
            "Key passphrase (if encrypted)",
            true,
            "",
        )],
        Some(client),
    )? {
        let mut input = super::super::Sensitive(input);
        let mut params = super::super::Sensitive(params);
        params.0["passphrase"] = input.0["passphrase"].take();
        let lease = client.request("ssh_connect", params.0.take())?;
        return run_ssh(term, client, &lease);
    }
    Ok(false)
}
fn run_ssh(term: &Terminal, client: &mut Client, lease: &Value) -> Result<bool, Error> {
    let program = lease["program"].as_str().ok_or_else(Error::invalid)?;
    let args = lease["args"]
        .as_array()
        .ok_or_else(Error::invalid)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(Error::invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let result = term.process(program, &args);
    client.request("ssh_finish", json!({"lease_id":lease["lease_id"]}))?;
    let status = result?;
    super::notice(if status.success() {
        "SSH session ended"
    } else {
        "SSH exited with an error; see terminal output"
    });
    Ok(false)
}
