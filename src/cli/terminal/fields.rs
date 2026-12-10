use super::super::Sensitive;
use super::{
    Client, Error, HashSet, Input, KeyCode, Terminal, Value, form_guard, json, menu, menu_selected,
};

pub(super) fn action(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
    key: KeyCode,
    expanded: &mut HashSet<String>,
) -> Result<bool, Error> {
    let editing = row["type"] == "field" && key != KeyCode::Char('a');
    let entry = if row["type"] == "entry" {
        &row["id"]
    } else if row["type"] == "field" {
        &row["parent_id"]
    } else {
        return Err(Error::new(
            "entry_required",
            "Select an entry or one of its fields first.",
            2,
        ));
    };
    if matches!(key, KeyCode::Delete | KeyCode::Backspace) {
        if menu(
            term,
            "Delete this field?",
            &[
                "Cancel".into(),
                format!(
                    "Delete {} ({})",
                    row["label"].as_str().unwrap_or_default(),
                    row["id"].as_str().unwrap_or_default()
                ),
            ],
        )? != Some(1)
        {
            return Ok(false);
        }
        client.request(
            "field_delete",
            json!({"entry_id":entry,"id":row["id"],"confirm":true}),
        )?;
        client.selected_node = entry.as_str().and_then(|s| uuid::Uuid::parse_str(s).ok());
        return Ok(true);
    }
    let Some(patch) = draft(term, client, row, editing)? else {
        return Ok(false);
    };
    let mut input = Sensitive(json!({"entry_id":entry,"patch":patch.0}));
    if editing {
        input.0["id"] = row["id"].clone();
    }
    let result = client.request(
        if editing {
            "field_update"
        } else {
            "field_create"
        },
        input.0.take(),
    )?;
    client.selected_node = result["id"]
        .as_str()
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    expanded.insert(entry.as_str().unwrap_or_default().to_owned());
    Ok(true)
}
fn draft(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
    editing: bool,
) -> Result<Option<Sensitive>, Error> {
    let kinds = ["text", "secret", "url", "ssh"];
    let initial = if editing {
        kinds.iter().position(|s| row["kind"] == *s).unwrap_or(0)
    } else {
        0
    };
    let Some(index) = menu_selected(
        term,
        "Field type",
        &[
            "Text (multiline)".into(),
            "Secret".into(),
            "URL".into(),
            "SSH connection".into(),
        ],
        initial,
    )?
    else {
        return Ok(None);
    };
    let kind = kinds[index];
    let value_action = if !editing || kind == "ssh" {
        1
    } else {
        let Some(choice) = menu(
            term,
            "Saved value",
            &[
                "Keep saved value".into(),
                "Replace value".into(),
                "Clear value".into(),
            ],
        )?
        else {
            return Ok(None);
        };
        choice
    };
    let mut fields = regular_inputs(row, editing, kind, value_action);
    let ssh_key = if kind == "ssh" {
        let key = ssh_inputs(term, client, row, editing, &mut fields)?;
        if key.is_null() {
            return Ok(None);
        }
        key
    } else {
        Value::Null
    };
    let Some(params) = form_guard(
        term,
        if editing { "Edit field" } else { "New field" },
        fields,
        Some(client),
    )?
    else {
        return Ok(None);
    };
    build_patch(Sensitive(params), kind, value_action, &ssh_key).map(Some)
}
fn regular_inputs(
    row: &Value,
    editing: bool,
    kind: &str,
    value_action: usize,
) -> Vec<Input<'static>> {
    let masked = if editing && row["kind"] == kind {
        row["masked"] == true
    } else {
        kind == "secret"
    };
    let mut fields = vec![Input::new(
        "label",
        "Field label",
        false,
        if editing {
            row["label"].as_str().unwrap_or_default()
        } else {
            ""
        },
    )];
    if kind != "ssh" {
        if value_action == 1 {
            let input = Input::new(
                "value",
                if kind == "text" {
                    "Value (Ctrl-N for newline)"
                } else {
                    "Value"
                },
                masked || kind == "secret",
                "",
            );
            fields.push(if kind == "text" {
                input.multiline()
            } else {
                input
            });
        }
        fields.push(Input::choice(
            "masked",
            "Mask stored value",
            &["false", "true"],
            if masked { "true" } else { "false" },
        ));
    }
    fields
}
fn build_patch(
    mut params: Sensitive,
    kind: &str,
    value_action: usize,
    ssh_key: &Value,
) -> Result<Sensitive, Error> {
    let mut patch = Sensitive(json!({"label":params.0["label"],"kind":kind}));
    if kind == "ssh" {
        let port = params.0["port"].as_str().unwrap_or_default();
        let port = if port.is_empty() {
            None
        } else {
            Some(
                port.parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(Error::invalid)?,
            )
        };
        patch.0["ssh"] = json!({"user":params.0["user"],"address":params.0["address"],"port":port,"key_id":ssh_key});
    } else {
        patch.0["masked"] = json!(params.0["masked"] == "true");
        if value_action == 1 {
            patch.0["value"] = params.0["value"].take();
        } else if value_action == 2 {
            patch.0["value"] = json!("");
        }
    }
    Ok(patch)
}
fn ssh_inputs(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
    editing: bool,
    fields: &mut Vec<Input<'_>>,
) -> Result<Value, Error> {
    let options = client.request("field_options", json!({}))?;
    let keys = options["ssh_keys"].as_array().ok_or_else(Error::invalid)?;
    if keys.is_empty() {
        return Err(Error::new(
            "ssh_key_required",
            "Add a named SSH key in Keepy before creating an SSH field.",
            2,
        ));
    }
    let initial = keys
        .iter()
        .position(|k| k["id"] == row["ssh"]["key"]["id"])
        .unwrap_or(0);
    let labels: Vec<_> = keys
        .iter()
        .map(|k| {
            format!(
                "{} ({})",
                k["name"].as_str().unwrap_or_default(),
                k["fingerprint"].as_str().unwrap_or_default()
            )
        })
        .collect();
    let Some(index) = menu_selected(term, "SSH private key reference", &labels, initial)? else {
        return Ok(Value::Null);
    };
    for (key, label) in [("user", "SSH user"), ("address", "SSH host")] {
        fields.push(Input::new(
            key,
            label,
            false,
            if editing {
                row["ssh"][key].as_str().unwrap_or_default()
            } else {
                ""
            },
        ));
    }
    let port = if editing {
        row["ssh"]["port"]
            .as_u64()
            .map(|p| p.to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    fields.push(Input::new(
        "port",
        "SSH port (blank = default)",
        false,
        &port,
    ));
    Ok(keys[index]["id"].clone())
}
