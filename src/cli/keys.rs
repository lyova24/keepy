use super::{Client, Error, Request, Sensitive, check_keys, nodes, text, tree};
use serde_json::{Value, json};
use std::{fs::File, io::Read};
use zeroize::Zeroizing;
fn input(params: &Value) -> Result<Option<Zeroizing<String>>, Error> {
    let source = params.get("source_path").filter(|v| !v.is_null());
    let private = params.get("private_key").filter(|v| !v.is_null());
    if source.is_some() && private.is_some() {
        return Err(Error::invalid());
    }
    if let Some(value) = private {
        let value = value.as_str().ok_or_else(Error::invalid)?;
        return Ok((!value.trim().is_empty()).then(|| Zeroizing::new(value.to_owned())));
    }
    if let Some(path) = source {
        let path = path
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(Error::invalid)?;
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file()
            || metadata.len() > u64::try_from(super::MAX_REQUEST).unwrap_or(u64::MAX)
        {
            return Err(Error::new(
                "invalid_key_source",
                "Choose a regular OpenSSH private-key file under 8 MiB.",
                2,
            ));
        }
        let mut key = Zeroizing::new(String::new());
        File::open(path)?
            .take(u64::try_from(super::MAX_REQUEST + 1).unwrap_or(u64::MAX))
            .read_to_string(&mut key)?;
        if key.len() > super::MAX_REQUEST {
            return Err(Error::new("key_too_large", "Key input exceeds 8 MiB.", 2));
        }
        return Ok(Some(key));
    }
    Ok(None)
}
fn references(view: &Value, id: &Value) -> Vec<Value> {
    tree::flatten(view)
        .into_iter()
        .filter(|row| row["type"] == "field" && row["ssh"]["key"]["id"] == *id)
        .map(|row| json!({"entry_id":row["parent_id"],"id":row["id"],"path":row["path"]}))
        .collect()
}
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let view = tree::view(client, request)?;
    let params = &request.params;
    if request.command == "ssh_key_list" {
        check_keys(params, &[])?;
        return Ok(view.0["ssh_keys"].clone());
    }
    if request.command == "ssh_key_add" {
        check_keys(params, &["name", "private_key", "source_path"])?;
        let key = input(params)?.ok_or_else(|| {
            Error::new(
                "key_required",
                "Supply private_key or source_path through protected input.",
                2,
            )
        })?;
        let input = Sensitive(
            json!({"name":text(params,"name")?,"private_key":key.as_str(),"return_id":true}),
        );
        return client.backend("add_ssh_key", &input.0);
    }
    let id = nodes::uuid(params, "id")?;
    let key = view.0["ssh_keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|k| k["id"] == id.to_string()))
        .ok_or_else(|| Error::new("key_not_found", "Key is not in this vault.", 2))?;
    match request.command.as_str() {
        "ssh_key_references" => {
            check_keys(params, &["id"])?;
            let mut refs = references(&view.0, &key["id"]);
            let total = refs.len();
            refs.truncate(128);
            Ok(json!({"key_id":id,"references":refs,"total":total,"truncated":total>128}))
        }
        "ssh_key_update" => {
            check_keys(params, &["id", "name", "private_key", "source_path"])?;
            let private = input(params)?;
            let name = params
                .get("name")
                .unwrap_or(&key["name"])
                .as_str()
                .ok_or_else(Error::invalid)?;
            let input = Sensitive(
                json!({"key_id":id,"name":name,"private_key":private.as_ref().map(|k|k.as_str()),"expected_revision":view.0["revision"]}),
            );
            let next = Sensitive(client.backend("update_ssh_key", &input.0)?);
            next.0["ssh_keys"]
                .as_array()
                .and_then(|keys| keys.iter().find(|k| k["id"] == id.to_string()))
                .cloned()
                .ok_or_else(Error::invalid)
        }
        "ssh_key_delete" => {
            check_keys(params, &["id", "confirm"])?;
            if params["confirm"] != true {
                return Err(Error::new(
                    "confirmation_required",
                    "Key deletion requires confirm:true.",
                    2,
                ));
            }
            let refs = references(&view.0, &key["id"]);
            if let Some(reference) = refs.first() {
                return Err(Error::new(
                    "key_in_use",
                    format!(
                        "Key is referenced.\nEntry: {}\nField: {}\nUse ssh_key_references for the full list.",
                        reference["entry_id"].as_str().unwrap_or_default(),
                        reference["id"].as_str().unwrap_or_default()
                    ),
                    2,
                ));
            }
            let _view = Sensitive(client.backend(
                "delete_ssh_key",
                &json!({"key_id":id,"expected_revision":view.0["revision"]}),
            )?);
            Ok(json!({"id":id,"deleted":true}))
        }
        _ => Err(Error::invalid()),
    }
}
