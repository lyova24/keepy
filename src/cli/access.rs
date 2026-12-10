use super::{Client, Error, Request, check_keys, json, nodes, text};
use serde_json::Value;
pub(super) fn manage(client: &mut Client, request: &Request) -> Result<Value, Error> {
    client.authorize(request)?;
    let keys = match request.command.as_str() {
        "access_list" => &[][..],
        "access_decide" => &["request_id", "approve"][..],
        _ => &["request_id"][..],
    };
    check_keys(&request.params, keys)?;
    client.backend(
        if request.command == "access_list" {
            "access_ui_poll"
        } else {
            &request.command
        },
        &request.params,
    )
}
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let params = &request.params;
    if request.command == "access_request" {
        check_keys(
            params,
            &[
                "vault_id",
                "scope",
                "lifetime_seconds",
                "label",
                "approval_channel",
            ],
        )?;
        let result = client.backend("access_request", params)?;
        if result["state"] == "pending" {
            client.authorization = None;
            client.selected_node = None;
        }
        return Ok(result);
    }
    check_keys(params, &["request_id"])?;
    let mut result = client.backend(
        if request.command == "access_cancel" {
            "access_cancel"
        } else {
            "access_status"
        },
        &json!({"request_id":nodes::uuid(params,"request_id")?}),
    )?;
    if result["state"] == "approved" {
        if client.authorization.is_none() {
            let receipt = client.authentication_result(&json!({"id":text(&result,"vault_id")?}))?;
            result["session"] = receipt["session"].clone();
        } else {
            result["session"] = json!(client.authorization.map(|(_, token)| token));
        }
    } else if result["state"] != "pending" {
        client.authorization = None;
        client.selected_node = None;
    }
    Ok(result)
}

fn grant_directory() -> Result<std::path::PathBuf, Error> {
    let storage = std::env::var_os("KEEPY_DATA_DIR")
        .map_or_else(crate::storage::AppStorage::discover, |root| {
            crate::storage::AppStorage::new(std::path::PathBuf::from(&root), root)
        })?;
    let directory = storage.root().join("grants");
    crate::platform::private_dir(&directory)?;
    Ok(directory)
}
pub(super) fn grants(client: &mut Client, request: &Request) -> Result<Value, Error> {
    use std::io::Write;
    if request.command == "access_claim" {
        return claim_file(client, request);
    }
    let vault = client.authorize(request)?;
    match request.command.as_str() {
        "access_grant_create" => {
            check_keys(&request.params, &["scope", "lifetime_seconds", "label"])?;
            let directory = grant_directory()?;
            let mut params = request.params.clone();
            params["vault_id"] = json!(vault);
            let mut result = super::Sensitive(client.backend("access_grant_create", &params)?);
            let id = nodes::uuid(&result.0, "grant_id")?;
            let path = directory.join(format!("{id}.json"));
            let mut created = false;
            let written = (|| -> Result<(), Error> {
                let mut file = crate::platform::private_options()
                    .write(true)
                    .create_new(true)
                    .open(&path)?;
                created = true;
                #[cfg(windows)]
                crate::platform::secure_new_private_file(&path)?;
                let bytes = zeroize::Zeroizing::new(
                    serde_json::to_vec(&result.0).map_err(|_| Error::invalid())?,
                );
                file.write_all(&bytes)?;
                file.sync_all()?;
                Ok(())
            })();
            if let Err(error) = written {
                let _ = client.backend(
                    "access_grant_revoke",
                    &json!({"vault_id":vault,"grant_id":id}),
                );
                if created {
                    let _ = std::fs::remove_file(&path);
                }
                return Err(error);
            }
            if let Some(mut token) = result
                .0
                .as_object_mut()
                .ok_or_else(Error::invalid)?
                .remove("token")
            {
                super::clear_json(&mut token);
            }
            result.0["grant_file"] = json!(path);
            Ok(result.0.take())
        }
        "access_grant_list" => {
            check_keys(&request.params, &[])?;
            client.backend("access_grant_list", &json!({"vault_id":vault}))
        }
        _ => {
            check_keys(&request.params, &["grant_id", "all"])?;
            let id = if request.params["all"] == true && request.params.get("grant_id").is_none() {
                None
            } else {
                Some(nodes::uuid(&request.params, "grant_id")?)
            };
            client.backend(
                "access_grant_revoke",
                &json!({"vault_id":vault,"grant_id":id}),
            )
        }
    }
}

fn claim_file(client: &mut Client, request: &Request) -> Result<Value, Error> {
    use std::io::Read;
    check_keys(&request.params, &["grant_file"])?;
    let path = std::path::PathBuf::from(text(&request.params, "grant_file")?);
    let directory = grant_directory()?.canonicalize()?;
    if path.parent().ok_or_else(Error::invalid)?.canonicalize()? != directory {
        return Err(Error::new(
            "invalid_grant_file",
            "Use the original private file in Keepy's grants directory.",
            3,
        ));
    }
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.len() > 32768 {
        return Err(Error::invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != std::fs::metadata(&directory)?.uid()
        {
            return Err(Error::new(
                "invalid_grant_file",
                "Grant file must be owned by this user and readable only by its owner.",
                3,
            ));
        }
    }
    #[cfg(windows)]
    crate::platform::check_private_file(&path)?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::fs::File::open(&path)?
        .take(32769)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 32768 {
        return Err(Error::invalid());
    }
    let document = super::Sensitive(serde_json::from_slice(&bytes).map_err(|_| Error::invalid())?);
    let mut result = client.backend(
        "access_grant_claim",
        &json!({"token":text(&document.0,"token")?}),
    )?;
    let receipt = client.authentication_result(&json!({"id":text(&result,"vault_id")?}))?;
    result["session"] = receipt["session"].clone();
    Ok(result)
}
