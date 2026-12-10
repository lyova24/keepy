use super::{Client, Error, Request, Sensitive, check_keys, text, tree};
use serde_json::{Value, json};
use uuid::Uuid;

pub(super) fn uuid(params: &Value, key: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(text(params, key)?).map_err(|_| Error::invalid())
}
pub(super) fn find<'a>(rows: &'a [Value], id: Uuid, kind: &str) -> Result<&'a Value, Error> {
    rows.iter()
        .find(|row| row["id"] == id.to_string() && row["type"] == kind)
        .ok_or_else(|| {
            Error::new(
                "not_found",
                "Reference is missing or has the wrong type in this vault.",
                2,
            )
        })
}
fn parent(params: &Value, rows: &[Value], vault: Uuid) -> Result<Option<Uuid>, Error> {
    let Some(value) = params.get("parent_id").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let id = Uuid::parse_str(value.as_str().ok_or_else(Error::invalid)?)
        .map_err(|_| Error::invalid())?;
    if id == vault {
        return Ok(None);
    }
    find(rows, id, "group")?;
    Ok(Some(id))
}
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let view = tree::view(client, request)?;
    let rows = tree::flatten(&view.0);
    let params = &request.params;
    match request.command.as_str() {
        "group_create" | "entry_create" => {
            let entry = request.command == "entry_create";
            check_keys(
                params,
                if entry {
                    &["name", "parent_id", "fields"]
                } else {
                    &["name", "parent_id"]
                },
            )?;
            let destination = parent(params, &rows, request.vault_id.ok_or_else(Error::invalid)?)?;
            let mut input = Sensitive(
                json!({"name":text(params,"name")?,"parent_id":destination,"return_id":true}),
            );
            if entry {
                input.0["fields"] = params.get("fields").cloned().unwrap_or(json!([]));
            }
            client.backend(if entry { "add_entry" } else { "add_group" }, &input.0)
        }
        "group_rename" | "entry_rename" | "entry_update" => {
            let entry = request.command != "group_rename";
            check_keys(
                params,
                if request.command == "entry_update" {
                    &["id", "name", "fields"]
                } else {
                    &["id", "name"]
                },
            )?;
            let id = uuid(params, "id")?;
            let row = find(&rows, id, if entry { "entry" } else { "group" })?;
            let name = params
                .get("name")
                .unwrap_or(&row["name"])
                .as_str()
                .ok_or_else(Error::invalid)?;
            let input = Sensitive(if let Some(fields) = params.get("fields") {
                json!({"entry_id":id,"name":name,"fields":fields,"expected_revision":view.0["revision"]})
            } else {
                json!({"node_id":id,"name":name,"expected_revision":view.0["revision"]})
            });
            let _view = Sensitive(client.backend(
                if params.get("fields").is_some() {
                    "update_entry"
                } else {
                    "rename_node"
                },
                &input.0,
            )?);
            Ok(json!({"id":id,"updated":true}))
        }
        "group_delete" | "entry_delete" => {
            check_keys(params, &["id", "confirm", "recursive"])?;
            let id = uuid(params, "id")?;
            let row = find(
                &rows,
                id,
                if request.command == "entry_delete" {
                    "entry"
                } else {
                    "group"
                },
            )?;
            if params["confirm"] != true {
                return Err(Error::new(
                    "confirmation_required",
                    "Deletion requires confirm:true.",
                    2,
                ));
            }
            if request.command == "group_delete"
                && row["child_count"].as_u64().unwrap_or(0) > 0
                && params["recursive"] != true
            {
                return Err(Error::new(
                    "recursive_required",
                    "This folder contains items; deletion also requires recursive:true.",
                    2,
                ));
            }
            let _view = Sensitive(client.backend(
                "delete_node",
                &json!({"node_id":id,"expected_revision":view.0["revision"]}),
            )?);
            Ok(json!({"id":id,"deleted":true}))
        }
        _ => Err(Error::invalid()),
    }
}
