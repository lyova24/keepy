use super::{Client, Error, Request, Sensitive, check_keys, nodes, tree};
use serde_json::{Value, json};
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let view = tree::view(client, request)?;
    let rows = tree::flatten(&view.0);
    let params = &request.params;
    let field = request.command == "field_move";
    check_keys(
        params,
        if field {
            &["entry_id", "id", "index", "before", "after"]
        } else {
            &["id", "parent_id", "index", "before", "after"]
        },
    )?;
    let id = nodes::uuid(params, "id")?;
    let row = rows
        .iter()
        .find(|r| r["id"] == id.to_string())
        .ok_or_else(|| Error::new("not_found", "Item is not in this vault.", 2))?;
    if field && row["type"] != "field" || !field && row["type"] != "entry" && row["type"] != "group"
    {
        return Err(Error::invalid());
    }
    let target = Value::Object(
        ["index", "before", "after"]
            .iter()
            .filter_map(|key| params.get(key).map(|v| ((*key).to_owned(), v.clone())))
            .collect(),
    );
    let input = if field {
        let entry = nodes::uuid(params, "entry_id")?;
        if row["parent_id"] != entry.to_string() {
            return Err(Error::new("not_found", "Field is not in this entry.", 2));
        }
        json!({"entry_id":entry,"field_id":id,"target":target})
    } else {
        let parent = params.get("parent_id").cloned().unwrap_or(Value::Null);
        let parent = if parent == view.0["id"] {
            Value::Null
        } else {
            parent
        };
        json!({"node_id":id,"parent_id":parent,"target":target})
    };
    let _view = Sensitive(client.backend(
        if field {
            "move_field_relative"
        } else {
            "move_relative"
        },
        &input,
    )?);
    Ok(json!({"id":id,"moved":true}))
}
