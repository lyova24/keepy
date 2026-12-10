use super::{Client, Error, Request, Sensitive, check_keys, nodes, tree};
use serde_json::{Value, json};

pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let view = tree::view(client, request)?;
    let rows = tree::flatten(&view.0);
    let params = &request.params;
    if request.command == "field_options" {
        check_keys(params, &[])?;
        return Ok(json!({"kinds":["text","secret","url","ssh"],"ssh_keys":view.0["ssh_keys"]}));
    }
    check_keys(
        params,
        match request.command.as_str() {
            "field_create" => &["entry_id", "patch"],
            "field_update" => &["entry_id", "id", "patch"],
            _ => &["entry_id", "id", "confirm"],
        },
    )?;
    let entry = nodes::uuid(params, "entry_id")?;
    nodes::find(&rows, entry, "entry")?;
    let field = if request.command == "field_create" {
        None
    } else {
        Some(nodes::uuid(params, "id")?)
    };
    if let Some(id) = field {
        let row = nodes::find(&rows, id, "field")?;
        if row["parent_id"] != entry.to_string() {
            return Err(Error::new(
                "not_found",
                "This field does not belong to the requested entry.",
                2,
            ));
        }
    }
    if request.command == "field_delete" {
        if params["confirm"] != true {
            return Err(Error::new(
                "confirmation_required",
                "Field deletion requires confirm:true.",
                2,
            ));
        }
        let _view =
            Sensitive(client.backend("delete_field", &json!({"entry_id":entry,"field_id":field}))?);
        return Ok(json!({"id":field,"deleted":true}));
    }
    let patch = &params["patch"];
    check_keys(patch, &["label", "value", "kind", "masked", "ssh", "tags"])?;
    if patch.get("ssh").is_some_and(|v| {
        v.is_null()
            || v.get("port")
                .is_some_and(|p| !p.is_null() && p.as_u64().is_none_or(|n| n == 0 || n > 65535))
    }) {
        return Err(Error::new(
            "invalid_ssh",
            "SSH ports must be between 1 and 65535; omit the port for the default.",
            2,
        ));
    }
    let input = Sensitive(json!({"entry_id":entry,"field_id":field,"patch":patch}));
    client.backend("patch_field", &input.0)
}
