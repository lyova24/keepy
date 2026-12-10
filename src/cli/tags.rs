use super::{Client, Error, Request, Sensitive, check_keys, nodes, tree};
use serde_json::{Value, json};
pub(super) const COLORS: [&str; 7] = ["red", "orange", "yellow", "green", "blue", "purple", "gray"];
pub(super) const NAMES: [&str; 7] = ["Red", "Orange", "Yellow", "Green", "Blue", "Purple", "Gray"];
pub(super) fn colors(value: &Value) -> Result<Vec<String>, Error> {
    let values = value.as_array().ok_or_else(Error::invalid)?;
    let mut result = Vec::new();
    for value in values {
        let color = value
            .as_str()
            .filter(|s| COLORS.contains(s))
            .ok_or_else(Error::invalid)?;
        if result.iter().any(|s| s == color) {
            return Err(Error::invalid());
        }
        result.push(color.to_owned());
    }
    Ok(result)
}
pub(super) fn options(view: &Value) -> Value {
    json!(COLORS.iter().zip(NAMES).map(|(color,default)|{
        let name=view["tag_names"].get(color).and_then(Value::as_str).unwrap_or(default);
        json!({"color":color,"name":name,"default_name":default,"label":if name==default{name.to_owned()}else{format!("{name} ({default})")}})
    }).collect::<Vec<_>>())
}
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let view = tree::view(client, request)?;
    let params = &request.params;
    match request.command.as_str() {
        "tags_get" => {
            check_keys(params, &[])?;
            Ok(options(&view.0))
        }
        "tag_names_set" => {
            check_keys(params, &["names"])?;
            let _view = Sensitive(client.backend(
                "set_tag_names",
                &json!({"vault_id":request.vault_id,"names":params["names"]}),
            )?);
            Ok(json!({"updated":true}))
        }
        "tags_set" => {
            check_keys(params, &["id", "tags"])?;
            let id = nodes::uuid(params, "id")?;
            let tags = colors(&params["tags"])?;
            let rows = tree::flatten(&view.0);
            let row = rows
                .iter()
                .find(|r| r["id"] == id.to_string() && r["type"] != "vault")
                .ok_or_else(|| {
                    Error::new(
                        "not_found",
                        "Select a group, entry or field in this vault.",
                        2,
                    )
                })?;
            let _view = Sensitive(if row["type"] == "field" {
                client.backend(
                    "set_field_tags",
                    &json!({"entry_id":row["parent_id"],"field_id":id,"tags":tags}),
                )?
            } else {
                client.backend("set_node_tags", &json!({"node_id":id,"tags":tags}))?
            });
            Ok(json!({"id":id,"tags":tags}))
        }
        _ => Err(Error::invalid()),
    }
}
