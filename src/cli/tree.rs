use super::{Error, Sensitive, check_keys};
use serde_json::{Value, json};

pub(crate) fn flatten(view: &Value) -> Vec<Value> {
    let mut rows = vec![
        json!({"id":view["id"],"type":"vault","name":view.get("name").cloned().unwrap_or(json!("Vault root")),"parent_id":null,"path":[],"depth":0,"order":0,"child_count":view["nodes"].as_array().map_or(0,Vec::len)}),
    ];
    collect(
        view["nodes"].as_array().map_or(&[][..], Vec::as_slice),
        &view["id"],
        &[],
        1,
        &mut rows,
    );
    for row in &mut rows {
        row["vault_id"] = view["id"].clone();
        row["tag_labels"] = json!(row["tags"].as_array().map_or(Vec::new(), |colors| {
            colors
                .iter()
                .filter_map(|color| {
                    color
                        .as_str()
                        .and_then(|s| super::tags::COLORS.iter().position(|c| *c == s))
                        .map(|index| {
                            let color = super::tags::COLORS[index];
                            let default = super::tags::NAMES[index];
                            let name = view["tag_names"]
                                .get(color)
                                .and_then(Value::as_str)
                                .unwrap_or(default);
                            if name == default {
                                name.to_owned()
                            } else {
                                format!("{name} ({default})")
                            }
                        })
                })
                .collect::<Vec<_>>()
        }));
    }
    rows
}
fn collect(nodes: &[Value], parent: &Value, path: &[Value], depth: usize, rows: &mut Vec<Value>) {
    for (order, node) in nodes.iter().enumerate() {
        let name = node
            .get("name")
            .or_else(|| node.get("label"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut full_path = path.to_vec();
        full_path.push(name);
        let mut row = Value::Object(
            node.as_object()
                .expect("typed core view")
                .iter()
                .filter(|(key, _)| {
                    [
                        "id", "type", "name", "tags", "label", "kind", "masked", "ssh",
                    ]
                    .contains(&key.as_str())
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        let object = row.as_object_mut().expect("typed core view");
        object.remove("value");
        object.remove("children");
        object.remove("fields");
        object.insert("parent_id".into(), parent.clone());
        object.insert("path".into(), json!(full_path));
        object.insert("depth".into(), json!(depth));
        object.insert("order".into(), json!(order));
        if object.get("type").is_none() {
            object.insert("type".into(), json!("field"));
        }
        let children = node
            .get("children")
            .or_else(|| node.get("fields"))
            .and_then(Value::as_array);
        object.insert("child_count".into(), json!(children.map_or(0, Vec::len)));
        rows.push(row);
        if let Some(children) = children {
            collect(children, &node["id"], &full_path, depth + 1, rows);
        }
    }
}
fn bounded(params: &Value, key: &str, default: usize, max: usize) -> Result<usize, Error> {
    match params.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n <= max)
            .ok_or_else(Error::invalid),
    }
}
pub(super) fn query(command: &str, params: &Value, view: &Value) -> Result<Value, Error> {
    let rows = flatten(view);
    if command == "get" {
        check_keys(params, &["id", "path"])?;
        if params.get("id").is_some() == params.get("path").is_some() {
            return Err(Error::invalid());
        }
        let found: Vec<_> = rows
            .iter()
            .filter(|row| {
                params.get("id").is_some_and(|id| id == &row["id"])
                    || params.get("path").is_some_and(|path| path == &row["path"])
            })
            .collect();
        return match found.as_slice() {
            [] => Err(Error::new(
                "not_found",
                "No matching reference in this vault.",
                2,
            )),
            [row] => Ok((*row).clone()),
            _ => Err(Error::new(
                "ambiguous_reference",
                "Several items match this path. Use a UUID from tree.",
                2,
            )),
        };
    }
    check_keys(params, &["root_id", "max_depth", "max_items"])?;
    let depth = bounded(
        params,
        "max_depth",
        if command == "list" { 1 } else { 64 },
        64,
    )?;
    let limit = bounded(params, "max_items", 1000, 10000)?;
    let root = params.get("root_id").unwrap_or(&view["id"]);
    let row = rows
        .iter()
        .find(|row| &row["id"] == root)
        .ok_or_else(|| Error::new("not_found", "Subtree root is not in this vault.", 2))?;
    let path = row["path"].as_array().ok_or_else(Error::invalid)?;
    let root_depth = path.len();
    let start = rows
        .iter()
        .position(|r| &r["id"] == root)
        .ok_or_else(Error::invalid)?;
    let end = rows
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, r)| {
            r["depth"].as_u64().unwrap_or(0) <= u64::try_from(root_depth).unwrap_or(u64::MAX)
        })
        .map_or(rows.len(), |(i, _)| i);
    let mut selected: Vec<_> = rows[start..end]
        .iter()
        .filter(|row| {
            row["depth"].as_u64().unwrap_or(0)
                <= u64::try_from(root_depth + depth).unwrap_or(u64::MAX)
        })
        .cloned()
        .collect();
    let truncated = selected.len() > limit;
    selected.truncate(limit);
    Ok(json!({"vault_id":view["id"],"root_id":root,"items":selected,"truncated":truncated}))
}

pub(super) fn view(
    client: &mut super::Client,
    request: &super::Request,
) -> Result<Sensitive, Error> {
    let vault = client.authorize(request)?;
    let mut snapshot = Sensitive(client.backend("bootstrap", &json!({}))?);
    if snapshot.0["current"]["id"] != vault.to_string() {
        return Err(Error::new(
            "locked",
            "Vault session expired; unlock again.",
            3,
        ));
    }
    let name = snapshot.0["vaults"]
        .as_array()
        .and_then(|vaults| vaults.iter().find(|v| v["id"] == vault.to_string()))
        .map(|v| v["name"].clone())
        .unwrap_or(json!("Vault root"));
    let mut view = Sensitive(snapshot.0["current"].take());
    view.0["name"] = name;
    Ok(view)
}
