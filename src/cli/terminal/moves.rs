use super::{Client, Error, HashSet, Terminal, Value, json, menu, nodes};
pub(super) fn action(
    term: &Terminal,
    client: &mut Client,
    rows: &[Value],
    row: &Value,
    expanded: &mut HashSet<String>,
) -> Result<bool, Error> {
    if row["type"] == "vault" {
        return Err(Error::new(
            "invalid_move",
            "Select a folder, entry or field to move.",
            2,
        ));
    }
    let field = row["type"] == "field";
    let parent = if field {
        row["parent_id"].clone()
    } else {
        let start = rows
            .iter()
            .position(|r| r["id"] == row["id"])
            .ok_or_else(Error::invalid)?;
        let count = rows[start + 1..]
            .iter()
            .take_while(|r| r["depth"].as_u64() > row["depth"].as_u64())
            .count();
        let filtered: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| *i < start || *i > start + count)
            .map(|(_, r)| r.clone())
            .collect();
        let context = rows
            .iter()
            .find(|r| r["id"] == row["parent_id"])
            .unwrap_or(row);
        let Some(parent) = nodes::destination(term, &filtered, context)? else {
            return Ok(false);
        };
        if parent.is_null() {
            rows[0]["id"].clone()
        } else {
            parent
        }
    };
    let siblings: Vec<_> = rows
        .iter()
        .filter(|r| r["parent_id"] == parent && r["id"] != row["id"])
        .collect();
    let mut positions: Vec<_> = siblings
        .iter()
        .map(|r| {
            format!(
                "Before {} ({})",
                r.get("name")
                    .or_else(|| r.get("label"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                r["id"].as_str().unwrap_or_default()
            )
        })
        .collect();
    positions.push("After last item".into());
    let Some(index) = menu(term, "Choose insertion position", &positions)? else {
        return Ok(false);
    };
    let title = format!(
        "Move {} — {}?",
        row.get("name")
            .or_else(|| row.get("label"))
            .and_then(Value::as_str)
            .unwrap_or_default(),
        positions[index]
    );
    if menu(term, &title, &["Cancel".into(), "Confirm move".into()])? != Some(1) {
        return Ok(false);
    }
    let mut params = json!({"id":row["id"]});
    if field {
        params["entry_id"] = row["parent_id"].clone();
    } else {
        params["parent_id"] = parent.clone();
    }
    if index < siblings.len() {
        params["before"] = siblings[index]["id"].clone();
    }
    client.request(if field { "field_move" } else { "node_move" }, params)?;
    let mut cursor = parent;
    while let Some(ancestor) = rows.iter().find(|r| r["id"] == cursor) {
        expanded.insert(cursor.as_str().unwrap_or_default().to_owned());
        cursor = ancestor["parent_id"].clone();
    }
    Ok(true)
}
