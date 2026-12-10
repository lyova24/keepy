use super::{Client, Error, Request, Sensitive, check_keys, text, tree};
use serde_json::{Value, json};

fn contains(value: &Value, query: &str) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.to_lowercase().contains(query))
}
fn searchable(field: &Value, query: &str) -> bool {
    contains(&field["label"], query)
        || field["masked"] != true && contains(&field["value"], query)
        || contains(&field["ssh"]["user"], query)
        || contains(&field["ssh"]["address"], query)
}
fn shallow(node: &Value) -> Value {
    Value::Object(
        node.as_object()
            .expect("typed view")
            .iter()
            .filter(|(key, _)| !["children", "fields"].contains(&key.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}
fn tagged(node: &Value, colors: &[String]) -> Option<Value> {
    if colors.is_empty()
        || node["tags"].as_array().is_some_and(|tags| {
            tags.iter()
                .any(|tag| tag.as_str().is_some_and(|s| colors.iter().any(|c| c == s)))
        })
    {
        return Some(node.clone());
    }
    let key = if node["type"] == "group" {
        "children"
    } else {
        "fields"
    };
    let items: Vec<_> = node[key]
        .as_array()?
        .iter()
        .filter_map(|item| {
            if key == "children" {
                tagged(item, colors)
            } else if item["tags"].as_array().is_some_and(|tags| {
                tags.iter()
                    .any(|tag| tag.as_str().is_some_and(|s| colors.iter().any(|c| c == s)))
            }) {
                Some(item.clone())
            } else {
                None
            }
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    let mut result = shallow(node);
    result[key] = json!(items);
    Some(result)
}
fn text_node(node: &Value, query: &str) -> Option<Value> {
    if query.is_empty()
        || contains(&node["name"], query)
        || node["fields"]
            .as_array()
            .is_some_and(|fields| fields.iter().any(|f| searchable(f, query)))
    {
        return Some(node.clone());
    }
    let children: Vec<_> = node["children"]
        .as_array()?
        .iter()
        .filter_map(|n| text_node(n, query))
        .collect();
    if children.is_empty() {
        return None;
    }
    let mut result = shallow(node);
    result["children"] = json!(children);
    Some(result)
}
pub(super) fn search(view: &Value, query: &str, limit: usize, colors: &[String]) -> Value {
    let mut filtered = Sensitive(view.clone());
    let query = zeroize::Zeroizing::new(query.to_lowercase());
    filtered.0["nodes"] = json!(view["nodes"].as_array().map_or(Vec::new(), |nodes| {
        nodes
            .iter()
            .filter_map(|node| tagged(node, colors))
            .filter_map(|node| text_node(&node, &query))
            .collect::<Vec<_>>()
    }));
    let original = tree::flatten(view);
    let mut rows = tree::flatten(&filtered.0);
    for row in &mut rows {
        if let Some(source) = original
            .iter()
            .find(|r| r["id"] == row["id"] && r["parent_id"] == row["parent_id"])
        {
            row["order"] = source["order"].clone();
        }
    }
    let matches = rows.len().saturating_sub(1);
    rows[0]["no_matches"] = json!(matches == 0);
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    json!({"vault_id":view["id"],"items":rows,"match_count":matches,"truncated":truncated})
}
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    check_keys(&request.params, &["query", "max_items", "tags"])?;
    let query = if request.params.get("query").is_some() {
        text(&request.params, "query")?
    } else {
        ""
    };
    let colors = if let Some(tags) = request.params.get("tags") {
        super::tags::colors(tags)?
    } else {
        Vec::new()
    };
    if query.len() > 4096 {
        return Err(Error::new(
            "query_too_large",
            "Search queries are limited to 4096 UTF-8 bytes.",
            2,
        ));
    }
    let limit = request.params.get("max_items").map_or(Ok(1000), |v| {
        v.as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0 && *n <= 10000)
            .ok_or_else(Error::invalid)
    })?;
    let view = tree::view(client, request)?;
    Ok(search(&view.0, query, limit, &colors))
}
