use super::{Client, Error, Input, KeyCode, Terminal, Value, draw, json, tree_lines};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) fn edit(term: &Terminal, client: &mut Client) -> Result<bool, Error> {
    let mut input = Input::new("query", "Search", false, &client.query);
    let mut position = input.value.len();
    let mut cached = Value::Null;
    let mut shown = Zeroizing::new(String::new());
    let mut refreshed = Instant::now();
    loop {
        if cached.is_null()
            || shown.as_str() != input.value.as_str()
            || refreshed.elapsed() >= Duration::from_millis(500)
        {
            cached = client.poll(
                "search",
                json!({"query":input.value.as_str(),"max_items":10000,"tags":client.tag_filters}),
            )?;
            shown.clear();
            shown.push_str(&input.value);
            refreshed = Instant::now();
        }
        let result = &cached;
        let rows = result["items"].as_array().ok_or_else(Error::invalid)?;
        let refs: Vec<_> = rows.iter().collect();
        let expanded = rows
            .iter()
            .filter_map(|r| r["id"].as_str().map(str::to_owned))
            .collect();
        draw(
            &format!(
                "Search: {} — {} matching items",
                input.value.as_str(),
                result["match_count"]
            ),
            &tree_lines(&refs, &expanded),
            0,
            "Type to search · Backspace edit · Enter apply · Esc cancel",
        )?;
        let key = term.key()?;
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        match key {
            KeyCode::Enter => {
                client.query.clear();
                client.query.push_str(&input.value);
                return Ok(true);
            }
            KeyCode::Esc | KeyCode::Char('\u{3}') => return Ok(false),
            KeyCode::F(24) => {
                if let Some(paste) = term.paste.borrow_mut().take() {
                    let _ = super::paste_into(&mut input, &mut position, &paste);
                }
            }
            key => {
                input.edit(key, &mut position);
            }
        }
    }
}
type Saved = (HashSet<String>, Option<Uuid>);
pub(super) fn refresh(
    client: &mut Client,
    selected: &mut Option<Uuid>,
    expanded: &mut HashSet<String>,
    saved: &mut Option<Saved>,
    shown: &mut Zeroizing<String>,
    first: bool,
) -> Result<Vec<Value>, Error> {
    let active = !client.query.is_empty() || !client.tag_filters.is_empty();
    let key = Zeroizing::new(format!(
        "{}\0{}",
        client.query.as_str(),
        client.tag_filters.join(",")
    ));
    if active && saved.is_none() {
        *saved = Some((expanded.clone(), *selected));
    }
    if !active && let Some((before, selection)) = saved.take() {
        *expanded = before;
        *selected = selection;
    }
    let result = if active {
        client.poll(
            "search",
            json!({"query":client.query.as_str(),"max_items":10000,"tags":client.tag_filters}),
        )?
    } else {
        client.poll("tree", json!({"max_items":10000}))?
    };
    let rows = result["items"]
        .as_array()
        .cloned()
        .ok_or_else(Error::invalid)?;
    if active && shown.as_str() != key.as_str() {
        expanded.extend(
            rows.iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned)),
        );
    }
    if first && let Some(root) = rows.first() {
        expanded.insert(root["id"].as_str().unwrap_or_default().to_owned());
    }
    if first {
        let mut cursor = selected.map(|id| id.to_string());
        while let Some(id) = cursor {
            let Some(row) = rows.iter().find(|r| r["id"] == id) else {
                break;
            };
            cursor = row["parent_id"].as_str().map(str::to_owned);
            if let Some(parent) = &cursor {
                expanded.insert(parent.clone());
            }
        }
    }
    shown.clear();
    shown.push_str(&key);
    Ok(rows)
}
