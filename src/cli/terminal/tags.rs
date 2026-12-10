use super::{
    Client, Error, HashSet, Input, KeyCode, Terminal, Value, draw, form_guard, json, menu,
};
use std::time::{Duration, Instant};
pub(super) fn palette(
    term: &Terminal,
    client: &mut Client,
    options: &[Value],
    current: &[String],
) -> Result<Option<Vec<String>>, Error> {
    let mut colors: HashSet<_> = current.iter().cloned().collect();
    let initial = colors.clone();
    let mut selected = options
        .iter()
        .position(|o| colors.contains(o["color"].as_str().unwrap_or_default()))
        .unwrap_or(0);
    let mut checked = Instant::now();
    loop {
        if checked.elapsed() >= Duration::from_millis(500) {
            if client.request("status", json!({}))?["authorized"] != true {
                return Err(Error::new(
                    "locked",
                    "Session expired; tag draft was discarded.",
                    3,
                ));
            }
            checked = Instant::now();
        }
        let mut lines: Vec<_> = options
            .iter()
            .map(|o| {
                format!(
                    "[{}] {}",
                    if colors.contains(o["color"].as_str().unwrap_or_default()) {
                        "x"
                    } else {
                        " "
                    },
                    o["label"].as_str().unwrap_or_default()
                )
            })
            .collect();
        lines.extend(["Save".into(), "Clear all".into(), "Cancel".into()]);
        draw(
            "Colored tags",
            &lines,
            selected,
            "↑↓ move · Enter/Space toggle · Save applies · Esc cancels",
        )?;
        let key = term.key()?;
        if key != KeyCode::Null {
            client.record_activity()?;
        }
        match key {
            KeyCode::Up | KeyCode::BackTab => selected = (selected + 9) % 10,
            KeyCode::Down | KeyCode::Tab => selected = (selected + 1) % 10,
            KeyCode::Enter | KeyCode::Char(' ') if selected < 7 => {
                let color = options[selected]["color"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if !colors.remove(&color) {
                    colors.insert(color);
                }
            }
            KeyCode::Enter if selected == 7 => {
                return Ok(Some(
                    options
                        .iter()
                        .filter_map(|o| {
                            o["color"]
                                .as_str()
                                .filter(|c| colors.contains(*c))
                                .map(str::to_owned)
                        })
                        .collect(),
                ));
            }
            KeyCode::Enter if selected == 8 => colors.clear(),
            KeyCode::Esc | KeyCode::Char('\u{3}') | KeyCode::Enter
                if term.stop.load(std::sync::atomic::Ordering::Relaxed)
                    || colors == initial
                    || menu(
                        term,
                        "Discard tag changes?",
                        &["Keep editing".into(), "Discard".into()],
                    )? == Some(1) =>
            {
                return Ok(None);
            }
            _ => {}
        }
    }
}
pub(super) fn action(
    term: &Terminal,
    client: &mut Client,
    row: &Value,
    key: KeyCode,
) -> Result<bool, Error> {
    let options = client.request("tags_get", json!({}))?;
    let options = options.as_array().ok_or_else(Error::invalid)?;
    if key == KeyCode::Char('N') {
        let fields = options
            .iter()
            .map(|o| {
                Input::new(
                    o["color"].as_str().unwrap_or_default(),
                    o["label"].as_str().unwrap_or_default(),
                    false,
                    o["name"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        if let Some(names) = form_guard(
            term,
            "Vault tag names (blank resets a color)",
            fields,
            Some(client),
        )? {
            client.request("tag_names_set", json!({"names":names}))?;
            return Ok(true);
        }
        return Ok(false);
    }
    let filter = key == KeyCode::Char('f');
    if !filter && row["type"] == "vault" {
        return Err(Error::new(
            "item_required",
            "Select a folder, entry or field to tag.",
            2,
        ));
    }
    let current = if filter {
        client.tag_filters.clone()
    } else {
        row["tags"].as_array().map_or(Vec::new(), |a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
    };
    if let Some(colors) = palette(term, client, options, &current)? {
        if filter {
            client.tag_filters = colors;
        } else {
            client.request("tags_set", json!({"id":row["id"],"tags":colors}))?;
        }
        return Ok(true);
    }
    Ok(false)
}
