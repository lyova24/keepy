use super::{Client, Error, HashSet, Input, KeyCode, Terminal, Value, form, json, menu_selected};

pub(super) fn destination(
    term: &Terminal,
    rows: &[Value],
    selection: &Value,
) -> Result<Option<Value>, Error> {
    let groups: Vec<_> = rows
        .iter()
        .filter(|r| r["type"] == "vault" || r["type"] == "group")
        .collect();
    let mut context = selection;
    while !["vault", "group"]
        .iter()
        .any(|kind| context["type"] == *kind)
    {
        let Some(parent) = rows.iter().find(|r| r["id"] == context["parent_id"]) else {
            break;
        };
        context = parent;
    }
    let initial = groups
        .iter()
        .position(|r| r["id"] == context["id"])
        .unwrap_or(0);
    let labels: Vec<_> = groups
        .iter()
        .map(|r| {
            if r["type"] == "vault" {
                "/ (vault root)".into()
            } else {
                format!(
                    "/{} ({})",
                    r["path"].as_array().map_or(String::new(), |p| p
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" / ")),
                    r["id"].as_str().unwrap_or_default()
                )
            }
        })
        .collect();
    Ok(
        menu_selected(term, "Choose destination folder", &labels, initial)?.map(|index| {
            if groups[index]["type"] == "vault" {
                Value::Null
            } else {
                groups[index]["id"].clone()
            }
        }),
    )
}
pub(super) fn action(
    term: &Terminal,
    client: &mut Client,
    rows: &[Value],
    row: &Value,
    key: KeyCode,
    expanded: &mut HashSet<String>,
) -> Result<bool, Error> {
    match key {
        KeyCode::Char('g' | 'n') => {
            let entry = key == KeyCode::Char('n');
            let Some(parent) = destination(term, rows, row)? else {
                return Ok(false);
            };
            let Some(mut params) = form(
                term,
                if entry { "New entry" } else { "New folder" },
                vec![Input::new(
                    "name",
                    if entry { "Entry name" } else { "Folder name" },
                    false,
                    "",
                )],
            )?
            else {
                return Ok(false);
            };
            params["parent_id"] = parent.clone();
            let result = client.request(
                if entry {
                    "entry_create"
                } else {
                    "group_create"
                },
                params,
            )?;
            client.selected_node = result["id"]
                .as_str()
                .and_then(|s| uuid::Uuid::parse_str(s).ok());
            expanded.insert(
                parent
                    .as_str()
                    .unwrap_or_else(|| rows[0]["id"].as_str().unwrap_or_default())
                    .to_owned(),
            );
            Ok(true)
        }
        KeyCode::Char('r') if row["type"] == "group" || row["type"] == "entry" => {
            let entry = row["type"] == "entry";
            let Some(mut params) = form(
                term,
                if entry {
                    "Rename entry"
                } else {
                    "Rename folder"
                },
                vec![Input::new(
                    "name",
                    if entry { "Entry name" } else { "Folder name" },
                    false,
                    row["name"].as_str().unwrap_or_default(),
                )],
            )?
            else {
                return Ok(false);
            };
            params["id"] = row["id"].clone();
            client.request(
                if entry {
                    "entry_rename"
                } else {
                    "group_rename"
                },
                params,
            )?;
            Ok(true)
        }
        KeyCode::Delete | KeyCode::Backspace
            if row["type"] == "group" || row["type"] == "entry" =>
        {
            let depth = row["depth"].as_u64().unwrap_or(0);
            let start = rows.iter().position(|r| r["id"] == row["id"]).unwrap_or(0);
            let count = rows[start + 1..]
                .iter()
                .take_while(|r| r["depth"].as_u64().unwrap_or(0) > depth)
                .count();
            if !confirm_delete(term, row, count)? {
                return Ok(false);
            }
            client.request(
                if row["type"] == "entry" {
                    "entry_delete"
                } else {
                    "group_delete"
                },
                json!({"id":row["id"],"confirm":true,"recursive":true}),
            )?;
            client.selected_node = row["parent_id"]
                .as_str()
                .and_then(|s| uuid::Uuid::parse_str(s).ok());
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn confirm_delete(term: &Terminal, row: &Value, count: usize) -> Result<bool, Error> {
    let path = row["path"].as_array().map_or(String::new(), |p| {
        p.iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" / ")
    });
    let lines = vec![
        format!("Path: /{path}"),
        format!("UUID: {}", row["id"].as_str().unwrap_or_default()),
        format!("Contained items to delete: {count}"),
        String::new(),
        "Cancel".into(),
        if row["type"] == "entry" {
            "Delete entry and fields".into()
        } else {
            "Delete folder and contents".into()
        },
    ];
    let mut delete = false;
    loop {
        super::draw(
            if row["type"] == "entry" {
                "Delete entry?"
            } else {
                "Delete folder?"
            },
            &lines,
            if delete { 5 } else { 4 },
            "↑↓ choose · Enter confirm · Esc cancel",
        )?;
        match term.key()? {
            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab => delete = !delete,
            KeyCode::Enter => return Ok(delete),
            KeyCode::Esc | KeyCode::Char('\u{3}') => return Ok(false),
            _ => {}
        }
    }
}
