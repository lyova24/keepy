use super::super::Sensitive;
use super::{Client, Error, KeyCode, Terminal, Value, draw, json};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};
struct Lines(Vec<String>);
impl Drop for Lines {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Zeroize::zeroize);
    }
}
pub(super) fn reveal(term: &Terminal, client: &mut Client, row: &Value) -> Result<bool, Error> {
    if row["type"] != "field" {
        return Err(Error::new(
            "field_required",
            "Select one field to reveal.",
            2,
        ));
    }
    let mut result = Sensitive(client.request(
        "field_value",
        json!({"entry_id":row["parent_id"],"id":row["id"]}),
    )?);
    let value = Sensitive(result.0["value"].take());
    let text = Zeroizing::new(if let Some(text) = value.0.as_str() {
        text.to_owned()
    } else {
        serde_json::to_string_pretty(&value.0).map_err(|_| Error::invalid())?
    });
    let lines = Lines(text.lines().map(str::to_owned).collect());
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut checked = Instant::now();
    let mut selected = 0;
    loop {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        if checked.elapsed() >= Duration::from_millis(500) {
            if client.request("status", json!({}))?["authorized"] != true {
                return Err(Error::new(
                    "locked",
                    "Session expired; revealed value was cleared.",
                    3,
                ));
            }
            checked = Instant::now();
        }
        draw(
            &format!("Revealed {}", row["label"].as_str().unwrap_or_default()),
            &lines.0,
            selected,
            "↑↓ scroll · Enter/Esc/v hide · auto-hide after 30 seconds",
        )?;
        match term.key()? {
            KeyCode::Up => selected = selected.saturating_sub(1),
            KeyCode::Down => selected = (selected + 1).min(lines.0.len().saturating_sub(1)),
            KeyCode::Null => {}
            _ => return Ok(false),
        }
    }
}
