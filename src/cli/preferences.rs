use super::{Client, Error, Request, Sensitive, check_keys, json, tags};
use serde_json::Value;
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let vault = client.authorize(request)?;
    let params = &request.params;
    match request.command.as_str() {
        "preferences_get" => {
            check_keys(params, &[])?;
            let view = Sensitive(client.backend("bootstrap", &json!({}))?);
            Ok(
                json!({"vault_id":vault,"local_shared":{"auto_lock_seconds":view.0["settings"]["auto_lock_seconds"],"clipboard_clear_seconds":view.0["settings"]["clipboard_clear_seconds"]},"tray_tags":view.0["current"]["tray_tags"],"tag_options":tags::options(&view.0["current"])}),
            )
        }
        "preferences_update" => {
            check_keys(params, &["auto_lock_seconds", "clipboard_clear_seconds"])?;
            if params.as_object().is_none_or(serde_json::Map::is_empty)
                || params
                    .as_object()
                    .is_some_and(|p| p.values().any(|v| v.as_u64().is_none()))
            {
                return Err(Error::invalid());
            }
            client.backend("patch_security_settings", params)?;
            Ok(json!({"updated":true}))
        }
        "tray_tags_set" => {
            check_keys(params, &["tags"])?;
            let colors = tags::colors(&params["tags"])?;
            let _view = Sensitive(
                client.backend("set_tray_tags", &json!({"vault_id":vault,"tags":colors}))?,
            );
            Ok(json!({"vault_id":vault,"updated":true}))
        }
        _ => Err(Error::invalid()),
    }
}
