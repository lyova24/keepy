use super::{Client, Error, Request, Sensitive, check_keys, json, text};
use serde_json::Value;
use zeroize::Zeroize;
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let vault = client.authorize(request)?;
    let params = &request.params;
    if request.command == "vault_rename" {
        check_keys(params, &["name"])?;
        return client.backend(
            "rename_vault",
            &json!({"vault_id":vault,"name":text(params,"name")?}),
        );
    }
    check_keys(
        params,
        &["current_password", "new_password", "confirmation"],
    )?;
    let input = Sensitive(
        json!({"vault_id":vault,"current_password":text(params,"current_password")?,"new_password":text(params,"new_password")?,"confirmation":text(params,"confirmation")?}),
    );
    client.backend("change_master_password", &input.0)?;
    client.authorization = None;
    client.selected_node = None;
    client.query.zeroize();
    client.tag_filters.clear();
    Ok(json!({"vault_id":vault,"unlocked":false,"password_changed":true}))
}
