use super::{Client, Error, Request, check_keys, json, nodes};
use serde_json::Value;

pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    client.authorize(request)?;
    let params = &request.params;
    if request.command == "url_open" {
        check_keys(params, &["entry_id", "id", "confirm"])?;
        if params["confirm"] != true {
            return Err(Error::new(
                "confirmation_required",
                "Opening a browser requires confirm:true.",
                2,
            ));
        }
        let target = json!({"entry_id":nodes::uuid(params,"entry_id")?,"field_id":nodes::uuid(params,"id")?});
        #[cfg(target_os = "linux")]
        if !crate::platform::has_graphical_session() {
            return Err(Error::new(
                "browser_unavailable",
                "No graphical browser is available. Reveal the URL to open it yourself.",
                5,
            ));
        }
        client.backend("launch_url", &target)?;
        return Ok(json!({"opened":true}));
    }
    if request.command == "field_copy" {
        check_keys(params, &["entry_id", "id"])?;
        let target = json!({"entry_id":nodes::uuid(params,"entry_id")?,"field_id":nodes::uuid(params,"id")?});
        #[cfg(target_os = "linux")]
        if !crate::platform::has_graphical_session() {
            return Err(Error::new(
                "clipboard_unavailable",
                "No graphical clipboard is available. Reveal the value for manual copying.",
                5,
            ));
        }
        client.backend("copy_to_clipboard", &target)?;
        return Ok(json!({"copied":true}));
    }
    if request.command == "ssh_finish" {
        check_keys(params, &["lease_id"])?;
        return client.backend(
            "finish_ssh",
            &json!({"lease_id":nodes::uuid(params,"lease_id")?}),
        );
    }
    check_keys(params, &["entry_id", "id", "passphrase", "io"])?;
    let command = match params["io"].as_str() {
        Some("terminal") => "connect_ssh",
        Some("external") => "prepare_ssh",
        _ => {
            return Err(Error::new(
                "io_required",
                "Choose io:terminal for visible Terminal.app prompts, or io:external to run returned OpenSSH argv with your own I/O. Keep the session open until ssh_finish.",
                2,
            ));
        }
    };
    if params
        .get("passphrase")
        .is_some_and(|p| !p.is_null() && !p.is_string())
    {
        return Err(Error::invalid());
    }
    let input = super::Sensitive(
        json!({"entry_id":nodes::uuid(params,"entry_id")?,"field_id":nodes::uuid(params,"id")?,"passphrase":params["passphrase"]}),
    );
    client.backend(command, &input.0)
}
