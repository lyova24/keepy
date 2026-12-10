use super::{
    Client, Error, Request, Sensitive, check_keys, json, nodes, read_request, response, text,
    write_response,
};
use serde_json::Value;
use std::io::{BufRead, Write};
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<Value, Error> {
    let vault = client.authorize(request)?;
    let params = &request.params;
    if request.command == "ssh_credential" {
        check_keys(params, &["entry_id", "id"])?;
        let mut result=Sensitive(client.backend("read_ssh_credential",&json!({"vault_id":vault,"entry_id":nodes::uuid(params,"entry_id")?,"field_id":nodes::uuid(params,"id")?}))?);
        client.authorize(request)?;
        return Ok(result.0.take());
    }
    let fields = if request.command == "field_value" {
        check_keys(params, &["entry_id", "id"])?;
        vec![(nodes::uuid(params, "entry_id")?, nodes::uuid(params, "id")?)]
    } else {
        check_keys(params, &["fields"])?;
        let items = params["fields"]
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 128)
            .ok_or_else(Error::invalid)?;
        items
            .iter()
            .map(|p| {
                check_keys(p, &["entry_id", "id"])?;
                Ok((nodes::uuid(p, "entry_id")?, nodes::uuid(p, "id")?))
            })
            .collect::<Result<_, Error>>()?
    };
    let mut result =
        Sensitive(client.backend("read_fields", &json!({"vault_id":vault,"fields":fields}))?);
    client.authorize(request)?;
    if request.command == "field_value" {
        Ok(result.0[0].take())
    } else {
        Ok(result.0.take())
    }
}
pub(super) fn read_once(
    client: &mut Client,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<u8, Error> {
    let bytes = read_request(&mut input)?.ok_or_else(Error::invalid)?;
    let params = Sensitive(serde_json::from_slice(&bytes).map_err(|_| Error::invalid())?);
    check_keys(
        &params.0,
        &["vault_id", "password", "entry_id", "id", "raw"],
    )?;
    if params.0.get("raw").is_some_and(|v| !v.is_boolean()) {
        return Err(Error::invalid());
    }
    client.request(
        "vault_unlock",
        json!({"vault_id":params.0["vault_id"],"password":text(&params.0,"password")?}),
    )?;
    let result = Sensitive(client.request(
        "field_value",
        json!({"entry_id":params.0["entry_id"],"id":params.0["id"]}),
    )?);
    if params.0["raw"] == true {
        let value = result.0["value"].as_str().ok_or_else(|| {
            Error::new(
                "raw_unsupported",
                "Raw output supports Text, Secret and URL values; use JSON for SSH metadata.",
                2,
            )
        })?;
        output.write_all(value.as_bytes())?;
        output.flush()?;
    } else {
        write_response(&mut output, &response(1, Ok(result.0.clone())))?;
    }
    Ok(0)
}
