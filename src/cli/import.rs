use super::{Client, Error, Request, Sensitive, check_keys, json};
use std::io::Read;
use zeroize::Zeroizing;
pub(super) fn execute(client: &mut Client, request: &Request) -> Result<serde_json::Value, Error> {
    client.authorize(request)?;
    let params = &request.params;
    check_keys(params, &["source", "source_path"])?;
    if params.get("source").is_some() == params.get("source_path").is_some() {
        return Err(Error::invalid());
    }
    let source = if let Some(source) = params.get("source") {
        Zeroizing::new(source.as_str().ok_or_else(Error::invalid)?.to_owned())
    } else {
        let file = std::fs::File::open(super::text(params, "source_path")?)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > super::MAX_REQUEST as u64 {
            return Err(Error::new(
                "invalid_source",
                "Choose a regular YAML file under 8 MiB.",
                2,
            ));
        }
        let mut source = Zeroizing::new(String::new());
        file.take((super::MAX_REQUEST + 1) as u64)
            .read_to_string(&mut source)?;
        source
    };
    if source.len() > super::MAX_REQUEST {
        return Err(Error::new(
            "input_too_large",
            "YAML input exceeds 8 MiB.",
            2,
        ));
    }
    let input = Sensitive(json!({"source":source.as_str(),"return_ids":true}));
    client.backend("import_yaml_file", &input.0)
}
