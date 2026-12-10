use super::{Client, Error, Sensitive, terminal};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_MAPPINGS: usize = 128;
const HELP: &str = "Usage: keepy-cli run --config FILE [--grant-file FILE] -- EXECUTABLE [ARG ...]\n\nRead one vault's explicitly mapped text, secret or URL fields and supply them\nonly in the command's environment. Keepy prompts for the vault password in a\nterminal unless you give it an existing scoped grant file. See docs/CLI.md.\n";

struct Options {
    config: PathBuf,
    grant: Option<PathBuf>,
    program: OsString,
    arguments: Vec<OsString>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    vault_id: Uuid,
    env: Vec<Mapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    name: String,
    entry_id: Uuid,
    field_id: Uuid,
}

pub(super) fn execute(args: impl Iterator<Item = OsString>) -> Result<u8, Error> {
    let Some(options) = parse_options(args)? else {
        print!("{HELP}");
        return Ok(0);
    };
    let config = load_config(&options.config)?;
    validate_program(&options.program, &config.env)?;
    if options.grant.is_none() && !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        return Err(Error::new(
            "run_tty_required",
            "Use a terminal for the password prompt or provide an existing --grant-file.",
            3,
        ));
    }
    let mut client = Client::open().map_err(|_| service_unavailable())?;
    let cancellation = authenticate(&mut client, config.vault_id, options.grant.as_deref())?;
    let check_cancelled = || {
        cancellation
            .as_ref()
            .map_or(Ok(()), terminal::RunCancellation::check)
    };

    let fields: Vec<_> = config
        .env
        .iter()
        .map(|mapping| (mapping.entry_id, mapping.field_id))
        .collect();
    let values = resolve(&mut client, config.vault_id, &fields, None).map(Sensitive);
    check_cancelled()?;
    let values = values?;
    let revision = values.0["revision"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(service_unavailable)?
        .to_owned();
    let values_list = values.0["values"]
        .as_array()
        .ok_or_else(service_unavailable)?;
    if values_list.len() != config.env.len() {
        return Err(service_unavailable());
    }
    let mapped_values = values_list
        .iter()
        .map(|value| value.as_str().ok_or_else(service_unavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let mut child = Command::new(options.program);
    child.args(options.arguments);
    for (mapping, value) in config.env.iter().zip(mapped_values) {
        child.env(&mapping.name, value);
    }
    drop(values);
    // Recheck the same connection, scope and vault snapshot immediately before
    // launch. The broker validates without returning any values a second time.
    let checked = resolve(&mut client, config.vault_id, &fields, Some(&revision)).map(Sensitive);
    check_cancelled()?;
    if !checked?.0.is_null() {
        return Err(service_unavailable());
    }
    launch(child, client)
}

fn parse_options(mut args: impl Iterator<Item = OsString>) -> Result<Option<Options>, Error> {
    let mut next = args.next().ok_or_else(usage)?;
    if next == "--help" || next == "-h" {
        return if args.next().is_none() {
            Ok(None)
        } else {
            Err(usage())
        };
    }
    let mut config = None;
    let mut grant = None;
    while next != "--" {
        let destination = if next == "--config" && config.is_none() {
            &mut config
        } else if next == "--grant-file" && grant.is_none() {
            &mut grant
        } else {
            return Err(usage());
        };
        let path = args
            .next()
            .filter(|value| !value.is_empty() && value != "--")
            .ok_or_else(usage)?;
        *destination = Some(PathBuf::from(path));
        next = args.next().ok_or_else(usage)?;
    }
    Ok(Some(Options {
        config: config.ok_or_else(usage)?,
        grant,
        program: args
            .next()
            .filter(|value| !value.is_empty())
            .ok_or_else(usage)?,
        arguments: args.collect(),
    }))
}

fn usage() -> Error {
    Error::new(
        "run_usage",
        "Use keepy-cli run --config FILE [--grant-file FILE] -- EXECUTABLE [ARG ...].",
        2,
    )
}

fn load_config(path: &Path) -> Result<Config, Error> {
    let unreadable = || Error::new("run_config", "Cannot read the run configuration file.", 2);
    let check_file = |metadata: std::fs::Metadata| {
        if metadata.is_file() && metadata.len() <= MAX_CONFIG_BYTES {
            Ok(())
        } else {
            Err(Error::new(
                "run_config",
                "Use a regular JSON configuration file of at most 64 KiB.",
                2,
            ))
        }
    };
    check_file(std::fs::metadata(path).map_err(|_| unreadable())?)?;
    let file = File::open(path).map_err(|_| unreadable())?;
    check_file(file.metadata().map_err(|_| unreadable())?)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable())?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Error::new(
            "run_config",
            "Configuration is larger than 64 KiB.",
            2,
        ));
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(|_| {
        Error::new(
            "run_config",
            "Expected vault_id and env mappings with name, entry_id and field_id UUID references.",
            2,
        )
    })?;
    if config.env.is_empty() || config.env.len() > MAX_MAPPINGS {
        return Err(Error::new(
            "run_config",
            "Configure between 1 and 128 mappings.",
            2,
        ));
    }
    let mut names = HashSet::new();
    for mapping in &config.env {
        let name = &mapping.name;
        if !valid_env_name(name) {
            return Err(Error::new(
                "run_config",
                "Use environment names starting with an ASCII letter or underscore, followed by letters, digits or underscores.",
                2,
            ));
        }
        let key = if cfg!(windows) {
            name.to_ascii_uppercase()
        } else {
            name.clone()
        };
        if !names.insert(key) {
            return Err(Error::new(
                "run_config",
                "Each environment name must be mapped only once.",
                2,
            ));
        }
    }
    Ok(config)
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.bytes();
    chars
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn authenticate(
    client: &mut Client,
    vault: Uuid,
    grant: Option<&Path>,
) -> Result<Option<terminal::RunCancellation>, Error> {
    if let Some(path) = grant {
        let invalid = || {
            Error::new(
                "run_grant",
                "Provide a current private Keepy grant with read access to the configured vault fields.",
                3,
            )
        };
        let path = path
            .to_str()
            .filter(|_| path.is_file())
            .ok_or_else(invalid)?;
        let receipt = Sensitive(
            client
                .request("access_claim", json!({"grant_file":path}))
                .map_err(|error| {
                    if error.exit == 5 {
                        service_unavailable()
                    } else {
                        invalid()
                    }
                })?,
        );
        if receipt.0["vault_id"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            != Some(vault)
        {
            return Err(invalid());
        }
        return Ok(None);
    }

    let (password, cancellation) = terminal::prompt_run_password()?;
    cancellation.check()?;
    let parameters = Sensitive(json!({"vault_id":vault,"password":password.as_str()}));
    drop(password);
    let result = client
        .backend("unlock_vault_for_run", &parameters.0)
        .map(Sensitive);
    cancellation.check()?;
    let result = result.map_err(|error| {
        if error.exit == 5 || error.message == "invalid request" {
            service_unavailable()
        } else {
            Error::new(
                "run_unlock_failed",
                "Cannot unlock the configured vault. Check the vault ID and master password.",
                3,
            )
        }
    })?;
    if !result.0.is_null() {
        return Err(service_unavailable());
    }
    Ok(Some(cancellation))
}

fn resolve(
    client: &mut Client,
    vault: Uuid,
    fields: &[(Uuid, Uuid)],
    revision: Option<&str>,
) -> Result<Value, Error> {
    client.backend("resolve_run_fields", &json!({"vault_id":vault,"fields":fields,"check_only":revision.is_some(),"expected_revision":revision})).map_err(|error| {
        match error.message.as_str() {
            "the requested field does not exist" => Error::new(
                "run_field_missing",
                "A mapped field was not found. Check the vault, entry and field IDs in Keepy.",
                2,
            ),
            "environment mappings require text, secret or URL fields without NUL characters" => Error::new(
                "run_field_unsupported",
                "Mappings require Text, Secret or URL fields without NUL characters.",
                2,
            ),
            message if message == crate::app::AppError::StaleDraft.to_string() => Error::new(
                "run_vault_changed",
                "The vault changed while preparing the run. Review the mappings and retry.",
                3,
            ),
            _ if error.exit == 5 || error.message == "invalid request" => service_unavailable(),
            _ => Error::new(
                "run_access_denied",
                "Keepy could not authorize all mapped fields. Unlock the configured vault again or check the grant scope and lifetime.",
                3,
            ),
        }
    })
}

fn service_unavailable() -> Error {
    Error::new(
        "run_service_unavailable",
        "Cannot use the Keepy service. Check storage permissions and quit any older Keepy version before retrying.",
        5,
    )
}

fn validate_program(program: &OsStr, mappings: &[Mapping]) -> Result<(), Error> {
    let path = Path::new(program);
    if cfg!(windows)
        && path
            .extension()
            .is_some_and(|extension| !extension.eq_ignore_ascii_case("exe"))
    {
        return Err(Error::new(
            "run_executable_required",
            "On Windows, use an executable name or .exe path.",
            126,
        ));
    }
    if !path.is_absolute()
        && mappings.iter().any(|mapping| {
            mapping.name == "PATH" || (cfg!(windows) && mapping.name.eq_ignore_ascii_case("PATH"))
        })
    {
        return Err(Error::new(
            "run_executable_required",
            "Use an absolute executable path when mapping PATH.",
            2,
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn launch(mut command: Command, client: Client) -> Result<u8, Error> {
    use std::os::unix::process::CommandExt;
    // Replacing this process preserves the target's terminal, process group,
    // signal delivery and exit status. The broker socket is close-on-exec.
    let error = command.exec();
    drop(client);
    Err(launch_error(&error))
}

#[cfg(windows)]
fn launch(mut command: Command, client: Client) -> Result<u8, Error> {
    let mut child = command.spawn().map_err(|error| launch_error(&error))?;
    drop(command);
    drop(client);
    let status = child.wait()?;
    std::process::exit(status.code().unwrap_or(1));
}

fn launch_error(error: &io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::NotFound => {
            Error::new("run_launch_failed", "Executable was not found.", 127)
        }
        io::ErrorKind::ArgumentListTooLong => Error::new(
            "run_launch_failed",
            "The executable arguments or environment exceed the operating system limit.",
            126,
        ),
        _ => Error::new(
            "run_launch_failed",
            "Cannot launch the executable. Check its permissions and format.",
            126,
        ),
    }
}
