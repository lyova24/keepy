//! Private, pipe-only service embedded in the native macOS application.
#[cfg(not(target_os = "macos"))]
compile_error!("Keepy 2 supports macOS only");
mod app;
mod core;
mod diagnostics;
mod legacy;
mod protocol;
mod ssh_session;
mod storage;
mod view;
use app::AppState;
use diagnostics::{ServiceEvent, report, storage_os_code};
use std::{io, sync::Arc};
use storage::AppStorage;
fn main() {
    if let Some(code) = ssh_session::run_terminal_helper_if_requested() {
        std::process::exit(code);
    }
    std::panic::set_hook(Box::new(|_| report(ServiceEvent::Panic, None)));
    let storage = std::env::var_os("KEEPY_DATA_DIR").map_or_else(AppStorage::discover, |root| {
        AppStorage::new(std::path::PathBuf::from(root.clone()), root)
    });
    let result = storage
        .map_err(|error| (ServiceEvent::StartupStorage, error))
        .and_then(|storage| {
            let lock = storage
                .lock_instance()
                .map_err(|error| (ServiceEvent::StartupLock, error))?;
            let config = storage
                .load_config()
                .map_err(|error| (ServiceEvent::StartupConfig, error))?;
            Ok((Arc::new(AppState::new(storage, config)), lock))
        });
    let (state, _instance_lock) = match result {
        Ok(result) => result,
        Err((event, error)) => {
            report(event, storage_os_code(&error));
            let message = format!("The vault service could not initialize Keepy storage: {error}");
            if let Err(error) =
                protocol::serve_failure(io::stdin().lock(), io::stdout().lock(), &message)
            {
                report(ServiceEvent::ProtocolIo, error.raw_os_error());
            }
            std::process::exit(1);
        }
    };
    state.spawn_idle_monitor();
    if let Err(error) = protocol::serve(io::stdin().lock(), io::stdout().lock(), &state) {
        report(ServiceEvent::ProtocolIo, error.raw_os_error());
        state.lock();
        std::process::exit(1);
    }
    state.lock();
}
