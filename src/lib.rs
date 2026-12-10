//! Shared Rust application service used by the native app and CLI.
mod access;
mod app;
mod broker;
pub mod cli;
mod clipboard;
mod core;
mod diagnostics;
mod legacy;
mod platform;
mod protocol;
mod ssh_session;
mod storage;
mod view;
use std::io;
/// Native application pipe proxy; actual sessions live in the shared broker.
pub fn service_main() {
    diagnostics::install_panic_hook();
    if let Some(code) = clipboard::run_helper_if_requested() {
        std::process::exit(i32::from(code));
    }
    if let Some(code) = ssh_session::run_terminal_helper_if_requested() {
        std::process::exit(code);
    }
    if std::env::args().nth(1).as_deref() == Some("--keepy-broker") {
        if let Err(error) = broker::run_server() {
            diagnostics::report(diagnostics::ServiceEvent::ProtocolIo, error.raw_os_error());
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = broker::proxy(io::stdin().lock(), io::stdout().lock()) {
        diagnostics::report(diagnostics::ServiceEvent::ProtocolIo, error.raw_os_error());
        std::process::exit(1);
    }
}
