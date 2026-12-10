use std::io::{self, Write};

use crate::storage::StorageError;

#[derive(Clone, Copy)]
pub enum ServiceEvent {
    StartupStorage,
    StartupLock,
    StartupConfig,
    ProtocolIo,
    Panic,
}

impl ServiceEvent {
    const fn code(self) -> &'static str {
        match self {
            Self::StartupStorage => "service_startup_storage",
            Self::StartupLock => "service_startup_lock",
            Self::StartupConfig => "service_startup_config",
            Self::ProtocolIo => "service_protocol_io",
            Self::Panic => "service_panic",
        }
    }
}

// stderr is a typed diagnostic side channel. Send fixed codes and numeric OS
// errors only. Error messages, panic payloads, and protocol values stay out.
fn write_event(
    mut output: impl Write,
    event: ServiceEvent,
    os_code: Option<i32>,
) -> io::Result<()> {
    match os_code {
        Some(code) => writeln!(output, "KEEPY_DIAG {} {code}", event.code()),
        None => writeln!(output, "KEEPY_DIAG {}", event.code()),
    }
}

pub fn report(event: ServiceEvent, os_code: Option<i32>) {
    let _ = write_event(io::stderr().lock(), event, os_code);
}

pub fn storage_os_code(error: &StorageError) -> Option<i32> {
    match error {
        StorageError::CreateDirectory(error)
        | StorageError::Read(error)
        | StorageError::Write(error)
        | StorageError::Migration(error) => error.raw_os_error(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_events_use_only_the_reserved_wire_format() {
        let error = StorageError::Write(io::Error::from_raw_os_error(13));
        let mut output = Vec::new();
        write_event(
            &mut output,
            ServiceEvent::StartupLock,
            storage_os_code(&error),
        )
        .unwrap();
        write_event(&mut output, ServiceEvent::Panic, None).unwrap();
        assert_eq!(
            output,
            b"KEEPY_DIAG service_startup_lock 13\nKEEPY_DIAG service_panic\n"
        );
    }
}
