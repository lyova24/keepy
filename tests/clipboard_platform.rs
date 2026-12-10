//! Explicitly opted-in native clipboard acceptance on disposable CI desktops.
#![cfg(not(target_os = "macos"))]
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
#[cfg(windows)]
fn put(value: &str) -> String {
    clipboard_win::set_clipboard_string(value).unwrap();
    value.into()
}
#[cfg(target_os = "linux")]
fn put(value: &str) -> arboard::Clipboard {
    let mut board = arboard::Clipboard::new().unwrap();
    board.set_text(value).unwrap();
    board
}
fn get() -> Option<String> {
    #[cfg(windows)]
    {
        clipboard_win::get_clipboard_string().ok()
    }
    #[cfg(target_os = "linux")]
    {
        arboard::Clipboard::new().ok()?.get_text().ok()
    }
}
#[test]
#[ignore = "requires a disposable native desktop clipboard (CI only)"]
fn native_lease_copies_and_clears_only_its_own_clipboard_write() {
    for replacement in [
        None,
        Some("new synthetic selection"),
        Some("synthetic copied value"),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keepy-cli"))
            .arg("--keepy-clipboard")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        writeln!(
            input,
            "{{\"value\":\"synthetic copied value\",\"seconds\":5}}"
        )
        .unwrap();
        input.flush().unwrap();
        let mut ack = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ack)
            .unwrap();
        assert_eq!(ack.trim(), "{\"ok\":true}");
        assert_eq!(get().as_deref(), Some("synthetic copied value"));
        let _replacement = replacement.map(put);
        drop(input); // EOF is also how a crashed parent releases its clipboard lease.
        assert!(child.wait().unwrap().success());
        match replacement {
            Some(value) => assert_eq!(get().as_deref(), Some(value)),
            None => assert!(get().is_none_or(|s| s.is_empty())),
        }
    }
}
