use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
};
use zeroize::Zeroizing;
#[cfg(not(target_os = "macos"))]
mod native;

pub(crate) struct ClipboardLease {
    child: Option<Child>,
    input: Option<ChildStdin>,
}
impl ClipboardLease {
    pub fn copy(value: &str, seconds: u64) -> std::io::Result<Self> {
        Self::start(&crate::cli::Sensitive(
            serde_json::json!({"value":value,"seconds":seconds}),
        ))
    }
    pub fn open_url(value: &str) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        if !crate::platform::has_graphical_session() {
            return Err(std::io::ErrorKind::NotConnected.into());
        }
        webbrowser::open(value)
            .map_err(|_| std::io::Error::other("Default browser unavailable"))?;
        Ok(Self {
            child: None,
            input: None,
        })
    }
    fn start(request: &crate::cli::Sensitive) -> std::io::Result<Self> {
        let executable = std::env::current_exe()?;
        #[cfg(target_os = "macos")]
        let mut command = Command::new(executable.with_file_name("keepy-pasteboard"));
        #[cfg(not(target_os = "macos"))]
        let mut command = {
            let mut command = Command::new(executable);
            command.arg("--keepy-clipboard");
            command
        };
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut lease = Self {
            child: Some(child),
            input: None,
        };
        lease.input = lease.child.as_mut().and_then(|child| child.stdin.take());
        let bytes = Zeroizing::new(serde_json::to_vec(&request.0)?);
        let input = lease.input.as_mut().ok_or(std::io::ErrorKind::BrokenPipe)?;
        input.write_all(&bytes)?;
        input.write_all(b"\n")?;
        input.flush()?;
        let mut ack = String::new();
        BufReader::new(
            lease
                .child
                .as_mut()
                .and_then(|child| child.stdout.take())
                .ok_or(std::io::ErrorKind::BrokenPipe)?,
        )
        .read_line(&mut ack)?;
        if ack.trim() != "{\"ok\":true}" {
            return Err(std::io::Error::other("System clipboard unavailable"));
        }
        Ok(lease)
    }
}
impl Drop for ClipboardLease {
    fn drop(&mut self) {
        self.input.take();
        if let Some(child) = &mut self.child {
            let _ = child.wait();
        }
    }
}
pub(crate) fn run_helper_if_requested() -> Option<u8> {
    if std::env::args().nth(1).as_deref() != Some("--keepy-clipboard") {
        return None;
    }
    #[cfg(not(target_os = "macos"))]
    {
        Some(if native::run().is_ok() { 0 } else { 5 })
    }
    #[cfg(target_os = "macos")]
    {
        Some(5)
    }
}
