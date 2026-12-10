use std::{
    io::{self, BufRead, BufReader, Read, Write},
    sync::mpsc,
    time::Duration,
};
use zeroize::Zeroizing;

pub(super) fn run() -> io::Result<()> {
    let mut reader = BufReader::new(io::stdin());
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(9 * 1024 * 1024)
        .read_until(b'\n', &mut bytes)?;
    let request = crate::cli::Sensitive(serde_json::from_slice(&bytes)?);
    let value = request.0["value"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let seconds = request.0["seconds"]
        .as_u64()
        .filter(|n| (5..=3600).contains(n))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut clipboard = Clipboard::copy(value)?;
    io::stdout().write_all(b"{\"ok\":true}\n")?;
    io::stdout().flush()?;
    let (stop, cancel) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = reader.read(&mut [0]);
        let _ = stop.send(());
    });
    let _ = cancel.recv_timeout(Duration::from_secs(seconds));
    clipboard.clear_owned();
    Ok(())
}

#[cfg(windows)]
struct Clipboard {
    marker_format: u32,
    marker: [u8; 16],
}
#[cfg(windows)]
impl Clipboard {
    fn copy(value: &str) -> io::Result<Self> {
        use clipboard_win::{options::NoClear, raw};
        let marker_format = clipboard_win::register_format("Keepy Clipboard Lease")
            .ok_or(io::ErrorKind::PermissionDenied)?
            .get();
        let marker = uuid::Uuid::new_v4().into_bytes();
        let _lock = clipboard_win::Clipboard::new_attempts(20).map_err(io::Error::other)?;
        clipboard_win::empty().map_err(io::Error::other)?;
        // Publish the lease marker and text under the same clipboard lock.
        // Windows can change the sequence number when adding synthesized formats.
        raw::set_without_clear(marker_format, &marker).map_err(io::Error::other)?;
        if let Err(error) = raw::set_string_with(value, NoClear) {
            let _ = clipboard_win::empty();
            return Err(io::Error::other(error));
        }
        Ok(Self {
            marker_format,
            marker,
        })
    }
    fn clear_owned(&mut self) {
        let mut marker = [0; 16];
        if let Ok(_lock) = clipboard_win::Clipboard::new_attempts(20)
            && clipboard_win::raw::get(self.marker_format, &mut marker)
                .is_ok_and(|bytes| bytes == marker.len() && marker == self.marker)
        {
            let _ = clipboard_win::empty();
        }
    }
}

#[cfg(target_os = "linux")]
enum Clipboard {
    X11 {
        _clipboard: arboard::Clipboard,
        connection: Box<x11rb::rust_connection::RustConnection>,
        atom: u32,
        owner: u32,
    },
    Wayland {
        marker: String,
    },
}
#[cfg(target_os = "linux")]
impl Clipboard {
    fn copy(value: &str) -> io::Result<Self> {
        use x11rb::protocol::xproto::ConnectionExt;
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return Self::wayland(value);
        }
        let mut clipboard = arboard::Clipboard::new().map_err(io::Error::other)?;
        clipboard.set_text(value).map_err(io::Error::other)?;
        let (connection, _) = x11rb::connect(None).map_err(io::Error::other)?;
        let atom = connection
            .intern_atom(false, b"CLIPBOARD")
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?
            .atom;
        let owner = connection
            .get_selection_owner(atom)
            .map_err(io::Error::other)?
            .reply()
            .map_err(io::Error::other)?
            .owner;
        Ok(Self::X11 {
            _clipboard: clipboard,
            connection: Box::new(connection),
            atom,
            owner,
        })
    }
    fn wayland(value: &str) -> io::Result<Self> {
        use wl_clipboard_rs::copy::{MimeSource, MimeType, Options, Source};
        let marker = format!("application/x-keepy-{}", uuid::Uuid::new_v4());
        let mut options = Options::new();
        options.sensitive(true);
        options
            .copy_multi(vec![
                MimeSource {
                    source: Source::Bytes(value.as_bytes().to_vec().into_boxed_slice()),
                    mime_type: MimeType::Text,
                },
                MimeSource {
                    source: Source::Bytes(Box::new([1])),
                    mime_type: MimeType::Specific(marker.clone()),
                },
            ])
            .map_err(io::Error::other)?;
        Ok(Self::Wayland { marker })
    }
    fn clear_owned(&mut self) {
        use x11rb::{connection::Connection, protocol::xproto::ConnectionExt};
        match self {
            Self::X11 {
                connection,
                atom,
                owner,
                ..
            } => {
                // Grab/check/clear are one server transaction: another user's copy cannot race it.
                if connection
                    .grab_server()
                    .ok()
                    .and_then(|cookie| cookie.check().ok())
                    .is_none()
                {
                    return;
                }
                if connection
                    .get_selection_owner(*atom)
                    .ok()
                    .and_then(|cookie| cookie.reply().ok())
                    .is_some_and(|reply| reply.owner == *owner)
                {
                    let _ = connection.set_selection_owner(x11rb::NONE, *atom, x11rb::CURRENT_TIME);
                }
                let _ = connection.ungrab_server();
                let _ = connection.flush();
            }
            Self::Wayland { marker } => {
                use wl_clipboard_rs::{copy, paste};
                if paste::get_mime_types(paste::ClipboardType::Regular, paste::Seat::Unspecified)
                    .is_ok_and(|types| types.contains(marker.as_str()))
                {
                    let _ = copy::clear(copy::ClipboardType::Regular, copy::Seat::All);
                }
            }
        }
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        self.clear_owned();
    }
}
