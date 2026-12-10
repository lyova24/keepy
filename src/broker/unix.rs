//! Owner-only local transport. Each connection owns an independent `AppState`.
use crate::{
    app::AppState,
    diagnostics::{self, ServiceEvent},
    protocol,
    storage::{AppStorage, StorageError},
};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::{
    fs::{self},
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 72 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

fn storage() -> Result<AppStorage, StorageError> {
    std::env::var_os("KEEPY_DATA_DIR").map_or_else(AppStorage::discover, |root| {
        AppStorage::new(PathBuf::from(&root), root)
    })
}
// Tokio exposes macOS getpeereid through a safe API; no unsafe application code.
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let _entered = runtime.enter();
    stream.set_nonblocking(true)?;
    let result = (|| {
        let socket = tokio::net::UnixStream::from_std(stream.try_clone()?)?;
        Ok(socket.peer_cred()?.uid())
    })();
    stream.set_nonblocking(false)?;
    result
}
fn endpoint(storage: &AppStorage) -> io::Result<(PathBuf, u32)> {
    let uid = peer_uid(&UnixStream::pair()?.0)?;
    let dir = PathBuf::from(format!("/tmp/keepy-broker-{uid}"));
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let root = fs::canonicalize(storage.root())?;
    let hash = Sha1::digest(root.as_os_str().as_encoded_bytes());
    Ok((dir.join(format!("{hash:x}.sock")), uid))
}

pub(crate) struct Remote {
    reader: BufReader<UnixStream>,
    sequence: u64,
}
impl Remote {
    pub fn connect() -> io::Result<Self> {
        let storage = storage().map_err(io::Error::other)?;
        let (path, uid) = endpoint(&storage)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut spawned = false;
        loop {
            match UnixStream::connect(&path) {
                Ok(stream) => {
                    if peer_uid(&stream)? != uid {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
                    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
                    return Ok(Self {
                        reader: BufReader::new(stream),
                        sequence: 0,
                    });
                }
                Err(e)
                    if [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused]
                        .contains(&e.kind()) => {}
                Err(e) => return Err(e),
            }
            if !spawned {
                // Other clients still need the broker when an agent stops its process group.
                Command::new(std::env::current_exe()?)
                    .arg("--keepy-broker")
                    .process_group(0)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
                spawned = true;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Keepy service could not start; check storage permissions or an older Keepy instance.",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
    pub fn request(&mut self, command: &str, params: &Value) -> io::Result<Result<Value, String>> {
        self.sequence += 1;
        let mut request = crate::cli::Sensitive(params.clone());
        let object = request
            .0
            .as_object_mut()
            .ok_or(io::ErrorKind::InvalidInput)?;
        object.insert("id".into(), json!(self.sequence));
        object.insert("command".into(), json!(command));
        let bytes = Zeroizing::new(serde_json::to_vec(&request.0)?);
        if bytes.len() > MAX_FRAME {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.reader.get_mut().write_all(&bytes)?;
        self.reader.get_mut().write_all(b"\n")?;
        let line = read_frame(&mut self.reader)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        let mut sensitive = crate::cli::Sensitive(serde_json::from_slice(&line)?);
        let value = &mut sensitive.0;
        if value["id"] != self.sequence {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Ok(Err(error.to_owned()));
        }
        Ok(Ok(value
            .get_mut("result")
            .ok_or(io::ErrorKind::InvalidData)?
            .take()))
    }
}
fn read_frame(input: &mut impl BufRead) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let count = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        if bytes.len() + count > MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.extend_from_slice(&chunk[..count]);
        input.consume(count);
        if bytes.ends_with(b"\n") {
            break;
        }
    }
    Ok((!bytes.is_empty()).then_some(bytes))
}
pub(crate) fn proxy(input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut remote = match Remote::connect() {
        Ok(remote) => remote,
        Err(error) => {
            diagnostics::report_connect_error(&error);
            return protocol::serve_failure(
                input,
                output,
                "The shared Keepy service could not start or connect. Check storage permissions and quit any older Keepy version, then retry.",
                None,
            );
        }
    };
    let mut input = input;
    while let Some(frame) = read_frame(&mut input)? {
        remote.reader.get_mut().write_all(&frame)?;
        if !frame.ends_with(b"\n") {
            remote.reader.get_mut().write_all(b"\n")?;
        }
        let response = read_frame(&mut remote.reader)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        output.write_all(&response)?;
        output.flush()?;
    }
    Ok(())
}

pub(crate) fn run_server() -> io::Result<()> {
    let storage = storage()
        .map_err(|error| diagnostics::startup_error(ServiceEvent::StartupStorage, error))?;
    // The lock is acquired before removing a stale endpoint or accepting writers.
    let _owner = storage
        .lock_instance()
        .map_err(|error| diagnostics::startup_error(ServiceEvent::StartupLock, error))?;
    let (path, uid) = endpoint(&storage)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let gate = Arc::new(Mutex::new(()));
    let access = Arc::new(crate::access::AccessHub::default());
    access.spawn_retained_monitor(gate.clone());
    let active = Arc::new(AtomicUsize::new(0));
    let mut idle = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if peer_uid(&stream)? != uid || active.load(Ordering::SeqCst) >= 64 {
                    continue;
                }
                // Idle connections have a bounded lifetime, independent of GUI polling.
                stream.set_read_timeout(Some(Duration::from_secs(86_400)))?;
                stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
                active.fetch_add(1, Ordering::SeqCst);
                let active = active.clone();
                let gate = gate.clone();
                let access = access.clone();
                let storage = storage.clone();
                thread::spawn(move || {
                    let result = (|| -> io::Result<()> {
                        let input = BufReader::new(stream.try_clone()?);
                        let config = match storage.load_config() {
                            Ok(config) => config,
                            Err(error) => {
                                return protocol::serve_startup_config_failure(
                                    input, stream, &error,
                                );
                            }
                        };
                        let state = Arc::new(AppState::new(storage, config).with_access(access));
                        state.spawn_idle_monitor(gate.clone());
                        let result = protocol::serve_shared(input, stream, &state, &gate);
                        state.lock();
                        result
                    })();
                    if let Err(error) = result {
                        diagnostics::report(ServiceEvent::ProtocolIo, error.raw_os_error());
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                });
                idle = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if active.load(Ordering::SeqCst) > 0 || access.retained() {
                    idle = Instant::now();
                }
                if idle.elapsed() > Duration::from_secs(3) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    }
    fs::remove_file(path)?;
    Ok(())
}
