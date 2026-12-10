//! Owner-only local transport. Each connection owns an independent `AppState`.
use crate::{
    app::AppState,
    diagnostics::{self, ServiceEvent},
    protocol,
    storage::{AppStorage, StorageError},
};
use interprocess::{
    ConnectWaitMode,
    local_socket::tokio::{Listener, Stream, prelude::*},
    os::windows::named_pipe::{pipe_mode::Bytes, tokio::DuplexPipeStream},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::{Builder, Runtime},
    time::timeout,
};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 72 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECTION_POLL: Duration = Duration::from_millis(25);

fn storage() -> Result<AppStorage, StorageError> {
    std::env::var_os("KEEPY_DATA_DIR").map_or_else(AppStorage::discover, |root| {
        AppStorage::new(PathBuf::from(&root), root)
    })
}
fn endpoint(storage: &AppStorage) -> io::Result<String> {
    let root = fs::canonicalize(storage.root())?;
    let scope = format!("{}:{}", crate::platform::user_sid()?, root.display());
    let id = super::endpoint_id(scope.as_bytes());
    Ok(format!("keepy-broker-{id}"))
}
fn check_peer(stream: &Stream) -> io::Result<()> {
    let pid = stream
        .peer_creds()?
        .pid()
        .ok_or(io::ErrorKind::PermissionDenied)?;
    if !crate::platform::same_user_process(pid)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(crate) struct Remote {
    reader: BufReader<TimedStream>,
    sequence: u64,
}
impl Remote {
    pub fn connect() -> io::Result<Self> {
        let storage = storage().map_err(io::Error::other)?;
        let path = endpoint(&storage)?;
        let runtime = pipe_runtime()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut spawned = false;
        loop {
            let should_start = match pipe_connect(&path, &runtime) {
                Ok(stream) => {
                    check_peer(&stream)?;
                    let stream = TimedStream::new(stream, runtime, REQUEST_TIMEOUT);
                    return Ok(Self {
                        reader: BufReader::new(stream),
                        sequence: 0,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => false,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    true
                }
                Err(e) => return Err(e),
            };
            if should_start && !spawned {
                Command::new(std::env::current_exe()?)
                    .arg("--keepy-broker")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
                spawned = true;
            }
            if Instant::now() >= deadline {
                return Err(connection_timeout());
            }
            thread::sleep(CONNECTION_POLL);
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
fn connection_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "Keepy service could not start; check storage permissions or an older Keepy instance.",
    )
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
    let path = endpoint(&storage)?;
    let runtime = pipe_runtime()?;
    let listener = pipe_listener(&path, &runtime)?;
    let gate = Arc::new(Mutex::new(()));
    let access = Arc::new(crate::access::AccessHub::default());
    access.spawn_retained_monitor(gate.clone());
    let active = Arc::new(AtomicUsize::new(0));
    let mut idle = Instant::now();
    loop {
        match runtime.block_on(async { timeout(CONNECTION_POLL, listener.accept()).await }) {
            Ok(Ok(stream)) => {
                if active.load(Ordering::SeqCst) >= 64 {
                    continue;
                }
                if let Err(error) = check_peer(&stream) {
                    diagnostics::report(ServiceEvent::ProtocolIo, error.raw_os_error());
                    continue;
                }
                // Idle connections have a bounded lifetime, independent of GUI polling.
                let stream = TimedStream::new(stream, runtime.clone(), Duration::from_secs(86_400));
                active.fetch_add(1, Ordering::SeqCst);
                let active = active.clone();
                let gate = gate.clone();
                let access = access.clone();
                let storage = storage.clone();
                thread::spawn(move || {
                    let result = (|| -> io::Result<()> {
                        let input = BufReader::new(stream.clone());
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
            Err(_) => {
                if active.load(Ordering::SeqCst) > 0 || access.retained() {
                    idle = Instant::now();
                }
                if idle.elapsed() > Duration::from_secs(3) {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
        }
    }
    Ok(())
}

fn pipe_runtime() -> io::Result<Arc<Runtime>> {
    Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map(Arc::new)
}
fn pipe_listener(path: &str, runtime: &Runtime) -> io::Result<Listener> {
    let _runtime = runtime.enter();
    crate::platform::pipe_options(path)?.create_tokio()
}
fn pipe_connect(name: &str, runtime: &Runtime) -> io::Result<Stream> {
    // Let the caller enforce the startup deadline. An unbounded named-pipe
    // wait can outlive a Tokio timeout because it runs on a blocking worker.
    let path = format!(r"\\.\pipe\{name}");
    let stream = runtime.block_on(DuplexPipeStream::<Bytes>::connect_by_path_with_wait_mode(
        path,
        ConnectWaitMode::Timeout(Duration::ZERO),
    ))?;
    Ok(Stream::NamedPipe(stream.into()))
}

// Overlapped I/O distinguishes an idle Windows pipe from a closed one.
#[derive(Clone)]
struct TimedStream {
    stream: Arc<Stream>,
    runtime: Arc<Runtime>,
    read_timeout: Duration,
}
impl TimedStream {
    fn new(stream: Stream, runtime: Arc<Runtime>, read_timeout: Duration) -> Self {
        Self {
            stream: Arc::new(stream),
            runtime,
            read_timeout,
        }
    }
}
impl Read for TimedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut stream = self.stream.as_ref();
        self.runtime
            .block_on(async { timeout(self.read_timeout, stream.read(buffer)).await })
            .map_err(|_| io::ErrorKind::TimedOut)?
    }
}
impl Write for TimedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut stream = self.stream.as_ref();
        self.runtime
            .block_on(async { timeout(REQUEST_TIMEOUT, stream.write(buffer)).await })
            .map_err(|_| io::ErrorKind::TimedOut)?
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_pipe_waits_for_data_and_reports_disconnect() {
        let name = format!("keepy-pipe-test-{}", uuid::Uuid::new_v4());
        let runtime = pipe_runtime().unwrap();
        let listener = pipe_listener(&name, &runtime).unwrap();
        let client = pipe_connect(&name, &runtime).unwrap();
        assert_eq!(
            pipe_connect(&name, &runtime).unwrap_err().kind(),
            io::ErrorKind::TimedOut,
        );
        let server = runtime
            .block_on(async { timeout(Duration::from_secs(3), listener.accept()).await })
            .unwrap()
            .unwrap();
        let mut client = TimedStream::new(client, runtime.clone(), Duration::from_millis(50));
        let mut server = TimedStream::new(server, runtime, REQUEST_TIMEOUT);

        assert_eq!(client.read(&mut []).unwrap(), 0);
        let mut frame = [0; 6];
        assert_eq!(
            client.read(&mut frame).unwrap_err().kind(),
            io::ErrorKind::TimedOut,
        );

        client.read_timeout = REQUEST_TIMEOUT;
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            server.write_all(b"reply\n").unwrap();
        });
        client.read_exact(&mut frame).unwrap();
        assert_eq!(&frame, b"reply\n");
        sender.join().unwrap();
        client.read_timeout = Duration::from_secs(1);
        assert_eq!(client.read(&mut frame).unwrap(), 0);
    }
}
