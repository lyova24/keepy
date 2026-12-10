use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::Duration,
};

use rsa::{
    pkcs1v15::SigningKey,
    sha2::{Sha256, Sha512},
};
use sha1::Sha1;
use signature::{SignatureEncoding, Signer};
use ssh_agent_lib::{
    agent::{Session, listen},
    error::AgentError,
    proto::{Identity, SignRequest},
};
use ssh_key::{Algorithm, PrivateKey, Signature, private::KeypairData, public::PublicKey};
#[cfg(unix)]
use std::ffi::OsStr;
use thiserror::Error;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::{runtime::Builder, sync::watch, time::sleep};
use uuid::Uuid;

const AGENT_LIFETIME: Duration = Duration::from_secs(5 * 60);
const SSH_HELPER_ARGUMENT: &str = "--keepy-ssh-session";
const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Debug, Error)]
pub enum SshSessionError {
    #[error("cannot prepare the private SSH agent runtime directory")]
    RuntimeDirectory,
    #[error("cannot start the private SSH agent")]
    AgentStart,
    #[error("Terminal.app is unavailable")]
    TerminalUnavailable,
    #[error("the system terminal could not be launched")]
    TerminalLaunch,
}

#[derive(Clone)]
struct SingleKeyAgent {
    private_key: Arc<PrivateKey>,
    public_key: PublicKey,
    comment: String,
}

#[ssh_agent_lib::async_trait]
impl Session for SingleKeyAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Ok(vec![Identity {
            credential: self.public_key.key_data().clone().into(),
            comment: self.comment.clone(),
        }])
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let requested: PublicKey = request.credential.key_data().clone().into();
        if requested.key_data() != self.public_key.key_data() {
            return Err(AgentError::Failure);
        }
        match self.private_key.key_data() {
            KeypairData::Rsa(key) => sign_rsa(key, &request),
            _ => self
                .private_key
                .try_sign(&request.data)
                .map_err(AgentError::other),
        }
    }
}

fn sign_rsa(
    key: &ssh_key::private::RsaKeypair,
    request: &SignRequest,
) -> Result<Signature, AgentError> {
    let private_key = rsa::PrivateKey::try_from(key).map_err(AgentError::other)?;
    // RSA's getrandom feature blinds signing with the operating system CSPRNG.
    let (algorithm, signature) = if request.flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        (
            "rsa-sha2-512",
            SigningKey::<Sha512>::new(private_key).try_sign(&request.data),
        )
    } else if request.flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        (
            "rsa-sha2-256",
            SigningKey::<Sha256>::new(private_key).try_sign(&request.data),
        )
    } else {
        (
            "ssh-rsa",
            SigningKey::<Sha1>::new(private_key).try_sign(&request.data),
        )
    };
    let bytes = signature.map_err(AgentError::other)?.to_bytes().to_vec();
    Signature::new(Algorithm::new(algorithm).map_err(AgentError::other)?, bytes)
        .map_err(AgentError::other)
}

pub struct EphemeralAgent {
    socket_path: PathBuf,
    identity_path: PathBuf,
    cancel: watch::Sender<bool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl EphemeralAgent {
    pub fn start(private_key: PrivateKey, comment: String) -> Result<Self, SshSessionError> {
        #[cfg(target_os = "linux")]
        let runtime_root = linux_agent_root()?;
        #[cfg(not(target_os = "linux"))]
        let runtime_root = &env::temp_dir();
        Self::start_in(runtime_root, private_key, comment, AGENT_LIFETIME)
    }

    #[cfg(test)]
    pub(crate) fn start_for_test(
        runtime_root: &Path,
        private_key: PrivateKey,
    ) -> Result<Self, SshSessionError> {
        Self::start_in(
            runtime_root,
            private_key,
            "test key".to_owned(),
            Duration::from_secs(30),
        )
    }

    fn start_in(
        runtime_root: &Path,
        private_key: PrivateKey,
        comment: String,
        lifetime: Duration,
    ) -> Result<Self, SshSessionError> {
        let public_identity = private_key
            .public_key()
            .to_openssh()
            .map_err(|_| SshSessionError::AgentStart)?;
        let session_id = Uuid::new_v4();
        let session_dir = create_session_directory(runtime_root, session_id)?;
        #[cfg(unix)]
        let socket_path = session_dir.join("agent.sock");
        #[cfg(windows)]
        let socket_path = PathBuf::from(format!(r"\\.\pipe\keepy-ssh-{session_id}"));
        let identity_path = session_dir.join("identity.pub");
        let mut identity = crate::platform::private_options()
            .write(true)
            .create_new(true)
            .open(&identity_path)
            .map_err(|_| SshSessionError::AgentStart)?;
        identity
            .write_all(public_identity.as_bytes())
            .map_err(|_| SshSessionError::AgentStart)?;
        drop(identity);

        let public_key = private_key.public_key().clone();
        let agent = SingleKeyAgent {
            private_key: Arc::new(private_key),
            public_key,
            comment,
        };
        let (cancel, mut cancelled) = watch::channel(false);
        let cleanup_socket = socket_path.clone();
        let cleanup_identity = identity_path.clone();
        let cleanup_dir = session_dir.clone();
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let Ok(agent_thread) = thread::Builder::new()
            .name("keepy-ssh-agent".to_owned())
            .spawn(move || {
                if let Ok(runtime) = Builder::new_current_thread().enable_all().build() {
                    runtime.block_on(async {
                        if let Ok(listener) = bind_agent(&cleanup_socket) {
                            let _ = ready.send(true);
                            tokio::select! {
                                _ = listen(listener, agent) => {}
                                _ = cancelled.changed() => {}
                                () = sleep(lifetime) => {}
                            }
                        } else {
                            let _ = ready.send(false);
                        }
                    });
                }
                cleanup_session(&cleanup_socket, &cleanup_identity, &cleanup_dir);
            })
        else {
            cleanup_session(&socket_path, &identity_path, &session_dir);
            return Err(SshSessionError::AgentStart);
        };

        if !started
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or(false)
        {
            let _ = cancel.send(true);
            let _ = agent_thread.join();
            return Err(SshSessionError::AgentStart);
        }
        Ok(Self {
            socket_path,
            identity_path,
            cancel,
            thread: Some(agent_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn identity_path(&self) -> &Path {
        &self.identity_path
    }

    pub fn cancellation_sender(&self) -> watch::Sender<bool> {
        self.cancel.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        let _ = self.cancel.send(true);
        if let Some(agent_thread) = self.thread.take() {
            let _ = agent_thread.join();
        }
    }
}

#[cfg(unix)]
fn bind_agent(path: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
#[cfg(windows)]
#[derive(Debug)]
struct WindowsAgentListener(interprocess::local_socket::tokio::Listener);
#[cfg(windows)]
#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::ListeningSocket for WindowsAgentListener {
    type Stream = interprocess::local_socket::tokio::Stream;
    async fn accept(&mut self) -> io::Result<Self::Stream> {
        use interprocess::local_socket::tokio::prelude::*;
        self.0.accept().await
    }
}
#[cfg(windows)]
impl ssh_agent_lib::agent::Agent<WindowsAgentListener> for SingleKeyAgent {
    fn new_session(&mut self, _socket: &interprocess::local_socket::tokio::Stream) -> impl Session {
        self.clone()
    }
}
#[cfg(windows)]
fn bind_agent(path: &Path) -> io::Result<WindowsAgentListener> {
    let name = path
        .to_str()
        .ok_or(io::ErrorKind::InvalidInput)?
        .trim_start_matches(r"\\.\pipe\");
    Ok(WindowsAgentListener(
        crate::platform::pipe_options(name)?.create_tokio()?,
    ))
}

#[cfg(target_os = "linux")]
fn linux_agent_root() -> Result<&'static Path, SshSessionError> {
    use std::os::unix::fs::MetadataExt;
    // Keepy already requires /tmp for its broker. A custom TMPDIR can be a
    // non-sticky shared parent or contain characters OpenSSH expands in -o values.
    let root = Path::new("/tmp");
    let metadata = fs::symlink_metadata(root).map_err(|_| SshSessionError::RuntimeDirectory)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o1000 == 0 {
        return Err(SshSessionError::RuntimeDirectory);
    }
    Ok(root)
}

fn create_session_directory(
    runtime_root: &Path,
    session_id: Uuid,
) -> Result<PathBuf, SshSessionError> {
    // Linux users can share /tmp. Claim only this session's own directory.
    #[cfg(target_os = "linux")]
    let session_dir = runtime_root.join(format!("keepy-{session_id}"));
    #[cfg(not(target_os = "linux"))]
    let session_dir = {
        let root = runtime_root.join("Keepy");
        crate::platform::private_dir(&root).map_err(|_| SshSessionError::RuntimeDirectory)?;
        root.join(format!("connection-{session_id}"))
    };
    // Respect the smallest supported sockaddr_un, including its trailing NUL.
    // TMPDIR can already consume most of that budget. Keep the fallback short
    // and private from creation onward.
    #[cfg(unix)]
    let session_dir = if session_dir
        .join("agent.sock")
        .as_os_str()
        .as_encoded_bytes()
        .len()
        >= 104
    {
        Path::new("/tmp").join(format!("keepy-{session_id}"))
    } else {
        session_dir
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::DirBuilderExt;
        let parent = session_dir
            .parent()
            .ok_or(SshSessionError::RuntimeDirectory)?;
        let mut builder = fs::DirBuilder::new();
        builder
            .mode(0o700)
            .recursive(true)
            .create(parent)
            .map_err(|_| SshSessionError::RuntimeDirectory)?;
        builder
            .recursive(false)
            .create(&session_dir)
            .map_err(|_| SshSessionError::RuntimeDirectory)?;
    }
    #[cfg(not(target_os = "linux"))]
    crate::platform::private_dir(&session_dir).map_err(|_| SshSessionError::RuntimeDirectory)?;
    Ok(session_dir)
}

fn cleanup_session(socket_path: &Path, identity_path: &Path, session_dir: &Path) {
    let _ = fs::remove_file(socket_path);
    let _ = fs::remove_file(identity_path);
    let _ = fs::remove_file(session_dir.join("ssh-session.command"));
    let _ = fs::remove_file(session_dir.join("finished"));
    let _ = fs::remove_dir(session_dir);
}

impl Drop for EphemeralAgent {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[derive(Debug, Clone)]
pub struct TerminalLauncher {
    program: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
struct CommandSpec {
    program: PathBuf,
    args: Vec<OsString>,
}

impl TerminalLauncher {
    pub fn detect() -> Result<Self, SshSessionError> {
        if cfg!(target_os = "macos") && executable(Path::new("/usr/bin/open")) {
            Ok(Self {
                program: PathBuf::from("/usr/bin/open"),
            })
        } else {
            Err(SshSessionError::TerminalUnavailable)
        }
    }

    pub fn launch_ssh(
        &self,
        socket_path: &Path,
        identity_path: &Path,
        user: &str,
        address: &str,
        port: Option<u16>,
    ) -> Result<Child, SshSessionError> {
        let executable = env::current_exe().map_err(|_| SshSessionError::TerminalLaunch)?;
        let helper_args = helper_arguments(socket_path, identity_path, user, address, port);
        let spec = self.command_spec(&executable, &helper_args)?;
        spawn_command(spec)
    }

    fn command_spec(
        &self,
        executable: &Path,
        arguments: &[OsString],
    ) -> Result<CommandSpec, SshSessionError> {
        #[cfg(unix)]
        {
            mac_terminal_command(&self.program, executable, arguments)
        }
        #[cfg(windows)]
        {
            let _ = (&self.program, executable, arguments);
            Err(SshSessionError::TerminalUnavailable)
        }
    }
}

#[cfg(unix)]
fn mac_terminal_command(
    program: &Path,
    executable: &Path,
    arguments: &[OsString],
) -> Result<CommandSpec, SshSessionError> {
    use std::os::unix::fs::PermissionsExt;
    let session_dir = arguments
        .get(1)
        .map(PathBuf::from)
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(env::temp_dir);
    let script = session_dir.join("ssh-session.command");
    let mut command = String::from("#!/bin/sh\nscript=$0\nrm -f -- \"$script\"\nexec ");
    command.push_str(&shell_quote(executable.as_os_str()));
    for argument in arguments {
        command.push(' ');
        command.push_str(&shell_quote(argument));
    }
    command.push('\n');
    fs::write(&script, command).map_err(|_| SshSessionError::TerminalLaunch)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
        .map_err(|_| SshSessionError::TerminalLaunch)?;
    Ok(CommandSpec {
        program: program.to_path_buf(),
        args: vec![
            OsString::from("-W"),
            OsString::from("-n"),
            OsString::from("-a"),
            OsString::from("Terminal"),
            script.into_os_string(),
        ],
    })
}

#[cfg(unix)]
fn shell_quote(value: &OsStr) -> String {
    let value = value.to_string_lossy();
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn spawn_command(spec: CommandSpec) -> Result<Child, SshSessionError> {
    Command::new(spec.program)
        .args(spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| SshSessionError::TerminalLaunch)
}

fn executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|metadata| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(windows)]
        {
            metadata.is_file()
        }
    })
}

pub(crate) fn ssh_arguments(
    socket_path: &Path,
    identity_path: &Path,
    user: &str,
    address: &str,
    port: Option<u16>,
) -> Vec<OsString> {
    let agent_path = socket_path.to_string_lossy();
    // OpenSSH reparses -o values. Win32 accepts this spelling without
    // interpreting the two leading backslashes as a single escape.
    #[cfg(windows)]
    let agent_path = agent_path.replace('\\', "/");
    let mut arguments = vec![
        OsString::from("-o"),
        OsString::from(format!("IdentityAgent={agent_path}")),
        OsString::from("-i"),
        identity_path.as_os_str().to_owned(),
        OsString::from("-o"),
        OsString::from("IdentitiesOnly=yes"),
        OsString::from("-o"),
        OsString::from("ForwardAgent=no"),
        OsString::from("-o"),
        OsString::from("AddKeysToAgent=no"),
    ];
    if let Some(port) = port {
        arguments.push(OsString::from("-p"));
        arguments.push(OsString::from(port.to_string()));
    }
    arguments.push(OsString::from("--"));
    arguments.push(OsString::from(format!("{user}@{address}")));
    arguments
}

fn helper_arguments(
    socket_path: &Path,
    identity_path: &Path,
    user: &str,
    address: &str,
    port: Option<u16>,
) -> Vec<OsString> {
    vec![
        OsString::from(SSH_HELPER_ARGUMENT),
        socket_path.as_os_str().to_owned(),
        identity_path.as_os_str().to_owned(),
        OsString::from(user),
        OsString::from(address),
        OsString::from(port.map_or_else(String::new, |value| value.to_string())),
    ]
}

struct HelperRequest {
    socket_path: PathBuf,
    identity_path: PathBuf,
    user: String,
    address: String,
    port: Option<u16>,
}

fn parse_helper_request(mut arguments: impl Iterator<Item = OsString>) -> Option<HelperRequest> {
    arguments.next()?;
    if arguments.next()?.to_str()? != SSH_HELPER_ARGUMENT {
        return None;
    }
    let socket_path = PathBuf::from(arguments.next()?);
    let identity_path = PathBuf::from(arguments.next()?);
    let user = arguments.next()?.into_string().ok()?;
    let address = arguments.next()?.into_string().ok()?;
    let port_value = arguments.next()?.into_string().ok()?;
    let port = if port_value.is_empty() {
        None
    } else {
        Some(port_value.parse::<u16>().ok().filter(|port| *port != 0)?)
    };
    if arguments.next().is_some()
        || socket_path.as_os_str().is_empty()
        || identity_path.as_os_str().is_empty()
        || user.is_empty()
        || address.is_empty()
        || user.chars().any(char::is_control)
        || address.chars().any(char::is_control)
    {
        return None;
    }
    Some(HelperRequest {
        socket_path,
        identity_path,
        user,
        address,
        port,
    })
}

struct HelperCompletion(PathBuf);
impl Drop for HelperCompletion {
    fn drop(&mut self) {
        if let Some(parent) = self.0.parent() {
            let _ = crate::platform::private_options()
                .write(true)
                .create_new(true)
                .open(parent.join("finished"));
        }
    }
}

pub fn run_terminal_helper_if_requested() -> Option<i32> {
    let request = parse_helper_request(env::args_os())?;
    let completion = HelperCompletion(request.socket_path.clone());
    let ssh = crate::platform::ssh_program();
    if !executable(&ssh) {
        eprintln!("Keepy: the system ssh executable was not found.");
        pause_after_failure();
        return Some(127);
    }
    let status = Command::new(ssh)
        .args(ssh_arguments(
            &request.socket_path,
            &request.identity_path,
            &request.user,
            &request.address,
            request.port,
        ))
        .status();
    drop(completion);
    match status {
        Ok(status) if status.success() => Some(0),
        Ok(status) => {
            eprintln!("\nssh exited with {status}.");
            pause_after_failure();
            Some(status.code().unwrap_or(1))
        }
        Err(error) => {
            eprintln!("Keepy: could not start ssh: {error}");
            pause_after_failure();
            Some(127)
        }
    }
}

fn pause_after_failure() {
    eprint!("Press Enter to close this window...");
    let _ = io::stderr().flush();
    let mut input = String::new();
    let _ = io::stdin().read_line(&mut input);
}

pub fn monitor_terminal(
    mut child: Child,
    cancel: watch::Sender<bool>,
    socket_path: PathBuf,
    on_exit: impl FnOnce() + Send + 'static,
) {
    thread::spawn(move || {
        let finished = socket_path.with_file_name("finished");
        loop {
            if child.try_wait().is_ok_and(|status| status.is_some()) {
                break;
            }
            if finished.exists() || !socket_path.exists() || *cancel.borrow() {
                // Stop only the open -W proxy; Terminal and its error output stay visible.
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = cancel.send(true);
        on_exit();
    });
}

#[cfg(all(test, windows))]
mod windows_tests {
    use getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;

    use super::*;

    #[test]
    #[ignore = "requires the Windows OpenSSH Client optional feature"]
    fn windows_openssh_uses_ephemeral_agent_and_public_identity() {
        let directory = tempfile::Builder::new()
            .prefix("keepy ssh ")
            .tempdir()
            .unwrap();
        let config = directory.path().join("empty config");
        fs::write(&config, []).unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let public_key = key.public_key().clone();
        let agent = EphemeralAgent::start_for_test(directory.path(), key).unwrap();
        let identity_path = agent.identity_path().to_owned();
        let ssh = crate::platform::ssh_program();
        let resolved = Command::new(&ssh)
            .args(["-G", "-F"])
            .arg(config)
            .args(ssh_arguments(
                agent.socket_path(),
                &identity_path,
                "keepy-test",
                "127.0.0.1",
                None,
            ))
            .stdin(Stdio::null())
            .output()
            .expect("Windows OpenSSH ssh.exe must be installed");
        assert!(
            resolved.status.success(),
            "ssh -G failed: {}",
            String::from_utf8_lossy(&resolved.stderr)
        );
        let resolved = String::from_utf8(resolved.stdout).unwrap();
        let agent_path = resolved
            .lines()
            .find_map(|line| line.strip_prefix("identityagent "))
            .expect("ssh must retain the private agent option");
        assert_eq!(
            agent_path,
            agent.socket_path().to_string_lossy().replace('\\', "/")
        );
        let resolved_identity = resolved
            .lines()
            .find_map(|line| line.strip_prefix("identityfile "))
            .expect("ssh must retain the public identity file with spaces");
        assert_eq!(Path::new(resolved_identity), identity_path);

        let ssh_add = ssh.with_file_name("ssh-add.exe");
        let listed = Command::new(&ssh_add)
            .arg("-L")
            .env("SSH_AUTH_SOCK", agent_path)
            .stdin(Stdio::null())
            .output()
            .expect("Windows OpenSSH ssh-add.exe must be installed");
        assert!(
            listed.status.success(),
            "ssh-add could not connect to the private agent: {}",
            String::from_utf8_lossy(&listed.stderr)
        );
        let listed = String::from_utf8(listed.stdout).unwrap();
        assert_eq!(listed.lines().count(), 1);
        let listed_key = PublicKey::from_openssh(listed.trim()).unwrap();
        assert_eq!(listed_key.key_data(), public_key.key_data());

        agent.stop();
        assert!(!identity_path.exists());
        let stopped = Command::new(ssh_add)
            .arg("-L")
            .env("SSH_AUTH_SOCK", agent_path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            !stopped.status.success(),
            "the stopped private agent still responds"
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use getrandom::SysRng;
    use rsa::pkcs1v15::VerifyingKey;
    use signature::Verifier;
    use ssh_key::{Algorithm, EcdsaCurve, private::PrivateKey, rand_core::UnwrapErr};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn ephemeral_agent_does_not_depend_on_a_shared_keepy_directory() {
        let directory = tempdir().unwrap();
        let unrelated = directory.path().join("Keepy");
        fs::write(&unrelated, b"unrelated").unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let agent = EphemeralAgent::start_for_test(directory.path(), key).unwrap();
        let private = agent.socket_path().parent().unwrap().to_owned();
        assert_eq!(private.parent(), Some(directory.path()));
        assert_eq!(
            private.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        agent.stop();
        assert!(!private.exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
    }

    #[test]
    fn helper_completion_releases_agent_without_waiting_for_terminal_app_exit() {
        let directory = tempdir().unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let agent = EphemeralAgent::start_for_test(directory.path(), key).unwrap();
        let socket = agent.socket_path().to_owned();
        let proxy = Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        monitor_terminal(
            proxy,
            agent.cancellation_sender(),
            socket.clone(),
            move || {
                let _ = sent.send(());
            },
        );
        drop(HelperCompletion(socket.clone()));
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        agent.stop();
        assert!(!socket.exists());
        assert!(!socket.with_file_name("finished").exists());
    }

    #[test]
    fn terminal_script_quotes_paths_and_host_as_literal_arguments() {
        let directory = tempdir().unwrap();
        let args = helper_arguments(
            &directory.path().join("agent.sock"),
            &directory.path().join("identity.pub"),
            "deploy",
            "host;touch-pwned'",
            Some(2222),
        );
        let spec = mac_terminal_command(
            Path::new("/usr/bin/open"),
            Path::new("/Applications/Keepy.app/Contents/MacOS/keepy-core"),
            &args,
        )
        .unwrap();
        let script = fs::read_to_string(spec.args.last().unwrap()).unwrap();
        assert!(script.contains("'host;touch-pwned'\\''"));
        assert!(script.contains("exec '/Applications/Keepy.app/Contents/MacOS/keepy-core'"));
        let request =
            parse_helper_request(std::iter::once(OsString::from("core")).chain(args)).unwrap();
        let ssh_args = ssh_arguments(
            &request.socket_path,
            &request.identity_path,
            &request.user,
            &request.address,
            request.port,
        );
        assert_eq!(ssh_args.last().unwrap(), "deploy@host;touch-pwned'");
        assert!(ssh_args.contains(&OsString::from("ForwardAgent=no")));
        assert!(ssh_args.contains(&OsString::from("IdentitiesOnly=yes")));
    }

    #[test]
    fn single_key_agent_exposes_only_its_key_and_signs_requests() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let other = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
            for algorithm in [
                Algorithm::Ed25519,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
            ] {
                let mut private_key =
                    PrivateKey::random(&mut UnwrapErr(SysRng), algorithm.clone()).unwrap();
                private_key.set_comment("/home/example/.ssh/id_selected");
                let public_key = private_key.public_key().clone();
                let mut agent = SingleKeyAgent {
                    private_key: Arc::new(private_key),
                    public_key: public_key.clone(),
                    comment: "selected".to_owned(),
                };
                let identities = agent.request_identities().await.unwrap();
                assert_eq!(identities.len(), 1);
                assert_eq!(identities[0].comment, "selected");
                let data = b"ssh authentication request";
                let signature = agent
                    .sign(SignRequest {
                        credential: public_key.key_data().clone().into(),
                        data: data.to_vec(),
                        flags: 0,
                    })
                    .await
                    .unwrap();
                assert_eq!(signature.algorithm(), algorithm);
                Verifier::verify(&public_key, data, &signature).unwrap();
                assert!(matches!(
                    agent
                        .sign(SignRequest {
                            credential: other.public_key().key_data().clone().into(),
                            data: data.to_vec(),
                            flags: 0,
                        })
                        .await,
                    Err(AgentError::Failure)
                ));
            }
        });
    }

    #[test]
    fn rsa_agent_signatures_match_requested_hash_flags() {
        let key = ssh_key::private::RsaKeypair::random(&mut UnwrapErr(SysRng), 2048).unwrap();
        let public = rsa::PublicKey::try_from(key.public()).unwrap();
        let mut request = SignRequest {
            credential: PrivateKey::from(key.clone())
                .public_key()
                .key_data()
                .clone()
                .into(),
            data: b"ssh authentication request".to_vec(),
            flags: 0,
        };

        for (flags, name) in [
            (0, "ssh-rsa"),
            (SSH_AGENT_RSA_SHA2_256, "rsa-sha2-256"),
            (SSH_AGENT_RSA_SHA2_512, "rsa-sha2-512"),
            (
                SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
                "rsa-sha2-512",
            ),
        ] {
            request.flags = flags;
            let signature = sign_rsa(&key, &request).unwrap();
            assert_eq!(signature.algorithm(), Algorithm::new(name).unwrap());
            let signature = rsa::pkcs1v15::Signature::try_from(signature.as_bytes()).unwrap();
            match name {
                "rsa-sha2-512" => {
                    VerifyingKey::<Sha512>::new(public.clone()).verify(&request.data, &signature)
                }
                "rsa-sha2-256" => {
                    VerifyingKey::<Sha256>::new(public.clone()).verify(&request.data, &signature)
                }
                _ => VerifyingKey::<Sha1>::new(public.clone()).verify(&request.data, &signature),
            }
            .unwrap();
        }
    }

    #[test]
    fn ephemeral_agent_supports_long_runtime_paths() {
        let directory = tempdir().unwrap();
        let runtime_root = directory.path().join("a".repeat(120));
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let agent = EphemeralAgent::start_for_test(&runtime_root, key).unwrap();
        let socket = agent.socket_path().to_owned();
        let identity = agent.identity_path().to_owned();
        assert!(socket.as_os_str().as_encoded_bytes().len() < 104);
        assert_eq!(
            socket.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            socket
                .parent()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            identity.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(std::os::unix::net::UnixStream::connect(&socket).is_ok());
        agent.stop();
        assert!(!socket.exists());
        assert!(!identity.exists());
        assert!(!socket.parent().unwrap().exists());
    }

    #[test]
    fn ephemeral_agent_uses_owner_only_permissions_and_cleans_up() {
        let directory = tempdir().unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let agent = EphemeralAgent::start_in(
            directory.path(),
            key,
            "test".to_owned(),
            Duration::from_secs(30),
        )
        .unwrap();
        let socket = agent.socket_path().to_owned();
        let identity = agent.identity_path().to_owned();

        assert_eq!(
            socket.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            socket
                .parent()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            identity.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        agent.stop();

        assert!(!socket.exists());
        assert!(!identity.exists());
        assert!(!socket.parent().unwrap().exists());
    }

    #[test]
    fn missing_terminal_fails_without_a_shell_fallback() {
        assert!(matches!(
            spawn_command(CommandSpec {
                program: PathBuf::from("/definitely/missing/terminal"),
                args: Vec::new()
            }),
            Err(SshSessionError::TerminalLaunch)
        ));
    }
}
