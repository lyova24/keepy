//! Small OS boundary shared by both clients; no GUI process is required.
use std::{fs, io, path::Path};

pub(crate) fn private_options() -> fs::OpenOptions {
    #[cfg(unix)]
    let mut options = fs::OpenOptions::new();
    #[cfg(windows)]
    let options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // Install an exact protected ACL, including when an existing directory had explicit ACEs.
        let script = "$ErrorActionPreference='Stop'; $sid=[System.Security.Principal.SecurityIdentifier]::new($env:KEEPY_ACL_SID); $acl=[System.Security.AccessControl.DirectorySecurity]::new(); $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true,$false); $rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule); Set-Acl -LiteralPath $env:KEEPY_ACL_PATH -AclObject $acl";
        let status =
            std::process::Command::new(system_program("WindowsPowerShell/v1.0/powershell.exe"))
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("KEEPY_ACL_PATH", path)
                .env("KEEPY_ACL_SID", user_sid()?)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
        if !status.success() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
#[cfg(windows)]
pub(crate) fn system_program(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
        .join("System32")
        .join(name)
}
#[cfg(windows)]
pub(crate) fn user_sid() -> io::Result<String> {
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.clone());
    }
    let output = std::process::Command::new(system_program("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    let text = String::from_utf8(output.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
    let sid = text
        .split('"')
        .find(|s| {
            s.starts_with("S-1-")
                && s.chars()
                    .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
        })
        .ok_or(io::ErrorKind::PermissionDenied)?
        .to_owned();
    let _ = SID.set(sid.clone());
    Ok(sid)
}
#[cfg(windows)]
pub(crate) fn pipe_options(
    name: &str,
) -> io::Result<interprocess::local_socket::ListenerOptions<'_>> {
    use interprocess::{
        local_socket::{GenericNamespaced, ToNsName},
        os::windows::{local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor},
    };
    let sddl = format!("O:{}D:P(A;;GA;;;{})", user_sid()?, user_sid()?);
    let descriptor = SecurityDescriptor::deserialize(
        &widestring::U16CString::from_str(sddl).map_err(|_| io::ErrorKind::InvalidData)?,
    )?;
    Ok(interprocess::local_socket::ListenerOptions::new()
        .name(name.to_ns_name::<GenericNamespaced>()?)
        .security_descriptor(descriptor))
}
pub(crate) fn ssh_program() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        system_program("OpenSSH/ssh.exe")
    }
    #[cfg(unix)]
    {
        std::path::PathBuf::from("/usr/bin/ssh")
    }
}

#[cfg(windows)]
pub(crate) fn same_user_process(pid: u32) -> io::Result<bool> {
    let script = format!(
        "$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid).Sid"
    );
    let output =
        std::process::Command::new(system_program("WindowsPowerShell/v1.0/powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()?;
    Ok(output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == user_sid()?)
}

#[cfg(windows)]
pub(crate) fn check_private_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let script = "$ErrorActionPreference='Stop'; $acl=Get-Acl -LiteralPath $env:KEEPY_ACL_PATH; if($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $env:KEEPY_ACL_SID){exit 1}; foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -ne $env:KEEPY_ACL_SID){exit 1}}";
        let status =
            std::process::Command::new(system_program("WindowsPowerShell/v1.0/powershell.exe"))
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("KEEPY_ACL_PATH", path)
                .env("KEEPY_ACL_SID", user_sid()?)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
        if !status.success() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}
