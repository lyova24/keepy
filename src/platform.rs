//! Small OS boundary shared by both clients; no GUI process is required.
use std::{fs, io, path::Path};

#[cfg(target_os = "linux")]
pub(crate) fn has_graphical_session() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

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
        // Scope the update to the directory DACL and, if needed, its owner.
        // The PowerShell provider can request broader access when applying an ACL.
        let script = r"
            $ErrorActionPreference = 'Stop'
            $sidType = [System.Security.Principal.SecurityIdentifier]
            $sid = [System.Security.Principal.SecurityIdentifier]::new($env:KEEPY_ACL_SID)
            $access = [System.Security.AccessControl.AccessControlSections]::Access
            $sections = $access -bor [System.Security.AccessControl.AccessControlSections]::Owner
            $directory = [System.IO.DirectoryInfo]::new($env:KEEPY_ACL_PATH)
            try {
                if ($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { exit 21 }
                $acl = $directory.GetAccessControl($sections)
            } catch { exit 21 }
            try {
                if ($acl.GetOwner($sidType).Value -ne $sid.Value) { $acl.SetOwner($sid) }
                $acl.SetSecurityDescriptorSddlForm(('D:P(A;OICI;FA;;;{0})' -f $sid.Value), $access)
                $directory.SetAccessControl($acl)
            } catch { exit 22 }
            try {
                $saved = $directory.GetAccessControl($sections)
                $rules = @($saved.GetAccessRules($true, $true, $sidType))
                if ($saved.GetOwner($sidType).Value -ne $sid.Value -or -not $saved.AreAccessRulesProtected -or $rules.Count -ne 1 -or
                    $rules[0].IdentityReference.Value -ne $sid.Value -or $rules[0].AccessControlType -ne 'Allow' -or
                    $rules[0].FileSystemRights -ne 'FullControl' -or
                    $rules[0].InheritanceFlags -ne 'ContainerInherit,ObjectInherit' -or $rules[0].PropagationFlags -ne 'None') { exit 23 }
            } catch { exit 23 }
        ";
        let status =
            std::process::Command::new(system_program("WindowsPowerShell/v1.0/powershell.exe"))
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("KEEPY_ACL_PATH", path)
                .env("KEEPY_ACL_SID", user_sid()?)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("cannot set private Windows directory permissions ({status})"),
            ));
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
    let sid_error = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot identify the current Windows user SID",
        )
    };
    if !output.status.success() {
        return Err(sid_error());
    }
    let text = String::from_utf8(output.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
    let sid = text
        .split('"')
        .find(|s| {
            s.starts_with("S-1-")
                && s.chars()
                    .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
        })
        .ok_or_else(sid_error)?
        .to_owned();
    let _ = SID.set(sid.clone());
    Ok(sid)
}

#[cfg(all(test, windows))]
mod tests {
    use super::{check_private_file, private_dir, private_options, secure_new_private_file};

    #[test]
    fn windows_directory_acl_persists_and_protects_new_files() {
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("vault storage [test]");
        private_dir(&private).unwrap();
        private_dir(&private).unwrap();
        let child = private.join("sample.bok");
        let _file = private_options()
            .create_new(true)
            .write(true)
            .open(&child)
            .unwrap();
        secure_new_private_file(&child).unwrap();
        check_private_file(&child).unwrap();
    }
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
    check_windows_file_permissions(path, false)
}

#[cfg(windows)]
pub(crate) fn secure_new_private_file(path: &Path) -> io::Result<()> {
    // Inheritable access rules protect the bytes. A new file's owner also
    // depends on the token, which can default to Administrators when elevated.
    check_windows_file_permissions(path, true)
}

#[cfg(windows)]
fn check_windows_file_permissions(path: &Path, set_owner: bool) -> io::Result<()> {
    let script = r"
        $ErrorActionPreference = 'Stop'
        $sidType = [System.Security.Principal.SecurityIdentifier]
        $sid = [System.Security.Principal.SecurityIdentifier]::new($env:KEEPY_ACL_SID)
        $access = [System.Security.AccessControl.AccessControlSections]::Access
        $owner = [System.Security.AccessControl.AccessControlSections]::Owner
        $file = [System.IO.FileInfo]::new($env:KEEPY_ACL_PATH)
        try {
            if ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { exit 31 }
            $acl = $file.GetAccessControl($access -bor $owner)
            $rules = $acl.GetAccessRules($true, $true, $sidType)
        } catch { exit 31 }
        $hasOwnerAllow = $false
        foreach ($rule in $rules) {
            if ($rule.AccessControlType -eq 'Allow') {
                if ($rule.IdentityReference.Value -ne $sid.Value) { exit 32 }
                $hasOwnerAllow = $true
            }
        }
        if (-not $hasOwnerAllow) { exit 32 }
        if ($acl.GetOwner($sidType).Value -ne $sid.Value) {
            if ($env:KEEPY_ACL_SET_OWNER -ne '1') { exit 33 }
            try {
                $acl.SetOwner($sid)
                $file.SetAccessControl($acl)
            } catch { exit 34 }
            try {
                if ($file.GetAccessControl($owner).GetOwner($sidType).Value -ne $sid.Value) { exit 35 }
            } catch { exit 35 }
        }
    ";
    let status =
        std::process::Command::new(system_program("WindowsPowerShell/v1.0/powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("KEEPY_ACL_PATH", path)
            .env("KEEPY_ACL_SID", user_sid()?)
            .env("KEEPY_ACL_SET_OWNER", if set_owner { "1" } else { "0" })
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot verify private Windows file permissions ({status})"),
        ));
    }
    Ok(())
}
