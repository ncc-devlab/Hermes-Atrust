//! Private credential/trace files on both supported desktop platforms.
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Open a file and restrict it before the caller writes credential bytes.
/// Unix uses 0600; Windows installs a protected ACL for the current SID only.
pub fn open_private_file(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};
        let script = r#"
            $ErrorActionPreference='Stop';
            $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;
            $acl=[Security.AccessControl.FileSecurity]::new();
            $acl.SetAccessRuleProtection($true,$false);
            $acl.SetOwner($sid);
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'));
            [IO.File]::SetAccessControl($env:HERMES_PRIVATE_FILE,$acl);
        "#;
        let status = Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .env("HERMES_PRIVATE_FILE", path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::other("could not restrict credential file ACL"));
        }
    }
    Ok(file)
}
