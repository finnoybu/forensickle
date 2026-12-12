//! Whether the agent can read protected sources.
//!
//! Most forensic sources belong to the system or to other users. Without
//! administrator rights on Windows, or root elsewhere, a collection is
//! incomplete: locked hives are unreadable, other users' profiles are
//! closed, and most processes hide their path and owner.

/// `Some(true)` when running elevated (Administrator on Windows, root on
/// macOS and Linux), `Some(false)` when not, `None` if it cannot be told.
pub fn is_elevated() -> Option<bool> {
    imp::is_elevated()
}

/// What macOS refuses a program it has not given Full Disk Access, and what
/// to do about it.
pub const NEEDS_DISK_ACCESS: &str = "macOS has not given Forensickle Full Disk Access. Without \
    it macOS refuses, even to root, the histories of browsers, the privacy and activity \
    databases, recent items, and files in Desktop, Documents and Downloads. Turn it on for \
    Forensickle (or for the terminal it is run from) in System Settings, Privacy & Security, \
    Full Disk Access, then start Forensickle again.";

/// The address of the Full Disk Access list in System Settings.
pub const DISK_ACCESS_SETTINGS: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

/// Whether macOS has given this program Full Disk Access: `Some(false)`
/// when it has not, `Some(true)` when it has, `None` where it cannot be
/// told or the system has no such thing.
///
/// macOS has no call that answers this, so a file is opened that every Mac
/// has and that is refused without it. Nothing is read from the file.
pub fn full_disk_access() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        let opened = std::fs::File::open("/Library/Application Support/com.apple.TCC/TCC.db");
        disk_access_said_by(opened.map(|_| ()).map_err(|e| e.raw_os_error()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// What opening the protected file says. macOS refuses with "operation not
/// permitted" (1); "permission denied" (13) is the file's own permissions
/// turning away an account that is not root, which says nothing either way.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn disk_access_said_by(opened: Result<(), Option<i32>>) -> Option<bool> {
    match opened {
        Ok(()) => Some(true),
        Err(Some(1)) => Some(false),
        Err(_) => None,
    }
}

/// Opens the Full Disk Access list in System Settings.
///
/// The agent runs as root and System Settings belongs to the person at the
/// screen, so it is opened as the account that owns the console.
pub fn open_disk_access_settings() -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        use std::process::Command;
        let at_screen = std::fs::metadata("/dev/console").map(|m| m.uid()).ok();
        let mut command = match at_screen {
            Some(uid) if uid != 0 && is_elevated() == Some(true) => {
                let mut command = Command::new("/bin/launchctl");
                command.args(["asuser", &uid.to_string(), "/usr/bin/open"]);
                command
            }
            _ => Command::new("/usr/bin/open"),
        };
        let status = command.arg(DISK_ACCESS_SETTINGS).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("System Settings could not be opened"))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "only macOS has Full Disk Access",
        ))
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub fn is_elevated() -> Option<bool> {
        // SAFETY: every pointer passed is to a live local of the size stated,
        // and the token handle is closed before returning.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut returned = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            );
            CloseHandle(token);
            (ok != 0).then_some(elevation.TokenIsElevated != 0)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn is_elevated() -> Option<bool> {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            return super::effective_uid_from_status(&status).map(|uid| uid == 0);
        }
        let out = std::process::Command::new("id").arg("-u").output().ok()?;
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .ok()
            .map(|uid| uid == 0)
    }
}

/// The effective uid from `/proc/self/status` (`Uid: real effective saved fs`).
#[cfg_attr(windows, allow(dead_code))]
fn effective_uid_from_status(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_effective_uid() {
        let status = "Name:\tcat\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(effective_uid_from_status(status), Some(0));
        assert_eq!(effective_uid_from_status("Name:\tcat\n"), None);
    }

    #[test]
    fn only_the_refusal_macos_makes_says_disk_access_is_missing() {
        assert_eq!(disk_access_said_by(Ok(())), Some(true));
        assert_eq!(disk_access_said_by(Err(Some(1))), Some(false));
        // The file's own permissions, or no such file: nothing is learned.
        assert_eq!(disk_access_said_by(Err(Some(13))), None);
        assert_eq!(disk_access_said_by(Err(Some(2))), None);
        assert_eq!(disk_access_said_by(Err(None)), None);
    }

    #[test]
    fn elevation_can_be_determined_here() {
        assert!(is_elevated().is_some());
    }
}
