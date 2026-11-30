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
    fn elevation_can_be_determined_here() {
        assert!(is_elevated().is_some());
    }
}
