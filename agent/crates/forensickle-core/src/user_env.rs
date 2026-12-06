//! What an environment variable is set to for the accounts of this
//! machine, not only for the one the agent runs as.
//!
//! A variable set for a user is kept in that user's registry hive, under
//! `Environment`, and one set for the whole machine in the SYSTEM hive.
//! Windows loads a user's hive while the user is signed in, so the
//! variables of the accounts signed in can be read, and those of an
//! account that is not cannot: its hive is a file, which the registry
//! artifacts read and this does not. A variable set only in a shell's
//! own start-up script, or in the command that starts a program, is in
//! no hive and is not found here.

/// Every value the variable has: in the agent's own environment, for the
/// machine, and for each account signed in. Values are as stored, so one
/// may itself name a variable (`%USERPROFILE%\\x`).
pub fn values_of(name: &str) -> Vec<String> {
    let mut found: Vec<String> = std::env::var(name).ok().into_iter().collect();
    for value in imp::stored(name) {
        if !value.is_empty() && !found.contains(&value) {
            found.push(value);
        }
    }
    found
}

#[cfg(windows)]
mod imp {
    pub use super::win::stored;
}

#[cfg(not(windows))]
mod imp {
    /// Elsewhere a user's variables are set by the shell, and only the
    /// agent's own environment is known.
    pub fn stored(_name: &str) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        HKEY_USERS, KEY_READ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };

    const MACHINE: &str = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    /// A text value of a key under `root`, as stored and not expanded:
    /// expanding it here would put in the folders of the account the
    /// agent runs as, not of the account the value belongs to.
    fn value(root: HKEY, key: &str, name: &str) -> Option<String> {
        let (key, name) = (wide(key), wide(name));
        let mut text = [0u16; 2048];
        let mut bytes = std::mem::size_of_val(&text) as u32;
        // SAFETY: each pointer is to a live local buffer that ends in a
        // terminator, and the buffer written to is passed with its size.
        let status = unsafe {
            RegGetValueW(
                root,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                null_mut(),
                text.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        (status == ERROR_SUCCESS).then(|| from_wide(&text))
    }

    /// The variable as the machine and each loaded user hive hold it.
    pub fn stored(name: &str) -> Vec<String> {
        let mut found: Vec<String> = value(HKEY_LOCAL_MACHINE, MACHINE, name)
            .into_iter()
            .collect();
        // SAFETY: every pointer is to a live local buffer whose length is
        // passed alongside it, and the key is closed before returning.
        unsafe {
            let mut users: HKEY = null_mut();
            let empty = wide("");
            if RegOpenKeyExW(HKEY_USERS, empty.as_ptr(), 0, KEY_READ, &mut users) != ERROR_SUCCESS {
                return found;
            }
            for index in 0u32.. {
                let mut sid = [0u16; 256];
                let mut length = sid.len() as u32;
                let status = RegEnumKeyExW(
                    users,
                    index,
                    sid.as_mut_ptr(),
                    &mut length,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                );
                if status != ERROR_SUCCESS {
                    break;
                }
                let key = format!("{}\\Environment", from_wide(&sid));
                found.extend(value(HKEY_USERS, &key, name));
            }
            RegCloseKey(users);
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_nothing_sets_has_no_value() {
        assert!(values_of("FORENSICKLE_NO_SUCH_VARIABLE_1").is_empty());
    }
}
