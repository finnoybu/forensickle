//! Which user owns a path: the account SID behind a profile folder.
//!
//! Per-user artifacts are found under a profile folder, and the folder name
//! is not the account: accounts get renamed and folders do not, and two
//! accounts with one name get folders like `jsmith` and `jsmith.CORP`. The
//! SID is the stable identity. It has to be read on the endpoint when the
//! source is collected, because a parser may run later on a tenant.

/// Profile folders and the SID each belongs to.
#[derive(Debug, Default, Clone)]
pub struct Profiles {
    /// (folder, lower-cased with backslashes and no trailing separator; SID)
    folders: Vec<(String, String)>,
    /// (folder as the list has it, with no trailing separator; SID), in
    /// the order of the list.
    as_listed: Vec<(String, String)>,
    /// Why the list is empty, when it could not be read.
    pub error: Option<String>,
}

impl Profiles {
    /// Reads the machine's profile list. On Windows this is the registry's
    /// `ProfileList`; elsewhere nothing is read yet.
    pub fn load() -> Profiles {
        match imp::profile_list() {
            Ok(list) => Profiles::from_pairs(list),
            Err(error) => Profiles {
                folders: Vec::new(),
                as_listed: Vec::new(),
                error: Some(error),
            },
        }
    }

    pub fn from_pairs(list: impl IntoIterator<Item = (String, String)>) -> Profiles {
        let as_listed: Vec<(String, String)> = list
            .into_iter()
            .map(|(folder, sid)| {
                let folder = folder.trim().trim_end_matches(['\\', '/']).to_string();
                (folder, sid)
            })
            .filter(|(folder, _)| !folder.is_empty())
            .collect();
        let mut folders: Vec<(String, String)> = as_listed
            .iter()
            .map(|(folder, sid)| (normalise(folder), sid.clone()))
            .collect();
        // Longest first, so a profile nested under another folder that is
        // also a profile resolves to the nearest one.
        folders.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.cmp(b)));
        Profiles {
            folders,
            as_listed,
            error: None,
        }
    }

    /// Every profile folder as the list has it, with its SID.
    pub fn as_listed(&self) -> &[(String, String)] {
        &self.as_listed
    }

    /// The profiles whose folder is not directly in `users` (the default
    /// folder for profiles, `C:\Users`): one on another drive, one under a
    /// profiles folder that was moved, and the profiles of the system's
    /// own accounts, which Windows keeps under its own folder.
    pub fn outside(&self, users: &str) -> Vec<(String, String)> {
        let users = normalise(users);
        self.as_listed
            .iter()
            .filter(|(folder, _)| {
                let folder = normalise(folder);
                folder.rsplit_once('\\').map(|(parent, _)| parent) != Some(users.as_str())
            })
            .cloned()
            .collect()
    }

    /// Every profile folder, lower-cased and with backslashes.
    pub fn folders(&self) -> impl Iterator<Item = &str> {
        self.folders.iter().map(|(folder, _)| folder.as_str())
    }

    /// The SID of the profile `path` lies inside, if any.
    pub fn sid_for(&self, path: &str) -> Option<&str> {
        let path = normalise(path);
        self.folders
            .iter()
            .find(|(folder, _)| {
                path.strip_prefix(folder.as_str())
                    .is_some_and(|rest| rest.starts_with('\\'))
            })
            .map(|(_, sid)| sid.as_str())
    }
}

fn normalise(path: &str) -> String {
    path.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// The folder Windows has as the running user's Documents. It is asked
/// for and not built from the profile's path, because a user can move it
/// to another drive. None where Windows cannot say, and off Windows.
pub fn documents() -> Option<std::path::PathBuf> {
    imp::documents()
}

#[cfg(not(windows))]
mod imp {
    pub fn documents() -> Option<std::path::PathBuf> {
        None
    }

    pub fn profile_list() -> Result<Vec<(String, String)>, String> {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::{documents, profile_list};
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, RRF_RT_REG_SZ,
    };

    /// Asks the shell where the user's Documents folder is now.
    pub fn documents() -> Option<std::path::PathBuf> {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_Documents, SHGetKnownFolderPath};

        let mut found: *mut u16 = null_mut();
        // SAFETY: `found` is a valid place for the pointer the call
        // allocates; it is read up to its terminator and then freed with
        // the allocator the call documents, whether or not it succeeded.
        unsafe {
            let result = SHGetKnownFolderPath(&FOLDERID_Documents, 0 as _, null_mut(), &mut found);
            let path = if result >= 0 && !found.is_null() {
                let mut length = 0;
                while *found.add(length) != 0 {
                    length += 1;
                }
                Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                    found, length,
                )))
            } else {
                None
            };
            CoTaskMemFree(found.cast());
            path.filter(|path| !path.is_empty())
                .map(std::path::PathBuf::from)
        }
    }

    const PROFILE_LIST: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_wide(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    /// (profile folder, SID) for every profile Windows knows of. Each
    /// subkey of `ProfileList` is named by a SID and holds the folder in
    /// `ProfileImagePath`.
    pub fn profile_list() -> Result<Vec<(String, String)>, String> {
        let path = wide(PROFILE_LIST);
        let value = wide("ProfileImagePath");
        let mut found = Vec::new();
        // SAFETY: every pointer is to a live local buffer whose length is
        // passed alongside it, and the key is closed before returning.
        unsafe {
            let mut key: HKEY = null_mut();
            let status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key);
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "could not open the registry's profile list (error {status})"
                ));
            }
            for index in 0u32.. {
                let mut name = [0u16; 256];
                let mut name_len = name.len() as u32;
                let status = RegEnumKeyExW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                );
                if status != ERROR_SUCCESS {
                    break;
                }
                let mut folder = [0u16; 1024];
                let mut folder_bytes = std::mem::size_of_val(&folder) as u32;
                // RRF_RT_REG_SZ also accepts an expandable string and
                // expands it, which is how the folder is stored.
                let status = RegGetValueW(
                    key,
                    name.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    folder.as_mut_ptr().cast(),
                    &mut folder_bytes,
                );
                if status == ERROR_SUCCESS {
                    found.push((from_wide(&folder), from_wide(&name)));
                }
            }
            RegCloseKey(key);
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_outside_the_default_folder_are_told_apart() {
        let p = Profiles::from_pairs([
            (
                "C:\\Users\\ada".to_string(),
                "S-1-5-21-1-2-3-1001".to_string(),
            ),
            (
                "D:\\Profiles\\Grace\\".to_string(),
                "S-1-5-21-1-2-3-1002".to_string(),
            ),
            (
                "C:\\Users\\nested\\deeper".to_string(),
                "S-1-5-21-1-2-3-1003".to_string(),
            ),
            (
                "C:\\Windows\\ServiceProfiles\\LocalService".to_string(),
                "S-1-5-19".to_string(),
            ),
        ]);
        let outside: Vec<String> = p
            .outside("c:\\users")
            .into_iter()
            .map(|(folder, _)| folder)
            .collect();
        // As the list writes them, and not the one in the default folder.
        assert_eq!(
            outside,
            [
                "D:\\Profiles\\Grace",
                "C:\\Users\\nested\\deeper",
                "C:\\Windows\\ServiceProfiles\\LocalService"
            ]
        );
        assert_eq!(
            p.sid_for("d:/profiles/grace/x.txt"),
            Some("S-1-5-21-1-2-3-1002")
        );
    }

    fn profiles() -> Profiles {
        Profiles::from_pairs([
            (
                "C:\\Users\\jsmith".to_string(),
                "S-1-5-21-1-2-3-1001".to_string(),
            ),
            (
                "C:\\Users\\jsmith.CORP\\".to_string(),
                "S-1-5-21-9-9-9-5005".to_string(),
            ),
            (
                "C:\\WINDOWS\\system32\\config\\systemprofile".to_string(),
                "S-1-5-18".to_string(),
            ),
        ])
    }

    #[test]
    fn a_path_resolves_to_the_profile_it_lies_inside() {
        let p = profiles();
        assert_eq!(
            p.sid_for("c:/users/JSmith/AppData/Roaming/x.txt"),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(
            p.sid_for("C:\\Users\\jsmith.CORP\\Desktop\\a.lnk"),
            Some("S-1-5-21-9-9-9-5005")
        );
        assert_eq!(
            p.sid_for("C:\\Windows\\System32\\config\\systemprofile\\AppData\\x"),
            Some("S-1-5-18")
        );
    }

    #[test]
    fn a_folder_that_only_shares_a_prefix_is_not_that_profile() {
        let p = profiles();
        assert_eq!(p.sid_for("C:\\Users\\jsmith2\\x.txt"), None);
        assert_eq!(
            p.sid_for("C:\\Users\\jsmith"),
            None,
            "the folder itself holds no source"
        );
        assert_eq!(
            p.sid_for("C:\\Windows\\System32\\drivers\\etc\\hosts"),
            None
        );
        assert_eq!(Profiles::default().sid_for("C:\\Users\\jsmith\\x"), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_says_where_documents_is() {
        let folder = documents().expect("the shell knows the folder");
        assert!(folder.is_absolute());
    }

    #[cfg(windows)]
    #[test]
    fn the_running_users_profile_is_in_the_list() {
        let loaded = Profiles::load();
        assert_eq!(loaded.error, None);
        let home = std::env::var("USERPROFILE").unwrap();
        let sid = loaded.sid_for(&format!("{home}\\x.txt"));
        assert!(
            sid.is_some_and(|s| s.starts_with("S-1-5-")),
            "no SID for {home}: {sid:?}"
        );
    }
}
