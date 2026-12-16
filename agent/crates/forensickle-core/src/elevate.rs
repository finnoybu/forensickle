//! Starting the agent again with administrator or root rights.
//!
//! A collection that is not elevated is not a smaller collection, it is a
//! misleading one: locked files are missing, most processes have no path or
//! owner, and the machine cannot be identified. So the agent does not run
//! one. Started without the rights it needs, it asks for them and runs
//! again with the same arguments. At a command line that is the Windows
//! consent prompt, or `sudo`. For the window it is the consent prompt on
//! Windows and the system's own password dialog on macOS; Linux has no one
//! dialog to ask through, and the window says to start it with `sudo`.
//!
//! On Windows an elevated program gets its own console, so the elevated
//! copy writes what it prints to a file and the first copy shows it.

use std::ffi::OsString;
use std::io;
use std::path::Path;

/// Runs this program again, elevated, with `args`, in the current
/// directory, and waits for it. Returns its exit code.
///
/// `relay` is a file the elevated copy has been told (through its own
/// arguments) to write its output to; whatever is in it afterwards is
/// printed and the file removed. Not used where the elevated copy shares
/// this terminal.
pub fn run_elevated(args: &[OsString], relay: &Path) -> io::Result<i32> {
    imp::run_elevated(args, relay)
}

/// A program that comes with the system, by its whole path: on Windows,
/// `name` under the System32 folder Windows itself says it has. `None`
/// where Windows will not say.
///
/// A program asked for by its bare name is looked for beside the agent
/// first, and the agent runs with administrator rights from wherever it
/// was put: a file of that name left there would be run with them. The
/// folder is asked of Windows and not read from the environment, which
/// whoever started the agent can set.
pub fn system_program(name: &str) -> Option<std::path::PathBuf> {
    imp::system_folder().map(|folder| folder.join(name))
}

/// Points this process's standard output and error at `path`. Called by the
/// elevated copy on Windows before it prints anything.
pub fn redirect_output(path: &Path) -> io::Result<()> {
    imp::redirect_output(path)
}

/// Starts this program again, elevated, with `args` and its own visible
/// window, and returns at once without waiting for it. For the window: the
/// copy that asked can then close. Not available where there is no consent
/// prompt to ask through.
pub fn start_elevated(args: &[OsString]) -> io::Result<()> {
    imp::start_elevated(args)
}

/// Starts this process over, in place and with the same arguments, where
/// the way macOS started it would hold it back. Called first thing by the
/// agent. There are two such cases, and one restart puts both right.
///
/// The copy the password dialog starts as root comes from a service of the
/// system's that macOS runs in the background, and what it starts is held
/// there too: to the slow processors, whatever priority it asks for. A
/// collection then takes twice as long or more. That copy says by a
/// variable that the dialog started it, and starts over as an ordinary
/// program. One started in the background by any other means is left
/// there, since whoever started it may have meant it.
///
/// The other is Full Disk Access. macOS gives Full Disk Access to a program, and asks it of the program
/// it holds responsible for a process, which is not always the process's
/// own. The copy the password dialog starts as root is, on macOS 12 and
/// earlier at least, the responsibility of the system's own helper that
/// started it, which has no such right and cannot be given it: the right
/// given to Forensickle is then never looked at. A process may be started
/// answerable for itself, so the elevated copy that finds itself refused
/// starts itself once more that way, in place, with the same arguments.
///
/// That is done only when root is refused, so a copy that already has the
/// right through whatever started it (a terminal given it, under `sudo`)
/// keeps it. The process starts over only once, and if it cannot be done
/// goes on as it was. Does nothing on other systems.
pub fn start_over_if_held_back() {
    imp::start_over_if_held_back()
}

/// Closes the console window Windows opened for this process, if it opened
/// one just for it: the case when the program is started by double-click
/// and is about to show a window of its own. A console the program was
/// started from is left alone. Does nothing elsewhere.
pub fn close_own_console() {
    imp::close_own_console()
}

/// One argument, quoted the way Windows programs take their command line
/// apart again: quotes around anything with a space, a backslash doubled
/// only where it comes before a quote.
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_windows_argument(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        return argument.to_string();
    }
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in argument.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            other => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(other);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

/// Set in the environment of the copy the macOS password dialog starts.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const FROM_DIALOG: &str = "FORENSICKLE_FROM_DIALOG";

/// The AppleScript that starts `program` with `args` as root and returns
/// without waiting for it. Each argument is quoted for the shell the
/// script runs, and the whole command for the script it is written in.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_script(program: &str, args: &[OsString]) -> String {
    let shell_quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let mut command = format!("{FROM_DIALOG}=1 {}", shell_quote(program));
    for arg in args {
        command.push(' ');
        command.push_str(&shell_quote(&arg.to_string_lossy()));
    }
    // Its output goes nowhere and it is left running, or the script would
    // wait for the window to be closed.
    command.push_str(" >/dev/null 2>&1 &");
    let in_script = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "do shell script \"{in_script}\" with prompt \"Forensickle needs administrator rights \
         to collect from this Mac.\" with administrator privileges"
    )
}

#[cfg(not(windows))]
mod imp {
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;
    use std::process::Command;

    /// `sudo` asks for the password in this terminal and the elevated copy
    /// prints straight to it, so nothing needs relaying.
    pub fn run_elevated(args: &[OsString], _relay: &Path) -> io::Result<i32> {
        let program = std::env::current_exe()?;
        let status = Command::new("sudo")
            .arg("--")
            .arg(program)
            .args(args)
            .status()
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("could not start sudo to get root rights: {e}"),
                )
            })?;
        Ok(status.code().unwrap_or(1))
    }

    pub fn redirect_output(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    /// macOS has a dialog of its own for this, which takes a password or
    /// a fingerprint: AppleScript's `do shell script ... with administrator
    /// privileges`. The script starts this program as root, leaves it
    /// running and returns, so the copy that asked can close.
    #[cfg(target_os = "macos")]
    pub fn start_elevated(args: &[OsString]) -> io::Result<()> {
        let program = std::env::current_exe()?;
        let script = super::macos_script(&program.to_string_lossy(), args);
        // By its whole path: the system's own, and not one of that name
        // put where this program would find it first.
        let output = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("could not ask for administrator rights: {e}"),
                )
            })?;
        if output.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(&output.stderr);
        // -128 is AppleScript's "the person cancelled".
        if said.contains("-128") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "administrator rights were not given",
            ));
        }
        Err(io::Error::other(format!(
            "could not get administrator rights: {}",
            said.trim()
        )))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn start_elevated(_args: &[OsString]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "start the program with sudo to give it root rights",
        ))
    }

    /// Set in the environment of the copy started over, so that it is not
    /// started a second time.
    #[cfg(target_os = "macos")]
    const STARTED_OVER: &str = "FORENSICKLE_STARTED_OVER";

    /// `POSIX_SPAWN_PROC_TYPE_APP_DEFAULT`: an ordinary program, and not
    /// one held in the background.
    #[cfg(target_os = "macos")]
    const ORDINARY_PROGRAM: libc::c_int = 0x100;

    #[cfg(target_os = "macos")]
    extern "C" {
        /// In the system library, with no header: has the process a spawn
        /// starts be its own responsible process and not inherit the
        /// starting one's.
        fn responsibility_spawnattrs_setdisclaim(
            attrs: *mut libc::posix_spawnattr_t,
            disclaim: libc::c_int,
        ) -> libc::c_int;

        /// In the system library, with no public header: what kind of
        /// program the process a spawn starts is run as.
        fn posix_spawnattr_setprocesstype_np(
            attrs: *mut libc::posix_spawnattr_t,
            kind: libc::c_int,
        ) -> libc::c_int;
    }

    #[cfg(target_os = "macos")]
    pub fn start_over_if_held_back() {
        use std::ffi::CString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        if std::env::var_os(STARTED_OVER).is_some() {
            return;
        }
        let in_background = std::env::var_os(super::FROM_DIALOG).is_some();
        let refused = crate::privilege::is_elevated() == Some(true)
            && crate::privilege::full_disk_access() == Some(false);
        if !in_background && !refused {
            return;
        }
        let Ok(program) = std::env::current_exe() else {
            return;
        };
        let Ok(program) = CString::new(program.as_os_str().as_bytes()) else {
            return;
        };
        let Ok(args) = std::env::args_os()
            .map(|arg| CString::new(arg.into_vec()))
            .collect::<Result<Vec<_>, _>>()
        else {
            return;
        };
        let mut argv: Vec<*mut libc::c_char> =
            args.iter().map(|arg| arg.as_ptr().cast_mut()).collect();
        argv.push(std::ptr::null_mut());
        // Nothing else is running yet: this is the first thing the
        // process does.
        std::env::set_var(STARTED_OVER, "1");
        // SAFETY: the attributes are initialised before use and destroyed
        // after; the program, the arguments and the environment are
        // null-terminated and outlive the call. With SETEXEC the call
        // replaces this process and returns only if it failed.
        unsafe {
            let mut attrs: libc::posix_spawnattr_t = std::mem::zeroed();
            if libc::posix_spawnattr_init(&mut attrs) != 0 {
                std::env::remove_var(STARTED_OVER);
                return;
            }
            if libc::posix_spawnattr_setflags(
                &mut attrs,
                libc::POSIX_SPAWN_SETEXEC as libc::c_short,
            ) == 0
                && (!in_background
                    || posix_spawnattr_setprocesstype_np(&mut attrs, ORDINARY_PROGRAM) == 0)
                && (!refused || responsibility_spawnattrs_setdisclaim(&mut attrs, 1) == 0)
            {
                libc::posix_spawn(
                    std::ptr::null_mut(),
                    program.as_ptr(),
                    std::ptr::null(),
                    &attrs,
                    argv.as_ptr(),
                    *libc::_NSGetEnviron() as *const *mut libc::c_char,
                );
            }
            libc::posix_spawnattr_destroy(&mut attrs);
        }
        // Still here: it could not be done, and the process goes on.
        std::env::remove_var(STARTED_OVER);
    }

    #[cfg(not(target_os = "macos"))]
    pub fn start_over_if_held_back() {}

    pub fn close_own_console() {}

    /// Programs are found by the system's own search, which does not look
    /// beside the program that asks.
    pub fn system_folder() -> Option<std::path::PathBuf> {
        Some(std::path::PathBuf::new())
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::{
        close_own_console, redirect_output, run_elevated, start_elevated, start_over_if_held_back,
        system_folder,
    };
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    };
    use windows_sys::Win32::System::Console::{
        FreeConsole, GetConsoleProcessList, SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };

    /// `SW_HIDE`: the elevated copy's own console is not shown, because its
    /// output is relayed to this one.
    const HIDDEN: i32 = 0;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn run_elevated(args: &[OsString], relay: &Path) -> io::Result<i32> {
        let program = std::env::current_exe()?;
        let directory = std::env::current_dir()?;
        let parameters = args
            .iter()
            .map(|a| super::quote_windows_argument(&a.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ");
        let verb = wide("runas");
        let file = wide(&program.to_string_lossy());
        let parameters = wide(&parameters);
        let directory = wide(&directory.to_string_lossy());

        // SAFETY: every pointer in `info` is to a NUL-terminated buffer that
        // outlives the call; the process handle is closed before returning.
        let code = unsafe {
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = parameters.as_ptr();
            info.lpDirectory = directory.as_ptr();
            info.nShow = HIDDEN;
            if ShellExecuteExW(&mut info) == 0 {
                return Err(if GetLastError() == ERROR_CANCELLED {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "administrator rights were not granted",
                    )
                } else {
                    io::Error::last_os_error()
                });
            }
            if info.hProcess.is_null() {
                return Err(io::Error::other("the elevated copy did not start"));
            }
            WaitForSingleObject(info.hProcess, INFINITE);
            let mut code = 1u32;
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
            code as i32
        };

        if let Ok(output) = std::fs::read(relay) {
            use std::io::Write as _;
            let _ = io::stdout().write_all(&output);
            let _ = io::stdout().flush();
        }
        let _ = std::fs::remove_file(relay);
        Ok(code)
    }

    /// `SW_SHOWNORMAL`.
    const SHOWN: i32 = 1;

    pub fn start_elevated(args: &[OsString]) -> io::Result<()> {
        let program = std::env::current_exe()?;
        let directory = std::env::current_dir()?;
        let parameters = args
            .iter()
            .map(|a| super::quote_windows_argument(&a.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ");
        let verb = wide("runas");
        let file = wide(&program.to_string_lossy());
        let parameters = wide(&parameters);
        let directory = wide(&directory.to_string_lossy());
        // SAFETY: every pointer in `info` is to a NUL-terminated buffer that
        // outlives the call. No process handle is asked for, so there is
        // none to close.
        unsafe {
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = parameters.as_ptr();
            info.lpDirectory = directory.as_ptr();
            info.nShow = SHOWN;
            if ShellExecuteExW(&mut info) == 0 {
                return Err(if GetLastError() == ERROR_CANCELLED {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "administrator rights were not granted",
                    )
                } else {
                    io::Error::last_os_error()
                });
            }
        }
        Ok(())
    }

    pub fn start_over_if_held_back() {}

    pub fn close_own_console() {
        let mut processes = [0u32; 2];
        // SAFETY: the buffer is a live local whose length is passed. The
        // call reports how many processes share this console: one means
        // Windows made it for this process alone.
        unsafe {
            if GetConsoleProcessList(processes.as_mut_ptr(), processes.len() as u32) == 1 {
                FreeConsole();
            }
        }
    }

    /// The System32 folder, as Windows gives it.
    pub fn system_folder() -> Option<std::path::PathBuf> {
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buffer = [0u16; 512];
        // SAFETY: the buffer is a live local passed with its length.
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        (length > 0 && (length as usize) < buffer.len())
            .then(|| String::from_utf16_lossy(&buffer[..length as usize]).into())
    }

    pub fn redirect_output(path: &Path) -> io::Result<()> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: `name` is NUL-terminated and outlives the call. The handle
        // is deliberately never closed: it is this process's output until
        // the process ends.
        unsafe {
            let handle = CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                null(),
                // Only ever a file made here and now. The folder is the
                // unelevated user's: something already at this name (a
                // link to a file elsewhere, put there to be written
                // through with these rights) is refused, not followed.
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            if SetStdHandle(STD_OUTPUT_HANDLE, handle) == 0
                || SetStdHandle(STD_ERROR_HANDLE, handle) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::quote_windows_argument as quote;

    #[test]
    fn the_macos_script_quotes_for_the_shell_and_then_for_the_script() {
        let script = super::macos_script(
            "/Users/ada/My Tools/forensickle-agent",
            &["--registry".into(), "/tmp/it's \"here\"".into()],
        );
        assert_eq!(
            script,
            "do shell script \"FORENSICKLE_FROM_DIALOG=1 '/Users/ada/My Tools/forensickle-agent' '--registry' \
             '/tmp/it'\\\\''s \\\"here\\\"' >/dev/null 2>&1 &\" with prompt \"Forensickle needs \
             administrator rights to collect from this Mac.\" with administrator privileges"
        );
    }

    #[test]
    fn arguments_survive_being_put_back_on_a_windows_command_line() {
        assert_eq!(quote("collect"), "collect");
        assert_eq!(quote("C:\\cases\\001"), "C:\\cases\\001");
        assert_eq!(quote("E:\\my cases\\001"), "\"E:\\my cases\\001\"");
        assert_eq!(quote(""), "\"\"");
        // A folder path ending in a backslash must not swallow the quote.
        assert_eq!(quote("E:\\my cases\\"), "\"E:\\my cases\\\\\"");
        assert_eq!(quote("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote("a\\\"b"), "\"a\\\\\\\"b\"");
    }
}
