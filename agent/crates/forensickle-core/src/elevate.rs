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

/// Has macOS hold this process answerable for itself, where that is what
/// stands between it and Full Disk Access. Called first thing by the agent.
///
/// macOS gives Full Disk Access to a program, and asks it of the program
/// it holds responsible for a process, which is not always the process's
/// own. The copy the password dialog starts as root is, on macOS 12 and
/// earlier at least, the responsibility of the system's own helper that
/// started it, which has no such right and cannot be given it: the right
/// given to Forensickle is then never looked at. A process may be started
/// answerable for itself, so the elevated copy that finds itself refused
/// starts itself once more that way, in place, with the same arguments.
///
/// It is done only when root is refused, so a copy that already has the
/// right through whatever started it (a terminal given it, under `sudo`)
/// keeps it, and only once. If it cannot be done the process goes on as it
/// was. Does nothing on other systems.
pub fn answer_for_itself() {
    imp::answer_for_itself()
}

/// Has macOS run the copy the password dialog started as a job of its
/// own. Called first thing by the agent; does nothing in any other copy.
///
/// The dialog's copy is started by a service of the system's that macOS
/// counts as background work, and everything that comes from that service
/// is kept to the slow processors for as long as it runs. No priority the
/// copy asks for and no restart of itself changes that: a collection took
/// more than twice as long as the same one from a terminal. A job that
/// launchd starts belongs to no such service. So the copy, which is root,
/// gives launchd a job that runs this program again with the same
/// arguments, in the session of the person who asked, and ends. The job
/// is not installed: its file is removed once launchd has read it, and
/// the job itself by [`end_own_job`], or at the latest by a restart.
///
/// The copy does not end until the new one says its window is open, with
/// [`window_is_open`]. If launchd will not take the job, or takes it and
/// no window comes of it, the job is taken out again and the copy goes on
/// as it is: slower, but with a window.
pub fn leave_the_background() {
    imp::leave_the_background()
}

/// Tells the copy that asked launchd for this one that the window is open,
/// so that it need not open one itself. Called when the window is first
/// drawn; does nothing after that, or in any other copy.
pub fn window_is_open() {
    imp::window_is_open()
}

/// Takes the job [`leave_the_background`] made out of launchd again. It
/// ends this process where it is that job, so it is called last of all.
/// Does nothing in any other copy.
pub fn end_own_job() {
    imp::end_own_job()
}

/// Closes the console window Windows opened for this process, if it opened
/// one just for it: the case when the program is started by double-click
/// and is about to show a window of its own. A console the program was
/// started from is left alone. Does nothing elsewhere.
pub fn close_own_console() {
    imp::close_own_console()
}

/// Keeps a program about to be started from opening a terminal window.
///
/// A command-line program shares the console of whatever started it, and
/// where there is none Windows opens a window for it. The agent has none
/// when it was started by double-click, so each program it ran then (the
/// PowerShell that identifies the machine, for one) flashed up a window of
/// its own. Where the agent does have a console the program shares it as
/// before, and Ctrl+C still ends both. Does nothing elsewhere.
pub fn without_a_window(command: &mut std::process::Command) -> &mut std::process::Command {
    imp::without_a_window(command)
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

/// Set in the environment of the copy the macOS password dialog starts,
/// to the number of the user who asked.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const FROM_DIALOG: &str = "FORENSICKLE_FROM_DIALOG";

/// Set in the environment of the copy launchd starts, to its job's name.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const OWN_JOB: &str = "FORENSICKLE_JOB";

/// Set in the environment of the copy launchd starts, to the file it makes
/// once its window is open.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SAY_OPEN: &str = "FORENSICKLE_SAY_OPEN";

/// How long the window is given to open. The first start of a new build is
/// slow, since macOS looks the program over before it runs.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const TIME_TO_OPEN: std::time::Duration = std::time::Duration::from_secs(20);

/// Waits for `file` to be there, for as long as `limit`, and says whether
/// it came.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn comes_to_be(file: &Path, limit: std::time::Duration) -> bool {
    let began = std::time::Instant::now();
    loop {
        if file.exists() {
            return true;
        }
        if began.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// How the names of those jobs begin.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const JOB_PREFIX: &str = "forensickle.window.";

/// What launchd is told of the job `label`: run `program` with `args`
/// once, now, as the program someone is waiting on that it is, in the
/// session of user `uid`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_job(
    label: &str,
    uid: u32,
    program: &str,
    args: &[String],
    environment: &[(String, String)],
) -> String {
    let text = |value: &str| {
        let value = value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!("<string>{value}</string>")
    };
    let uid = uid.to_string();
    let command: String = ["/bin/launchctl", "asuser", &uid, program]
        .into_iter()
        .chain(args.iter().map(String::as_str))
        .map(text)
        .collect();
    let variables: String = environment
        .iter()
        .map(|(name, value)| format!("<key>{name}</key>{}", text(value)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>Label</key>{}<key>ProcessType</key><string>Interactive</string>\
         <key>RunAtLoad</key><true/><key>ProgramArguments</key><array>{command}</array>\
         <key>EnvironmentVariables</key><dict>{variables}</dict></dict></plist>\n",
        text(label)
    )
}

/// The AppleScript that starts `program` with `args` as root for user
/// `uid` and returns without waiting for it. Each argument is quoted for the shell the
/// script runs, and the whole command for the script it is written in.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_script(uid: u32, program: &str, args: &[OsString]) -> String {
    let shell_quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let mut command = format!("{FROM_DIALOG}={uid} {}", shell_quote(program));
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

/// What `pkexec` is given to start this program as root on a Linux
/// desktop: `env`, what the copy needs to draw on the desktop of the
/// person who asked, then the program and its arguments. Nothing where
/// there is no desktop to draw on.
///
/// `pkexec` starts a program with almost none of the environment it was
/// started in, and a window needs to know where the desktop is. The
/// Wayland socket is named in full, since root has no session folder of
/// its own to look for it in; the session folder itself is not passed, so
/// that nothing root writes lands in the person's own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_command(
    program: &Path,
    args: &[OsString],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Option<Vec<OsString>> {
    let set = |name: &str| env(name).filter(|value| !value.is_empty());
    let wayland = set("WAYLAND_DISPLAY").map(|socket| {
        let socket = std::path::PathBuf::from(socket);
        match set("XDG_RUNTIME_DIR") {
            Some(folder) if socket.is_relative() => Path::new(&folder).join(socket),
            _ => socket,
        }
    });
    let display = set("DISPLAY");
    if wayland.is_none() && display.is_none() {
        return None;
    }
    let mut command = vec![OsString::from("/usr/bin/env")];
    let mut pass = |name: &str, value: Option<OsString>| {
        if let Some(value) = value {
            let mut pair = OsString::from(name);
            pair.push("=");
            pair.push(value);
            command.push(pair);
        }
    };
    pass("WAYLAND_DISPLAY", wayland.map(OsString::from));
    pass("DISPLAY", display);
    // The folders of installed applications go too: a browser that came
    // as a snap or a Flatpak is listed only in a folder the session adds
    // to them, and the report is opened in the person's default browser.
    for name in [
        "XAUTHORITY",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
        "XDG_DATA_DIRS",
    ] {
        pass(name, set(name));
    }
    command.push(program.into());
    command.extend(args.iter().cloned());
    Some(command)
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
        let script = super::macos_script(
            // SAFETY: the call takes nothing and cannot fail.
            unsafe { libc::getuid() },
            &program.to_string_lossy(),
            args,
        );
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

    /// A Linux desktop asks through polkit: `pkexec` has the desktop's own
    /// dialog take the password and starts this program as root. It
    /// stays until that copy ends, so this one waits with it, with no
    /// window of its own, and ends when it does.
    ///
    /// Where there is no desktop to draw on, or no `pkexec`, there is
    /// nothing to ask through.
    #[cfg(target_os = "linux")]
    pub fn start_elevated(args: &[OsString]) -> io::Result<()> {
        // By its whole path: the system's own, and not one of that name
        // put where this program would find it first.
        const PKEXEC: &str = "/usr/bin/pkexec";
        let unsupported = || {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "start the program with sudo to give it root rights",
            )
        };
        let program = std::env::current_exe()?;
        let command = super::linux_command(&program, args, &|name| std::env::var_os(name));
        let Some(command) = command.filter(|_| Path::new(PKEXEC).exists()) else {
            return Err(unsupported());
        };
        let status = Command::new(PKEXEC)
            .args(command)
            .status()
            .map_err(|e| io::Error::new(e.kind(), format!("could not ask for root rights: {e}")))?;
        match status.code() {
            // pkexec's own answers: 126 the person dismissed the dialog,
            // 127 they were not let, or it could not ask.
            Some(126) | Some(127) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root rights were not given",
            )),
            _ => Ok(()),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub fn start_elevated(_args: &[OsString]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "start the program with sudo to give it root rights",
        ))
    }

    #[cfg(target_os = "macos")]
    pub fn leave_the_background() {
        let Some(uid) = std::env::var(super::FROM_DIALOG)
            .ok()
            .and_then(|uid| uid.parse().ok())
        else {
            return;
        };
        // Not for what this copy starts, whichever way it goes on.
        std::env::remove_var(super::FROM_DIALOG);
        if crate::privilege::is_elevated() == Some(true) && start_job(uid).is_ok() {
            std::process::exit(0);
        }
    }

    /// Gives launchd a job that runs this program again, and waits for its
    /// window. An error leaves no job behind.
    #[cfg(target_os = "macos")]
    fn start_job(uid: u32) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;

        let unreadable = || io::Error::from(io::ErrorKind::InvalidData);
        let program = std::env::current_exe()?
            .into_os_string()
            .into_string()
            .map_err(|_| unreadable())?;
        let args = std::env::args_os()
            .skip(1)
            .map(|arg| arg.into_string().map_err(|_| unreadable()))
            .collect::<io::Result<Vec<_>>>()?;
        let label = format!("{}{}", super::JOB_PREFIX, std::process::id());
        // Only what the window needs: anyone on the Mac can ask launchd
        // what a job's environment is.
        let mut environment: Vec<(String, String)> =
            ["HOME", "USER", "LOGNAME", "PATH", "SHELL", "TMPDIR", "LANG"]
                .into_iter()
                .filter_map(|name| Some((name.to_string(), std::env::var(name).ok()?)))
                .collect();
        // A folder only root can look into, under a name no one can have
        // put one at: making it fails if it is there.
        let unique = crate::guid::new_guid(crate::time::epoch_ms_now())
            .map_err(|_| io::Error::other("no random name could be made"))?;
        let folder = Path::new("/private/tmp").join(format!("forensickle-{unique}"));
        std::fs::DirBuilder::new().mode(0o700).create(&folder)?;
        let file = folder.join("job.plist");
        let open = folder.join("open");
        environment.push((super::OWN_JOB.to_string(), label.clone()));
        environment.push((
            super::SAY_OPEN.to_string(),
            open.to_string_lossy().into_owned(),
        ));
        let job = super::macos_job(&label, uid, &program, &args, &environment);
        let started = std::fs::write(&file, job).and_then(|()| {
            Command::new("/bin/launchctl")
                .args(["bootstrap", "system"])
                .arg(&file)
                .output()
        });
        let _ = std::fs::remove_file(&file);
        let result = match started {
            Ok(said) if !said.status.success() => {
                Err(io::Error::other("launchd did not take the job"))
            }
            Ok(_) if !super::comes_to_be(&open, super::TIME_TO_OPEN) => {
                remove_job(&label);
                Err(io::Error::other("the job opened no window"))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_file(&open);
        let _ = std::fs::remove_dir(&folder);
        result
    }

    /// Takes a job out of launchd, which ends it if it is running.
    #[cfg(target_os = "macos")]
    fn remove_job(label: &str) {
        let _ = Command::new("/bin/launchctl")
            .arg("bootout")
            .arg(format!("system/{label}"))
            .output();
    }

    #[cfg(target_os = "macos")]
    pub fn window_is_open() {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            if let Some(file) = std::env::var_os(super::SAY_OPEN) {
                let _ = std::fs::File::create_new(file);
            }
        });
    }

    #[cfg(target_os = "macos")]
    pub fn end_own_job() {
        let Ok(label) = std::env::var(super::OWN_JOB) else {
            return;
        };
        if label.starts_with(super::JOB_PREFIX) && crate::privilege::is_elevated() == Some(true) {
            remove_job(&label);
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn leave_the_background() {}

    #[cfg(not(target_os = "macos"))]
    pub fn window_is_open() {}

    #[cfg(not(target_os = "macos"))]
    pub fn end_own_job() {}

    /// Set in the environment of the copy started answerable for itself,
    /// so that it is not started a second time.
    #[cfg(target_os = "macos")]
    const ANSWERS_FOR_ITSELF: &str = "FORENSICKLE_ANSWERS_FOR_ITSELF";

    #[cfg(target_os = "macos")]
    extern "C" {
        /// In the system library, with no header: has the process a spawn
        /// starts be its own responsible process and not inherit the
        /// starting one's.
        fn responsibility_spawnattrs_setdisclaim(
            attrs: *mut libc::posix_spawnattr_t,
            disclaim: libc::c_int,
        ) -> libc::c_int;
    }

    #[cfg(target_os = "macos")]
    pub fn answer_for_itself() {
        use std::ffi::CString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        if std::env::var_os(ANSWERS_FOR_ITSELF).is_some()
            || crate::privilege::is_elevated() != Some(true)
            || crate::privilege::full_disk_access() != Some(false)
        {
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
        std::env::set_var(ANSWERS_FOR_ITSELF, "1");
        // SAFETY: the attributes are initialised before use and destroyed
        // after; the program, the arguments and the environment are
        // null-terminated and outlive the call. With SETEXEC the call
        // replaces this process and returns only if it failed.
        unsafe {
            let mut attrs: libc::posix_spawnattr_t = std::mem::zeroed();
            if libc::posix_spawnattr_init(&mut attrs) != 0 {
                std::env::remove_var(ANSWERS_FOR_ITSELF);
                return;
            }
            if libc::posix_spawnattr_setflags(
                &mut attrs,
                libc::POSIX_SPAWN_SETEXEC as libc::c_short,
            ) == 0
                && responsibility_spawnattrs_setdisclaim(&mut attrs, 1) == 0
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
        std::env::remove_var(ANSWERS_FOR_ITSELF);
    }

    #[cfg(not(target_os = "macos"))]
    pub fn answer_for_itself() {}

    pub fn close_own_console() {}

    pub fn without_a_window(command: &mut Command) -> &mut Command {
        command
    }

    /// Programs are found by the system's own search, which does not look
    /// beside the program that asks.
    pub fn system_folder() -> Option<std::path::PathBuf> {
        Some(std::path::PathBuf::new())
    }
}

#[cfg(windows)]
mod imp {
    pub use super::win::{
        answer_for_itself, close_own_console, end_own_job, leave_the_background, redirect_output,
        run_elevated, start_elevated, system_folder, window_is_open, without_a_window,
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
            // Hidden: a Windows older than 11 24H2 opens a console for the
            // elevated copy before it can close it, and shown, that console
            // flashes up ahead of the window. The window itself is shown
            // by the program and does not go by this.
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
        }
        Ok(())
    }

    pub fn leave_the_background() {}

    pub fn window_is_open() {}

    pub fn end_own_job() {}

    pub fn answer_for_itself() {}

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

    pub fn without_a_window(command: &mut std::process::Command) -> &mut std::process::Command {
        let mut processes = [0u32; 1];
        // SAFETY: the buffer is a live local whose length is passed. The
        // call gives how many processes share this console, and none where
        // this process has no console.
        let shared = unsafe { GetConsoleProcessList(processes.as_mut_ptr(), 1) };
        #[cfg(windows)]
        if shared == 0 {
            use std::os::windows::process::CommandExt as _;
            use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(not(windows))]
        let _ = shared;
        command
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
            501,
            "/Users/ada/My Tools/forensickle-agent",
            &["--registry".into(), "/tmp/it's \"here\"".into()],
        );
        assert_eq!(
            script,
            "do shell script \"FORENSICKLE_FROM_DIALOG=501 '/Users/ada/My Tools/forensickle-agent' '--registry' \
             '/tmp/it'\\\\''s \\\"here\\\"' >/dev/null 2>&1 &\" with prompt \"Forensickle needs \
             administrator rights to collect from this Mac.\" with administrator privileges"
        );
    }

    #[test]
    fn the_macos_job_is_a_property_list_with_each_argument_as_it_was() {
        let job = super::macos_job(
            "forensickle.window.7",
            501,
            "/Users/ada/R&D <tools>/forensickle-agent",
            &["--registry".into(), "/tmp/it's \"here\"".into()],
            &[("HOME".into(), "/Users/ada".into())],
        );
        assert!(job.contains("<key>Label</key><string>forensickle.window.7</string>"));
        assert!(job.contains(
            "<array><string>/bin/launchctl</string><string>asuser</string><string>501</string>\
             <string>/Users/ada/R&amp;D &lt;tools&gt;/forensickle-agent</string>\
             <string>--registry</string><string>/tmp/it's \"here\"</string></array>"
        ));
        assert!(job.contains("<dict><key>HOME</key><string>/Users/ada</string></dict>"));
        assert!(!job.contains("KeepAlive"));
    }

    #[test]
    fn a_window_that_says_it_is_open_is_waited_for_and_no_longer() {
        use std::time::{Duration, Instant};
        let file = std::env::temp_dir().join(format!("fs-open-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        assert!(!super::comes_to_be(&file, Duration::from_millis(120)));
        let late = file.clone();
        let window = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            std::fs::write(late, "").unwrap();
        });
        let began = Instant::now();
        assert!(super::comes_to_be(&file, Duration::from_secs(20)));
        assert!(began.elapsed() < Duration::from_secs(10));
        window.join().unwrap();
        std::fs::remove_file(&file).unwrap();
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

    // Not on Windows, where joining the folder and the socket's name puts a
    // backslash between them: the command is only ever built on Linux.
    #[cfg(not(windows))]
    #[test]
    fn what_pkexec_is_given_on_a_linux_desktop() {
        use std::ffi::OsString;
        use std::path::Path;

        let program = Path::new("/opt/forensickle/forensickle");
        let args = [
            OsString::from("--registry"),
            OsString::from("/srv/my registry"),
        ];
        let wayland = |name: &str| match name {
            "WAYLAND_DISPLAY" => Some("wayland-0".into()),
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "DISPLAY" => Some(":0".into()),
            "XAUTHORITY" => Some("/run/user/1000/.mutter-Xwaylandauth.AB12CD".into()),
            "XDG_CURRENT_DESKTOP" => Some("".into()),
            "XDG_DATA_DIRS" => Some("/usr/share:/var/lib/snapd/desktop".into()),
            _ => None,
        };
        let given: Vec<String> = super::linux_command(program, &args, &wayland)
            .unwrap()
            .iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            given,
            [
                "/usr/bin/env",
                "WAYLAND_DISPLAY=/run/user/1000/wayland-0",
                "DISPLAY=:0",
                "XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.AB12CD",
                "XDG_DATA_DIRS=/usr/share:/var/lib/snapd/desktop",
                "/opt/forensickle/forensickle",
                "--registry",
                "/srv/my registry",
            ]
        );
        // Over SSH, or on a server: nothing to draw on, so nothing to ask.
        assert!(super::linux_command(program, &args, &|_| None).is_none());
    }
}
