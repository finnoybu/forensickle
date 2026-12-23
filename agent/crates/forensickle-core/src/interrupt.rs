//! Ctrl-C at the command line, taken as a request to stop and not as the
//! end of the process.
//!
//! A collection ended where it stands leaves an unfinished package and
//! its working files behind. One asked to stop finishes the artifacts
//! under way, writes a package of what it has, marked as stopped, and
//! takes its working files with it. So the first Ctrl-C sets a flag the
//! collection looks at between artifacts, and the second ends the process
//! as Ctrl-C ordinarily does, for when the first is not soon enough.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

static ASKED: AtomicBool = AtomicBool::new(false);
static WATCHING: AtomicBool = AtomicBool::new(false);
/// Whether the window being closed is waited on (see `watch_with_close`),
/// and whether what it waits for is done.
static CLOSE_WAITS: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicBool = AtomicBool::new(false);

/// Starts taking Ctrl-C as a request to stop, and gives the flag that is
/// set when it is pressed. Asked for again, gives the same flag.
pub fn watch() -> &'static AtomicBool {
    if !WATCHING.swap(true, SeqCst) {
        imp::install();
    }
    &ASKED
}

/// As `watch`, for work that is short to stop and has something to put
/// away when it does: the flag is also set when the console window is
/// closed, and the process is then held for a few seconds, until
/// `finished` is called, so that the putting away is done. Windows allows
/// no longer than that. Elsewhere a terminal that closes hangs the process
/// up, and that, or being asked to end, sets the flag the same way; the
/// process is not ended for it, so it is not held.
pub fn watch_with_close() -> &'static AtomicBool {
    CLOSE_WAITS.store(true, SeqCst);
    let flag = watch();
    imp::install_close();
    flag
}

/// Says that what was to be done after the flag was set is done, to
/// whoever is holding the process for it.
pub fn finished() {
    FINISHED.store(true, SeqCst);
}

/// What the handler does when the window is closed: sets the flag and
/// waits, for at most `limit`, to be told the work is put away.
#[cfg_attr(not(windows), allow(dead_code))]
fn closing(limit: std::time::Duration) {
    if !CLOSE_WAITS.load(SeqCst) {
        return;
    }
    ASKED.store(true, SeqCst);
    let began = std::time::Instant::now();
    while !FINISHED.load(SeqCst) && began.elapsed() < limit {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// What the handler does with a Ctrl-C: true the first time, when it has
/// been taken as a request to stop, and false after, when the process
/// should end as it ordinarily would.
fn asked() -> bool {
    !ASKED.swap(true, SeqCst)
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
    };

    /// Windows calls this on a thread of its own. What it returns says
    /// whether the event was dealt with; if not, the process is ended.
    unsafe extern "system" fn handler(kind: u32) -> i32 {
        match kind {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => i32::from(super::asked()),
            // The console closing, a logoff, a shutdown: not ours to
            // stop, and the process ends when this returns. Windows gives
            // five seconds; four are waited for work to be put away.
            _ => {
                super::closing(std::time::Duration::from_secs(4));
                0
            }
        }
    }

    pub fn install() {
        // SAFETY: `handler` is a function of the signature asked for, and
        // lives as long as the process.
        unsafe {
            SetConsoleCtrlHandler(Some(handler), 1);
        }
    }

    /// The handler above already sees the console closing.
    pub fn install_close() {}
}

#[cfg(unix)]
mod imp {
    /// Run by the system in the middle of whatever the process was doing,
    /// so it does only what is safe there: sets a flag, and puts the
    /// ordinary handling back so that a second Ctrl-C ends the process.
    extern "C" fn handler(_: libc::c_int) {
        super::asked();
        // SAFETY: `signal` may be called from a signal handler.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
    }

    pub fn install() {
        // SAFETY: `handler` is a function of the signature asked for, and
        // lives as long as the process.
        unsafe {
            libc::signal(libc::SIGINT, handler as *const () as libc::sighandler_t);
        }
    }

    /// A hang-up (the terminal closed) or a request to end: the flag is
    /// set, every time, and the process goes on to put its work away.
    extern "C" fn closed(_: libc::c_int) {
        super::ASKED.store(true, super::SeqCst);
    }

    pub fn install_close() {
        // SAFETY: as in `install`.
        unsafe {
            libc::signal(libc::SIGHUP, closed as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, closed as *const () as libc::sighandler_t);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn install() {}
    pub fn install_close() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_request_is_taken_and_the_second_is_not() {
        // The flag is the process's own, so this is the one test of it.
        let flag = watch();
        assert!(std::ptr::eq(flag, watch()));
        assert!(!flag.load(SeqCst));
        assert!(asked());
        assert!(flag.load(SeqCst));
        assert!(!asked());
        ASKED.store(false, SeqCst);

        // The window closing is not waited on unless asked for; asked
        // for, it sets the flag and waits until the work is put away.
        closing(std::time::Duration::from_secs(30));
        assert!(!flag.load(SeqCst));
        watch_with_close();
        let waiting = std::thread::spawn(|| closing(std::time::Duration::from_secs(30)));
        while !flag.load(SeqCst) {
            std::thread::yield_now();
        }
        finished();
        waiting.join().unwrap();
        for state in [&ASKED, &CLOSE_WAITS, &FINISHED] {
            state.store(false, SeqCst);
        }
    }
}
