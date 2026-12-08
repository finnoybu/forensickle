//! Stopping work that has stopped getting anywhere.
//!
//! A collection must finish on any machine. One file on a failing disk, a
//! read that never returns, or a parser that has lost its way in a damaged
//! file must not hold up the rest. Slow work that is getting somewhere is
//! never stopped: a file table of millions of records takes as long as it
//! takes. So each piece of work counts its progress (bytes read, entries
//! made) and a watchdog stops a piece whose count has not moved for the
//! stall limit.
//!
//! A piece of work is a `Watch`. The threads doing it join it; readers made
//! on them are `Watched`, and count each read; a parser's entries are
//! counted as they are handed over. When a watch is stopped:
//!   - a `Watched` reader fails its next read with a stall error;
//!   - on Windows, a read the thread is blocked in is cancelled
//!     (`CancelSynchronousIo`), so it fails at once instead of never;
//!   - whoever reads the error says in the artifact's outcome what was
//!     stopped and how far it had got. What was gathered before is kept.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use forensickle_core::threads::ThreadHandle;

/// One piece of work being watched.
pub struct Watch {
    /// What it is, for the error it is stopped with.
    what: String,
    limit: Duration,
    moved: AtomicU64,
    stopped: AtomicBool,
    /// Its threads, to cancel a read one is blocked in.
    threads: Mutex<Vec<ThreadHandle>>,
}

/// The error a stopped piece of work fails with.
#[derive(Debug)]
pub struct Stalled {
    pub what: String,
    pub limit: Duration,
}

impl std::fmt::Display for Stalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stopped: {} {STALL_MARK} {} s",
            self.what,
            self.limit.as_secs()
        )
    }
}

impl std::error::Error for Stalled {}

/// Words every note about stopped work holds, to find such notes by.
pub const STALL_MARK: &str = "had got no further for";

thread_local! {
    /// The watch the work on this thread counts towards.
    static CURRENT: std::cell::RefCell<Option<Arc<Watch>>> = const { std::cell::RefCell::new(None) };
}

/// The watch the calling thread's work counts towards, if any.
pub fn current() -> Option<Arc<Watch>> {
    CURRENT.with(|current| current.borrow().clone())
}

/// Makes `watch` the calling thread's current watch until the guard is
/// dropped; the one before is then current again.
pub fn set_current(watch: &Arc<Watch>) -> CurrentGuard {
    let before = CURRENT.with(|current| current.replace(Some(watch.clone())));
    CurrentGuard { before }
}

pub struct CurrentGuard {
    before: Option<Arc<Watch>>,
}

impl Drop for CurrentGuard {
    fn drop(&mut self) {
        let before = self.before.take();
        CURRENT.with(|current| *current.borrow_mut() = before);
    }
}

/// Notes that the calling thread's work is still getting somewhere, for
/// work that is waiting on something with a limit of its own (a program
/// it runs, say).
pub fn keep_alive() {
    if let Some(watch) = current() {
        watch.moved();
    }
}

/// Wraps a reader so that its reads count towards the calling thread's
/// current watch, if it has one.
pub fn watched(reader: Box<dyn Read>) -> Box<dyn Read> {
    match current() {
        Some(watch) => Box::new(watch.reader(reader)),
        None => reader,
    }
}

/// Something written to, each write to which counts as the calling
/// thread's work getting somewhere. A large source going slowly into the
/// package is not stuck while its blocks keep landing.
pub struct Moving<W> {
    inner: W,
}

impl<W> Moving<W> {
    pub fn new(inner: W) -> Self {
        Moving { inner }
    }

    /// What is written to.
    pub fn get_ref(&self) -> &W {
        &self.inner
    }
}

impl<W: io::Write> io::Write for Moving<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        if written > 0 {
            keep_alive();
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: io::Seek> io::Seek for Moving<W> {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

/// Whether an error is a stopped piece of work.
#[cfg(test)]
pub fn is_stall(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Stalled>())
}

impl Watch {
    /// Starts watching a piece of work, joined by the calling thread.
    pub fn start(what: impl Into<String>, limit: Duration) -> Arc<Watch> {
        let watch = Arc::new(Watch {
            what: what.into(),
            limit,
            moved: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            threads: Mutex::new(Vec::new()),
        });
        watch.join_here();
        watchdog()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Seen {
                watch: Arc::downgrade(&watch),
                count: 0,
                since: Instant::now(),
            });
        watch
    }

    /// Adds the calling thread to the threads doing this work.
    pub fn join_here(&self) {
        if let Some(handle) = ThreadHandle::current() {
            self.threads
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(handle);
        }
    }

    /// Notes that the work got somewhere.
    pub fn moved(&self) {
        self.moved.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// The error the work is stopped with.
    pub fn stall(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            Stalled {
                what: self.what.clone(),
                limit: self.limit,
            },
        )
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        for thread in self
            .threads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            thread.cancel_io();
        }
    }

    /// A reader that counts each read as progress and fails once the work
    /// is stopped.
    pub fn reader<R: Read>(self: &Arc<Self>, inner: R) -> Watched<R> {
        Watched {
            inner,
            watch: self.clone(),
        }
    }
}

/// A reader whose reads count as progress of a `Watch`.
pub struct Watched<R> {
    inner: R,
    watch: Arc<Watch>,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.watch.stopped() {
            return Err(self.watch.stall());
        }
        match self.inner.read(buf) {
            // A read cancelled because the work was stopped says so.
            Err(_) if self.watch.stopped() => Err(self.watch.stall()),
            Err(e) => Err(e),
            Ok(n) => {
                self.watch.moved();
                Ok(n)
            }
        }
    }
}

/// What the watchdog knows of one watch.
struct Seen {
    watch: std::sync::Weak<Watch>,
    count: u64,
    since: Instant,
}

/// The watches being watched, and the thread that watches them, started
/// the first time anything is watched.
fn watchdog() -> &'static Mutex<Vec<Seen>> {
    static WATCHED: OnceLock<Mutex<Vec<Seen>>> = OnceLock::new();
    WATCHED.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("forensickle-watchdog".into())
            .spawn(|| loop {
                std::thread::sleep(Duration::from_millis(250));
                let mut watched = watchdog().lock().unwrap_or_else(|p| p.into_inner());
                // A watch no one holds any more is done with.
                watched.retain(|seen| seen.watch.strong_count() > 0);
                for seen in watched.iter_mut() {
                    let Some(watch) = seen.watch.upgrade() else {
                        continue;
                    };
                    let count = watch.moved.load(Ordering::Relaxed);
                    if count != seen.count {
                        seen.count = count;
                        seen.since = Instant::now();
                    } else if !watch.stopped() && seen.since.elapsed() >= watch.limit {
                        watch.stop();
                    }
                }
            });
        Mutex::new(Vec::new())
    })
}

/// What work run with `run_watched` came to.
pub enum Parsed<T> {
    /// It finished, with this.
    Done(T),
    /// It handed over nothing for the watch's limit, and was left.
    Stalled(io::Error),
    /// It stopped without an answer (it panicked).
    Failed,
}

/// Runs `work` on a thread of its own and takes what it hands over on this
/// one, with `take`. `work` is given a function to hand over with, which
/// fails once the work is stopped. The work is stopped if nothing is
/// handed over, and it does not finish, for the watch's limit; it is then
/// left to itself (a parser cannot be stopped from outside, and one that
/// has lost its way may never stop) and what it hands over after is
/// dropped. What was taken before is kept.
pub fn run_watched<V, T, E>(
    watch: &Arc<Watch>,
    work: impl FnOnce(&mut dyn FnMut(V) -> Result<(), E>) -> T + Send + 'static,
    stopped: impl Fn() -> E + Send + 'static,
    take: &mut dyn FnMut(V) -> io::Result<()>,
) -> io::Result<Parsed<T>>
where
    V: Send + 'static,
    T: Send + 'static,
{
    enum Message<V, T> {
        Entry(V),
        Done(T),
    }
    // A few entries may wait to be taken; the work waits past that.
    let (hand, given) = std::sync::mpsc::sync_channel::<Message<V, T>>(256);
    let worker_watch = watch.clone();
    let worker = std::thread::Builder::new()
        .name("forensickle-parse".into())
        .spawn(move || {
            worker_watch.join_here();
            let entries = hand.clone();
            let mut give = |value: V| -> Result<(), E> {
                if worker_watch.stopped() {
                    return Err(stopped());
                }
                entries.send(Message::Entry(value)).map_err(|_| stopped())
            };
            let result = work(&mut give);
            let _ = hand.send(Message::Done(result));
        });
    if worker.is_err() {
        return Ok(Parsed::Failed);
    }
    let tick = Duration::from_millis(250);
    loop {
        match given.recv_timeout(tick) {
            Ok(Message::Entry(value)) => {
                watch.moved();
                take(value)?;
            }
            Ok(Message::Done(result)) => return Ok(Parsed::Done(result)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // The work this waits for is watched here; whatever this
                // thread's own work is, it is not stuck while it waits.
                keep_alive();
                if watch.stopped() {
                    return Ok(Parsed::Stalled(watch.stall()));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(Parsed::Failed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writing_that_is_slow_but_moving_is_not_stopped() {
        use std::io::Write;
        let watch = Watch::start("writing a test file", Duration::from_millis(600));
        let _current = set_current(&watch);
        // Each block takes 200 ms to land; ten of them take far longer
        // than the limit, and nothing is read or made meanwhile.
        struct Slow(Vec<u8>);
        impl Write for Slow {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(200));
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut out = Moving::new(Slow(Vec::new()));
        for _ in 0..10 {
            out.write_all(&[7; 16]).unwrap();
        }
        assert_eq!(out.get_ref().0.len(), 160);
        assert!(!watch.stopped());
        // The same wait with nothing written is a stall.
        std::thread::sleep(Duration::from_millis(1500));
        assert!(watch.stopped());
    }

    #[test]
    fn work_that_gets_nowhere_is_stopped_and_work_that_moves_is_not() {
        let watch = Watch::start("reading a test file", Duration::from_millis(600));
        // Slow but moving: a read every 200 ms for 1.5 s is never stopped.
        struct Slow(u32);
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Ok(0);
                }
                self.0 -= 1;
                std::thread::sleep(Duration::from_millis(200));
                buf[0] = 1;
                Ok(1)
            }
        }
        let mut all = Vec::new();
        watch.reader(Slow(7)).read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), 7);
        assert!(!watch.stopped());
        // Then nothing at all for longer than the limit.
        std::thread::sleep(Duration::from_millis(1500));
        assert!(watch.stopped());
        let error = watch.reader(&b"more"[..]).read(&mut [0; 4]).unwrap_err();
        assert!(is_stall(&error));
        assert!(error
            .to_string()
            .contains("reading a test file had got no further"));
    }

    #[test]
    fn a_parser_that_hands_over_nothing_more_is_left_and_what_it_gave_is_kept() {
        let watch = Watch::start("parsing a test file", Duration::from_millis(500));
        let mut taken = Vec::new();
        let parsed = run_watched(
            &watch,
            |give: &mut dyn FnMut(u32) -> Result<(), String>| {
                give(1)?;
                give(2)?;
                // Lost its way: never returns.
                loop {
                    std::thread::sleep(Duration::from_millis(50));
                }
                #[allow(unreachable_code)]
                Ok::<(), String>(())
            },
            || "stopped".to_string(),
            &mut |value| {
                taken.push(value);
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(parsed, Parsed::Stalled(ref e) if is_stall(e)));
        assert_eq!(taken, [1, 2]);

        let watch = Watch::start("parsing another", Duration::from_secs(5));
        let mut count = 0;
        let parsed = run_watched(
            &watch,
            |give: &mut dyn FnMut(u32) -> Result<(), String>| {
                for n in 0..1000 {
                    give(n)?;
                }
                Ok::<u32, String>(1000)
            },
            || "stopped".to_string(),
            &mut |_| {
                count += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(parsed, Parsed::Done(Ok(1000))));
        assert_eq!(count, 1000);

        let parsed = run_watched(
            &Watch::start("a parser that falls over", Duration::from_secs(5)),
            |_: &mut dyn FnMut(u32) -> Result<(), String>| -> Result<(), String> {
                panic!("fell over")
            },
            || "stopped".to_string(),
            &mut |_| Ok(()),
        )
        .unwrap();
        assert!(matches!(parsed, Parsed::Failed));
    }
}
