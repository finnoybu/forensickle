//! Cancelling a read a thread is blocked in.
//!
//! A read from a failing disk, or from a file a driver is holding back, can
//! block for as long as the driver likes. Windows lets another thread
//! cancel it (`CancelSynchronousIo`): the read then fails at once. The
//! agent's watchdog uses this to stop work that has got no further (see the
//! agent's `watch`). Elsewhere there is no such thing, and this does
//! nothing.

/// A thread whose blocked reads can be cancelled from another.
pub struct ThreadHandle {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// The handle is only used to cancel the thread's reads, which Windows
// allows from any thread, and is closed once, on drop.
unsafe impl Send for ThreadHandle {}
unsafe impl Sync for ThreadHandle {}

impl ThreadHandle {
    /// The calling thread. `None` where reads cannot be cancelled.
    pub fn current() -> Option<ThreadHandle> {
        imp::current()
    }

    /// Cancels the read the thread is blocked in, if it is in one.
    pub fn cancel_io(&self) {
        #[cfg(windows)]
        win::cancel(self.handle);
    }
}

#[cfg(windows)]
impl Drop for ThreadHandle {
    fn drop(&mut self) {
        win::close(self.handle);
    }
}

#[cfg(windows)]
mod imp {
    pub fn current() -> Option<super::ThreadHandle> {
        super::win::current().map(|handle| super::ThreadHandle { handle })
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn current() -> Option<super::ThreadHandle> {
        None
    }
}

#[cfg(any(windows, forensickle_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use windows_sys::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    /// A real handle to the calling thread (its own is a stand-in that
    /// means "the thread using it").
    pub fn current() -> Option<HANDLE> {
        // SAFETY: duplicates this thread's pseudo-handle into a real one;
        // `handle` is a live local the call writes.
        unsafe {
            let mut handle: HANDLE = std::ptr::null_mut();
            let process = GetCurrentProcess();
            let ok = DuplicateHandle(
                process,
                GetCurrentThread(),
                process,
                &mut handle,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );
            (ok != 0).then_some(handle)
        }
    }

    pub fn cancel(handle: HANDLE) {
        // SAFETY: `handle` is a real thread handle, open until `close`.
        unsafe {
            CancelSynchronousIo(handle);
        }
    }

    pub fn close(handle: HANDLE) {
        // SAFETY: closed once, by the owner's drop.
        unsafe {
            CloseHandle(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_thread_can_be_named_where_reads_can_be_cancelled() {
        let handle = super::ThreadHandle::current();
        assert_eq!(handle.is_some(), cfg!(windows));
        if let Some(handle) = handle {
            // Nothing to cancel: harmless.
            handle.cancel_io();
        }
    }
}
