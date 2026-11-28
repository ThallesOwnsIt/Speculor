//! Signals. Ctrl-C or SIGTERM stops, so a learning session still writes its
//! result and enforcing detaches cleanly. While enforcing, the operator also
//! steers the running process (ADR 0006):
//!
//! - SIGHUP reloads the policy file;
//! - SIGUSR1 stops cutting the creation of user namespaces at once, keeping
//!   the operations cut inside them;
//! - SIGUSR2 cuts creation again.
//!
//! Sending a signal to the agent takes root, so only the administrator can
//! relax a cut; nothing an unprivileged process does can.

// sigaction has no std wrapper. The handlers only store to atomics, which is
// async-signal-safe.
#![allow(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);
static RELAX: AtomicBool = AtomicBool::new(false);
static RESTORE: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

extern "C" fn on_control(sig: libc::c_int) {
    match sig {
        libc::SIGHUP => RELOAD.store(true, Ordering::Relaxed),
        libc::SIGUSR1 => RELAX.store(true, Ordering::Relaxed),
        libc::SIGUSR2 => RESTORE.store(true, Ordering::Relaxed),
        _ => {}
    }
}

fn handle(sigs: &[libc::c_int], handler: extern "C" fn(libc::c_int)) -> io::Result<()> {
    for &sig in sigs {
        // SAFETY: a zeroed sigaction is valid (empty mask, no flags); the
        // handler has the signature sigaction expects without SA_SIGINFO.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = handler as usize;
        // SAFETY: `sa` is initialised and outlives the call.
        if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Installs handlers for SIGINT and SIGTERM. Without `SA_RESTART`, a
/// blocking poll returns early, so the loop notices promptly.
pub fn install() -> io::Result<()> {
    handle(&[libc::SIGINT, libc::SIGTERM], on_stop)
}

/// Also handles SIGHUP, SIGUSR1 and SIGUSR2 (enforcing only).
pub fn install_control() -> io::Result<()> {
    install()?;
    handle(&[libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2], on_control)
}

pub fn requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// A SIGHUP arrived since the last call.
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::Relaxed)
}

/// A SIGUSR1 arrived since the last call.
pub fn take_relax() -> bool {
    RELAX.swap(false, Ordering::Relaxed)
}

/// A SIGUSR2 arrived since the last call.
pub fn take_restore() -> bool {
    RESTORE.swap(false, Ordering::Relaxed)
}
