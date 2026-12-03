//! Opens the server's port as root, then runs the server as another user.
//!
//!     authnz-launch <user> <address:port> <program> [argument...]
//!
//! For a port below 1024 on one specific address, which macOS reserves for
//! root. It binds TCP and UDP, gives up root for good, and replaces itself
//! with `program`, which finds the sockets on descriptors 3 and 4
//! (src/listeners.rs). It reads nothing from the network. If the address is
//! not up yet, or still in use, it exits with an error, and the service
//! manager starts it again.

use std::ffi::CString;
use std::io::{Error, Result};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{IntoRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [user, addr, program, rest @ ..] = args.as_slice() else {
        eprintln!("usage: authnz-launch <user> <address:port> <program> [argument...]");
        return ExitCode::from(2);
    };
    // Returns only on failure.
    let error = launch(user, addr, program, rest).unwrap_err();
    eprintln!("authnz-launch: {error}");
    ExitCode::FAILURE
}

fn launch(user: &str, addr: &str, program: &str, args: &[String]) -> Result<()> {
    let (uid, gid) = ids(user)?;
    if uid == 0 || gid == 0 {
        return Err(Error::other(format!("refusing to run as {user}")));
    }
    let addr: SocketAddr = addr
        .parse()
        .map_err(|e| Error::other(format!("{addr}: {e}")))?;
    let bind_error = |kind, e| Error::other(format!("cannot open {kind} {addr}: {e}"));
    let tcp = TcpListener::bind(addr).map_err(|e| bind_error("TCP", e))?;
    let udp = UdpSocket::bind(addr).map_err(|e| bind_error("UDP", e))?;
    pass_on(tcp.into_raw_fd(), udp.into_raw_fd())?;

    become_user(user, uid, gid)?;
    Err(Command::new(program)
        .args(args)
        .env("LISTEN_FDS", "2")
        .env("USER", user)
        .env("LOGNAME", user)
        .env("HOME", "/var/empty")
        .exec())
}

/// Switches from root to `user` for good, with that user's own groups.
///
/// Not `Command::uid`: std clears the group list after setting the group, and
/// on macOS the first entry of that list is the effective group.
fn become_user(user: &str, uid: u32, gid: u32) -> Result<()> {
    let name = CString::new(user)?;
    // SAFETY: plain calls on this single-threaded process; `name` is a valid
    // C string.
    unsafe {
        if libc::geteuid() == 0 {
            if libc::initgroups(name.as_ptr(), gid as _) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(Error::last_os_error());
            }
            if libc::setuid(0) == 0 {
                return Err(Error::other("root could be regained"));
            }
        }
        if (libc::getuid(), libc::geteuid()) != (uid, uid)
            || (libc::getgid(), libc::getegid()) != (gid, gid)
        {
            return Err(Error::other(format!("not running as {user}")));
        }
    }
    Ok(())
}

/// Puts the sockets on descriptors 3 and 4 and keeps them open across `exec`.
fn pass_on(tcp: RawFd, udp: RawFd) -> Result<()> {
    // Copy both out of the way first: either may already be on 3 or 4, and
    // `dup2` onto itself would leave it close-on-exec.
    let copies = [tcp, udp].map(|fd| unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) });
    for (copy, target) in copies.into_iter().zip([3, 4]) {
        // SAFETY: plain descriptor calls; a failed copy (-1) fails here too.
        if unsafe { libc::dup2(copy, target) } == -1 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

fn ids(user: &str) -> Result<(u32, u32)> {
    let name = CString::new(user)?;
    // SAFETY: `name` is a valid C string, and the result is read at once, in
    // a process with a single thread.
    unsafe {
        let entry = libc::getpwnam(name.as_ptr());
        if entry.is_null() {
            return Err(Error::other(format!("no such user: {user}")));
        }
        Ok(((*entry).pw_uid, (*entry).pw_gid))
    }
}
