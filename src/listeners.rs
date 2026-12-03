//! Listening sockets opened by the process that started this one.
//!
//! macOS lets an unprivileged process bind a port below 1024 on all addresses
//! but not on one specific address. `authnz-launch` (src/bin) therefore binds
//! as root, drops to the service user, and runs the server with the TCP
//! listener on descriptor 3 and the UDP socket on 4, announced by `LISTEN_FDS=2`.
//!
//! Without `LISTEN_FDS` the server binds its own sockets. With it, anything
//! unexpected is an error: the server never falls back to binding elsewhere.

use std::io::{Error, Result};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

const TCP_FD: RawFd = 3;
const UDP_FD: RawFd = 4;

pub struct Inherited {
    pub tcp: TcpListener,
    pub udp: UdpSocket,
}

/// The sockets passed in for `addr` (`BIND_ADDRESS:PORT`), or `None` when
/// this process was started without any.
pub fn inherited(addr: &str) -> Result<Option<Inherited>> {
    match std::env::var("LISTEN_FDS") {
        Err(_) => Ok(None),
        Ok(count) if count == "2" => {
            let addr = addr
                .parse()
                .map_err(|e| Error::other(format!("LISTEN_FDS needs a numeric address: {e}")))?;
            from_fds(TCP_FD, UDP_FD, addr).map(Some)
        }
        Ok(count) => Err(Error::other(format!(
            "LISTEN_FDS is {count:?}, expected 2 (TCP, then UDP)"
        ))),
    }
}

/// Takes ownership of both descriptors once they are known to be the right
/// kind of socket, then checks that each is bound to `addr`.
fn from_fds(tcp: RawFd, udp: RawFd, addr: SocketAddr) -> Result<Inherited> {
    expect_type(tcp, libc::SOCK_STREAM, "TCP")?;
    expect_type(udp, libc::SOCK_DGRAM, "UDP")?;
    // SAFETY: both are open sockets (checked above) that the launcher left
    // for this process and nothing else here uses.
    let (tcp, udp) = unsafe { (TcpListener::from_raw_fd(tcp), UdpSocket::from_raw_fd(udp)) };
    for (kind, bound) in [("TCP", tcp.local_addr()?), ("UDP", udp.local_addr()?)] {
        if bound != addr {
            return Err(Error::other(format!(
                "inherited {kind} socket is bound to {bound}, expected {addr}"
            )));
        }
    }
    for fd in [tcp.as_raw_fd(), udp.as_raw_fd()] {
        // SAFETY: sets a flag on a descriptor owned above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(Error::last_os_error());
        }
    }
    tcp.set_nonblocking(true)?; // tokio requires it
    udp.set_nonblocking(true)?;
    Ok(Inherited { tcp, udp })
}

fn expect_type(fd: RawFd, wanted: libc::c_int, kind: &str) -> Result<()> {
    let mut found: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `found` and `len` are valid for writes of the sizes given; an
    // invalid descriptor is reported as an error.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut found).cast(),
            &mut len,
        )
    };
    if result != 0 {
        let e = Error::last_os_error();
        return Err(Error::other(format!("no {kind} socket on fd {fd}: {e}")));
    }
    if found != wanted {
        return Err(Error::other(format!("fd {fd} is not a {kind} socket")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    /// A TCP listener and a UDP socket on one free loopback port.
    fn pair() -> (TcpListener, UdpSocket, SocketAddr) {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr) {
                return (tcp, udp, addr);
            }
        }
    }

    #[tokio::test]
    async fn inherited_sockets_serve() {
        let (tcp, udp, addr) = pair();
        let sockets = from_fds(tcp.into_raw_fd(), udp.into_raw_fd(), addr).unwrap();
        let listener = tokio::net::TcpListener::from_std(sockets.tcp).unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        assert_eq!(client.unwrap().local_addr().unwrap(), accepted.unwrap().1);
        assert_eq!(sockets.udp.local_addr().unwrap(), addr);
    }

    #[test]
    fn a_socket_on_another_address_is_refused() {
        let (tcp, udp, addr) = pair();
        let expected = SocketAddr::new(addr.ip(), addr.port() ^ 1);
        assert!(from_fds(tcp.into_raw_fd(), udp.into_raw_fd(), expected).is_err());
    }

    #[test]
    fn swapped_or_missing_sockets_are_refused() {
        let (tcp, udp, addr) = pair();
        assert!(from_fds(udp.as_raw_fd(), tcp.as_raw_fd(), addr).is_err());
        assert!(from_fds(-1, udp.as_raw_fd(), addr).is_err());
    }
}
