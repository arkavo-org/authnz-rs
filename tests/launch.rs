//! `authnz-launch` hands its sockets to the program it runs.
#![cfg(unix)]

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn output(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output().unwrap().stdout;
    String::from_utf8(out).unwrap().trim().to_string()
}

#[test]
fn the_program_holds_both_sockets() {
    if output("id", "-u") == "0" || output("id", "-g") == "0" {
        return; // the launcher refuses to run anything as root
    }
    let addr: SocketAddr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // `sh` then `exec`, as a start script does.
    let mut child = Command::new(env!("CARGO_BIN_EXE_authnz-launch"))
        .args([&output("id", "-un"), &addr.to_string(), "/bin/sh", "-c"])
        .arg("echo \"$LISTEN_FDS $HOME\"; exec sleep 30")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let connected = loop {
        match TcpStream::connect(addr) {
            Ok(_) => break true,
            Err(_) if Instant::now() > deadline => break false,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    // Give the shell time to become `sleep`, which then holds the sockets.
    std::thread::sleep(Duration::from_millis(500));
    let still_connected = TcpStream::connect(addr).is_ok();
    let udp_in_use = UdpSocket::bind(addr).is_err();
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap().stdout;

    assert!(
        connected && still_connected,
        "TCP listener was not passed on"
    );
    assert!(udp_in_use, "UDP socket was not passed on");
    assert_eq!(String::from_utf8(out).unwrap(), "2 /var/empty\n");
}

#[test]
fn root_is_refused() {
    let out = Command::new(env!("CARGO_BIN_EXE_authnz-launch"))
        .args(["root", "127.0.0.1:0", "/usr/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("refusing to run as root"));
}

/// Needs root. Build it with `cargo test --test launch --no-run`, then run the
/// binary that names as `sudo <binary> --ignored`, so cargo never runs as root.
#[test]
#[ignore = "needs root"]
fn root_is_given_up() {
    let out = Command::new(env!("CARGO_BIN_EXE_authnz-launch"))
        .args(["nobody", "127.0.0.1:0", "/usr/bin/id"])
        .output()
        .unwrap();
    let ids = String::from_utf8(out.stdout).unwrap();
    assert!(ids.contains("(nobody)"), "{ids}");
    assert!(!ids.contains("euid=") && !ids.contains("egid="), "{ids}");
    assert!(!ids.contains("(root)") && !ids.contains("(wheel)"), "{ids}");
}
