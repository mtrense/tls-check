//! End-to-end tests of the compiled binary: exit codes and output streams.

use std::process::{Command, Output};

fn tls_check(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tls-check")).args(args).output().expect("run tls-check binary")
}

#[test]
fn help_exits_0() {
    let out = tls_check(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage: tls-check"));
}

#[test]
fn invalid_port_exits_4_with_clear_message() {
    let out = tls_check(&["foo:bar"]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid port 'bar'"), "{err}");
}

#[test]
fn unreachable_target_exits_3() {
    // Port 1 (tcpmux) is closed on any sane test machine.
    let out = tls_check(&["--timeout", "2s", "127.0.0.1:1"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: connect: 127.0.0.1:1: "), "{err}");
}

#[test]
fn unimplemented_option_exits_3() {
    let out = tls_check(&["--full", "example.com"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "error: --full is not yet implemented");
}

#[test]
#[ignore = "needs internet access"]
fn live_quick_check() {
    let out = tls_check(&["example.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(matches!(out.status.code(), Some(0..=2)), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.starts_with("Target     example.com:443\n"), "{stdout}");
    assert!(stdout.contains("\nVersion    TLSv1."), "{stdout}");
}
