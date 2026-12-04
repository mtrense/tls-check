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
fn not_yet_implemented_exits_3() {
    let out = tls_check(&["example.com"]);
    assert_eq!(out.status.code(), Some(3));
}
