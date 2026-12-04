//! `tls-check` command-line front end: argument parsing, rendering and exit codes.
//!
//! Contains no TLS logic; everything is delegated to `tls-check-engine`.

use std::ffi::OsString;
use std::io::Write;

use clap::Parser;
use clap::error::ErrorKind;

pub mod args;
mod duration;
pub mod exit;

pub use args::Args;
pub use exit::Exit;

/// Runs `tls-check` with the given command line (including the program name),
/// writing regular output to `out` and diagnostics to `err`.
pub fn run<I, T>(command_line: I, out: &mut impl Write, err: &mut impl Write) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args = match Args::try_parse_from(command_line) {
        Ok(args) => args,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            // Output errors (e.g. closed pipe) are deliberately ignored here and below:
            // there is nowhere left to report them.
            let _ = write!(out, "{}", e.render());
            return Exit::Ok;
        }
        Err(e) => {
            let _ = write!(err, "{}", e.render());
            return Exit::Usage;
        }
    };
    if let Err(msg) = args.validate() {
        let _ = writeln!(err, "error: {msg}");
        return Exit::Usage;
    }

    let _ = writeln!(err, "error: checking {} is not yet implemented", args.target);
    Exit::CheckFailed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_capture(args: &[&str]) -> (Exit, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run(std::iter::once("tls-check").chain(args.iter().copied()), &mut out, &mut err);
        (exit, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn help_goes_to_stdout_with_exit_0() {
        let (exit, out, err) = run_capture(&["--help"]);
        assert_eq!(exit, Exit::Ok);
        assert!(
            out.starts_with("Inspect the TLS setup of live systems\n\nUsage: tls-check [OPTIONS] <TARGET>"),
            "{out}"
        );
        assert!(out.contains("--starttls <PROTO>"), "{out}");
        assert_eq!(err, "");
    }

    #[test]
    fn version_goes_to_stdout_with_exit_0() {
        let (exit, out, _) = run_capture(&["--version"]);
        assert_eq!(exit, Exit::Ok);
        assert_eq!(out.trim(), format!("tls-check {}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn usage_errors_exit_4() {
        for args in [&["foo:bar"][..], &[], &["--bogus", "x"], &["--quick", "--full", "x"]] {
            let (exit, out, err) = run_capture(args);
            assert_eq!(exit, Exit::Usage, "{args:?}");
            assert_eq!(out, "");
            assert!(err.starts_with("error: "), "{err}");
        }
    }

    #[test]
    fn invalid_target_is_explained() {
        let (_, _, err) = run_capture(&["foo:bar"]);
        assert!(err.contains("invalid port 'bar': expected a number between 1 and 65535"), "{err}");
    }

    #[test]
    fn semantic_validation_errors_exit_4() {
        let (exit, _, err) = run_capture(&["--warn-days", "1", "x"]);
        assert_eq!(exit, Exit::Usage);
        assert_eq!(err.trim(), "error: --warn-days (1) must be greater than --crit-days (3)");
    }

    #[test]
    fn valid_invocation_is_not_yet_implemented() {
        let (exit, out, err) = run_capture(&["example.com"]);
        assert_eq!(exit, Exit::CheckFailed);
        assert_eq!(out, "");
        assert_eq!(err.trim(), "error: checking example.com:443 is not yet implemented");
    }
}
