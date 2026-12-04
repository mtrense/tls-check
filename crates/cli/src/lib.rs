//! `tls-check` command-line front end: argument parsing, rendering and exit codes.
//!
//! Contains no TLS logic; everything is delegated to `tls-check-engine`.

use std::ffi::OsString;
use std::io::Write;

use clap::Parser;
use clap::error::ErrorKind;
use tls_check_engine::{CheckError, ExpiryThresholds, Options};
use tls_check_model::{Report, Target};

pub mod args;
mod duration;
pub mod exit;
mod render;

pub use args::Args;
pub use exit::Exit;

/// Runs `tls-check` with the given command line (including the program name),
/// writing regular output to `out` and diagnostics to `err`.
///
/// Human output is colored when the process's stdout supports it (a terminal, `NO_COLOR` unset or
/// `0`, `TERM` not `dumb`; `FORCE_COLOR`/`CLICOLOR_FORCE` force it) and `--no-color` is not given.
pub fn run<I, T>(command_line: I, out: &mut impl Write, err: &mut impl Write) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let terminal_color = supports_color::on(supports_color::Stream::Stdout).is_some();
    run_with(command_line, out, err, terminal_color, tls_check_engine::quick_blocking)
}

/// [`run`] with color support and the check itself injected, so tests need no terminal or network.
fn run_with<I, T>(
    command_line: I,
    out: &mut impl Write,
    err: &mut impl Write,
    terminal_color: bool,
    check: impl FnOnce(&Target, &Options) -> Result<Report, CheckError>,
) -> Exit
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

    if let Some(option) = args.unimplemented_option() {
        let _ = writeln!(err, "error: {option} is not yet implemented");
        return Exit::CheckFailed;
    }

    let options = Options {
        timeout: args.timeout,
        expiry: ExpiryThresholds { warn_days: args.warn_days, crit_days: args.crit_days },
        ca_file: args.ca_file.clone(),
    };
    match check(&args.target, &options) {
        Ok(report) => {
            let _ = render::human(&report, terminal_color && !args.no_color, out);
            Exit::from_worst_severity(report.worst_severity())
        }
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            Exit::CheckFailed
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tls_check_engine::TrustStoreError;
    use tls_check_model::{Finding, Severity};
    use tls_check_net::DnsError;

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
    fn unimplemented_options_exit_3() {
        let (exit, out, err) = run_capture(&["--json", "example.com"]);
        assert_eq!(exit, Exit::CheckFailed);
        assert_eq!(out, "");
        assert_eq!(err.trim(), "error: --json is not yet implemented");
    }

    fn check_capture(
        args: &[&str],
        check: impl FnOnce(&Target, &Options) -> Result<Report, CheckError>,
    ) -> (Exit, String, String) {
        check_capture_with_terminal(args, false, check)
    }

    fn check_capture_with_terminal(
        args: &[&str],
        terminal_color: bool,
        check: impl FnOnce(&Target, &Options) -> Result<Report, CheckError>,
    ) -> (Exit, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let command_line = std::iter::once("tls-check").chain(args.iter().copied());
        let exit = run_with(command_line, &mut out, &mut err, terminal_color, check);
        (exit, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn colors_follow_terminal_support_and_no_color_flag() {
        for (args, terminal_color, colored) in [
            (&["example.com"][..], true, true),
            (&["example.com"], false, false),
            (&["--no-color", "example.com"], true, false),
            (&["--no-color", "example.com"], false, false),
        ] {
            let (_, out, _) =
                check_capture_with_terminal(args, terminal_color, |_, _| Ok(report_with(&[Severity::Warn])));
            assert_eq!(out.contains('\x1b'), colored, "{args:?} terminal_color={terminal_color}: {out:?}");
        }
    }

    fn report_with(severities: &[Severity]) -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.findings = severities.iter().map(|&s| Finding::new("test.id", s, "Test finding")).collect();
        report
    }

    #[test]
    fn passes_target_and_timeout_to_the_check() {
        let (exit, out, err) =
            check_capture(&["--timeout", "750ms", "example.com:8443"], |target, options| {
                assert_eq!(*target, "example.com:8443".parse().unwrap());
                assert_eq!(options.timeout, Duration::from_millis(750));
                assert_eq!(options.expiry, ExpiryThresholds::default());
                assert_eq!(options.ca_file, None);
                Ok(report_with(&[]))
            });
        assert_eq!(exit, Exit::Ok);
        assert_eq!(out, "Connection\n  Target       example.com:443\n\nFindings\n  No findings\n");
        assert_eq!(err, "");
    }

    #[test]
    fn passes_expiry_thresholds_to_the_check() {
        let (exit, _, _) =
            check_capture(&["--warn-days", "30", "--crit-days", "7", "example.com"], |_, options| {
                assert_eq!(options.expiry, ExpiryThresholds { warn_days: Some(30), crit_days: Some(7) });
                Ok(report_with(&[]))
            });
        assert_eq!(exit, Exit::Ok);
    }

    #[test]
    fn passes_ca_file_to_the_check() {
        let (exit, _, _) = check_capture(&["--ca-file", "ca.pem", "example.com"], |_, options| {
            assert_eq!(options.ca_file.as_deref(), Some(std::path::Path::new("ca.pem")));
            Ok(report_with(&[]))
        });
        assert_eq!(exit, Exit::Ok);
    }

    #[test]
    fn unusable_ca_file_exits_3() {
        let (exit, _, err) = check_capture(&["--ca-file", "ca.pem", "example.com"], |_, _| {
            Err(CheckError::TrustStore(TrustStoreError::NoCertificates { path: "ca.pem".into() }))
        });
        assert_eq!(exit, Exit::CheckFailed);
        assert_eq!(err, "error: --ca-file ca.pem: no certificates found\n");
    }

    #[test]
    fn exit_code_follows_worst_severity() {
        for (severities, expected) in [
            (&[Severity::Ok, Severity::Info][..], Exit::Ok),
            (&[Severity::Info, Severity::Warn], Exit::Warn),
            (&[Severity::Crit, Severity::Warn], Exit::Crit),
        ] {
            let (exit, out, _) = check_capture(&["example.com"], |_, _| Ok(report_with(severities)));
            assert_eq!(exit, expected, "{severities:?}");
            assert!(out.contains("Test finding (test.id)"), "{out}");
        }
    }

    #[test]
    fn check_errors_exit_3_with_message() {
        let (exit, out, err) = check_capture(&["nope.example"], |_, _| {
            Err(CheckError::Dns(DnsError::NxDomain { name: "nope.example".into() }))
        });
        assert_eq!(exit, Exit::CheckFailed);
        assert_eq!(out, "");
        assert_eq!(err, "error: DNS: 'nope.example' does not exist (NXDOMAIN)\n");
    }

    #[test]
    fn usage_errors_do_not_run_the_check() {
        let (exit, _, _) = check_capture(&["--json", "x"], |_, _| panic!("must not run"));
        assert_eq!(exit, Exit::CheckFailed);
        let (exit, _, _) = check_capture(&["--warn-days", "1", "x"], |_, _| panic!("must not run"));
        assert_eq!(exit, Exit::Usage);
    }
}
