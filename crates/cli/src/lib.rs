//! `tls-check` command-line front end: argument parsing, rendering and exit codes.
//!
//! Contains no TLS logic; everything is delegated to `tls-check-engine`.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::time::Duration;

use clap::Parser;
use clap::error::ErrorKind;
use tls_check_engine::{CheckError, ExpiryThresholds, Options, Sni};
use tls_check_model::{Catalog, Check, Mode, Report, Target};

pub mod args;
#[cfg(test)] // the code runs in build.rs; included here for its tests
mod build_info;
mod duration;
pub mod exit;
mod progress;
mod render;

pub use args::Args;
pub use exit::Exit;

/// Runs `tls-check` with the given command line (including the program name),
/// writing regular output to `out` and diagnostics to `err`.
///
/// Human output is colored when the process's stdout supports it (a terminal, `NO_COLOR` unset or
/// `0`, `TERM` not `dumb`; `FORCE_COLOR`/`CLICOLOR_FORCE` force it) and `--no-color` is not given.
/// Live progress goes to `err` when stderr is a terminal (`TERM` not `dumb`) or `--progress` is given,
/// unless `--no-progress` is.
pub fn run<I, T>(command_line: I, out: &mut impl Write, err: &mut (impl Write + Send)) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let console = Console {
        stdout_color: supports_color::on(supports_color::Stream::Stdout).is_some(),
        stderr_terminal: std::io::stderr().is_terminal()
            && std::env::var_os("TERM").is_none_or(|t| t != "dumb"),
        stderr_color: supports_color::on(supports_color::Stream::Stderr).is_some(),
        progress_interval: None,
    };
    run_with(command_line, out, err, console, tls_check_engine::quick_blocking)
}

/// What the process's output streams support; injected so tests need no terminal.
#[derive(Debug, Clone, Copy, Default)]
struct Console {
    stdout_color: bool,
    /// Stderr is a terminal that understands cursor control.
    stderr_terminal: bool,
    stderr_color: bool,
    /// Progress redraw interval; `None` for the defaults ([`PROGRESS_INTERVAL`], [`PLAIN_PROGRESS_INTERVAL`]).
    progress_interval: Option<Duration>,
}

/// Progress redraw interval on a terminal.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Progress update interval without a terminal (`--progress`): each change is a new line.
const PLAIN_PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

/// `--progress` / `--no-progress`: how to show progress, if at all.
fn progress_style(args: &Args, console: Console) -> Option<progress::Style> {
    if args.no_progress || !(args.progress || console.stderr_terminal) {
        return None;
    }
    let interactive = console.stderr_terminal;
    let default = if interactive { PROGRESS_INTERVAL } else { PLAIN_PROGRESS_INTERVAL };
    Some(progress::Style {
        interactive,
        color: interactive && console.stderr_color && !args.no_color,
        interval: console.progress_interval.unwrap_or(default),
    })
}

/// [`run`] with the console and the check itself injected, so tests need no terminal or network.
fn run_with<I, T>(
    command_line: I,
    out: &mut impl Write,
    err: &mut (impl Write + Send),
    console: Console,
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
    if args.list_checks {
        let _ = list_checks(&args, console.stdout_color && !args.no_color, out);
        return Exit::Ok;
    }
    let Some(target) = args.target.clone() else {
        unreachable!("clap requires a target without --list-checks");
    };
    if let Err(msg) = args.validate() {
        let _ = writeln!(err, "error: {msg}");
        return Exit::Usage;
    }

    let mut options = Options {
        timeout: args.timeout,
        expiry: ExpiryThresholds { warn_days: args.warn_days, crit_days: args.crit_days },
        ca_file: args.ca_file.clone(),
        sni: match (&args.sni, args.no_sni) {
            (Some(name), _) => Sni::Name(name.clone()),
            (None, true) => Sni::None,
            (None, false) => Sni::Target,
        },
        ip: args.ip,
        family: args.family(),
        all_ips: args.all_ips,
        full: args.full,
        max_connections: args.max_connections,
        alpn: args.alpn_protocols(),
        client_cert: args.client_cert_files(),
        starttls: args.starttls_mode(),
        ehlo_name: args.starttls_ehlo.clone(),
        policy: args.policy(),
        progress: None,
    };
    let style = progress_style(&args, console);
    let result = progress::with_progress(style, &target.to_string(), err, |sink| {
        options.progress = sink;
        check(&target, &options)
    });
    match result {
        Ok(report) => {
            let _ = if args.json {
                render::json(&report, out)
            } else {
                render::human(&report, console.stdout_color && !args.no_color, out)
            };
            Exit::from_worst_severity(report.worst_severity())
        }
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            if args.json {
                let _ = render::json_error(&target, &e, out);
            }
            Exit::CheckFailed
        }
    }
}

/// `--list-checks`: the catalog entries that can trigger with `--quick`/`--full` (both without either) and
/// `--offline`, as a table or (`--json`) a [`Catalog`].
fn list_checks(args: &Args, color: bool, out: &mut impl Write) -> std::io::Result<()> {
    let mode = match (args.quick, args.full) {
        (true, _) => Some(Mode::Quick),
        (_, true) => Some(Mode::Full),
        _ => None,
    };
    let online = !args.offline;
    let checks: Vec<_> =
        Check::all().filter(|c| mode.map_or(online || !c.online, |mode| c.runs_in(mode, online))).collect();
    if args.json {
        serde_json::to_writer_pretty(&mut *out, &Catalog::new(checks))?;
        return writeln!(out);
    }
    let flags = [(args.quick, "--quick"), (args.full, "--full"), (args.offline, "--offline")];
    let filters: Vec<_> = flags.iter().filter(|(set, _)| *set).map(|&(_, flag)| flag).collect();
    render::checks(&checks, &filters, color, out)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tls_check_engine::{ClientCertFiles, Family, StartTlsMode, TrustStoreError};
    use tls_check_model::{Finding, FindingId, Severity};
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
            out.starts_with(
                "Inspect the TLS setup of live systems\n\nUsage: tls-check [OPTIONS] <TARGET>\n       tls-check \
                 --list-checks [--quick | --full] [--offline] [--json]\n"
            ),
            "{out}"
        );
        assert!(out.contains("--starttls <PROTO>"), "{out}");
        assert_eq!(err, "");
    }

    #[test]
    fn version_goes_to_stdout_with_exit_0() {
        let (exit, out, _) = run_capture(&["--version"]);
        assert_eq!(exit, Exit::Ok);
        assert_eq!(out.trim(), format!("tls-check {}", env!("TLS_CHECK_VERSION")));
        assert!(out.starts_with(&format!("tls-check {}", env!("CARGO_PKG_VERSION"))), "{out}");
    }

    #[test]
    fn version_contains_the_commit_when_built_from_git() {
        let head = std::process::Command::new("git")
            .args(["rev-parse", &format!("--short={}", build_info::COMMIT_LEN), "HEAD"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output();
        let Some(head) = head.ok().filter(|o| o.status.success()) else {
            return; // no git checkout (e.g. source tarball): plain version, covered above
        };
        let head = String::from_utf8(head.stdout).unwrap();
        let (_, out, _) = run_capture(&["--version"]);
        assert_eq!(out.trim(), format!("tls-check {} ({})", env!("CARGO_PKG_VERSION"), head.trim()));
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

    fn list_checks(args: &[&str]) -> (Exit, String, String) {
        let args: Vec<_> = std::iter::once("--list-checks").chain(args.iter().copied()).collect();
        check_capture(&args, |_, _| panic!("--list-checks must not run a check"))
    }

    #[test]
    fn list_checks_prints_the_whole_catalog() {
        let (exit, out, err) = list_checks(&[]);
        assert_eq!(exit, Exit::Ok);
        assert_eq!(err, "");
        for id in FindingId::ALL {
            assert!(out.contains(&format!("  {id} ")), "{id} missing in {out}");
        }
        assert!(out.contains(&format!("{} checks", FindingId::ALL.len())), "{out}");
        assert!(!out.contains('\x1b'), "{out:?}");
    }

    #[test]
    fn list_checks_filters_by_mode_and_network() {
        let shown = |args: &[&str], id: FindingId| list_checks(args).1.contains(&format!("  {id} "));
        assert!(shown(&["--full"], FindingId::HstsMissing));
        assert!(!shown(&["--quick"], FindingId::HstsMissing));
        assert!(!shown(&["--full"], FindingId::TcpUnreachableAddress));
        assert!(shown(&["--quick"], FindingId::TcpUnreachableAddress));
        assert!(shown(&[], FindingId::CaaNotPermitted));
        assert!(!shown(&["--offline"], FindingId::CaaNotPermitted));
        assert!(!shown(&["--full", "--offline"], FindingId::CaaNotPermitted));
        assert!(shown(&["--full", "--offline"], FindingId::CertExpired));
        let (_, out, _) = list_checks(&["--full", "--offline"]);
        let expected = Check::all().filter(|c| c.runs_in(Mode::Full, false)).count();
        assert!(
            out.contains(&format!("{expected} of {} checks (--full --offline)", FindingId::ALL.len())),
            "{out}"
        );
    }

    #[test]
    fn list_checks_json_is_the_catalog() {
        let (exit, out, _) = list_checks(&["--json", "--offline"]);
        assert_eq!(exit, Exit::Ok);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        let expected = serde_json::to_value(Catalog::new(Check::all().filter(|c| !c.online))).unwrap();
        assert_eq!(json, expected);
        assert!(out.ends_with("}\n"));
    }

    #[test]
    fn list_checks_is_colored_like_the_report() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let console = Console { stdout_color: true, ..Console::default() };
        let exit =
            run_with(["tls-check", "--list-checks"], &mut out, &mut err, console, |_, _| unreachable!());
        assert_eq!(exit, Exit::Ok);
        assert!(String::from_utf8(out).unwrap().contains('\x1b'));
        let (_, out, _) = list_checks(&["--no-color"]);
        assert!(!out.contains('\x1b'));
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
        let console = Console { stdout_color: terminal_color, ..Console::default() };
        let exit = run_with(command_line, &mut out, &mut err, console, check);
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

    fn console_capture(
        args: &[&str],
        console: Console,
        check: impl FnOnce(&Target, &Options) -> Result<Report, CheckError>,
    ) -> (Exit, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let command_line = std::iter::once("tls-check").chain(args.iter().copied());
        let exit = run_with(command_line, &mut out, &mut err, console, check);
        (exit, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    fn parse(args: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("tls-check").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn progress_follows_the_stderr_terminal_and_the_flags() {
        let terminal = Console { stderr_terminal: true, stderr_color: true, ..Console::default() };
        let pipe = Console::default();
        let style = |interactive, color, ms| {
            Some(progress::Style { interactive, color, interval: Duration::from_millis(ms) })
        };
        for (args, console, expected) in [
            (&["x"][..], terminal, style(true, true, 100)),
            (&["--json", "x"], terminal, style(true, true, 100)),
            (&["--no-color", "x"], terminal, style(true, false, 100)),
            (&["x"], Console { stderr_color: false, ..terminal }, style(true, false, 100)),
            (&["--no-progress", "x"], terminal, None),
            (&["x"], pipe, None),
            (&["--json", "x"], pipe, None),
            (&["--progress", "x"], pipe, style(false, false, 1000)),
            (&["--progress", "x"], Console { stderr_color: true, ..pipe }, style(false, false, 1000)),
            (&["--progress", "x"], terminal, style(true, true, 100)),
        ] {
            assert_eq!(progress_style(&parse(args), console), expected, "{args:?} {console:?}");
        }
        let fast = Console { progress_interval: Some(Duration::from_millis(5)), ..terminal };
        assert_eq!(progress_style(&parse(&["x"]), fast).unwrap().interval, Duration::from_millis(5));
    }

    #[test]
    fn progress_sink_is_passed_to_the_check_only_when_progress_is_shown() {
        for (args, console, expected) in [
            (&["x"][..], Console { stderr_terminal: true, ..Console::default() }, true),
            (&["x"], Console::default(), false),
            (&["--progress", "x"], Console::default(), true),
        ] {
            let (exit, _, _) = console_capture(args, console, |_, options| {
                assert_eq!(options.progress.is_some(), expected, "{args:?}");
                Ok(report_with(&[]))
            });
            assert_eq!(exit, Exit::Ok);
        }
    }

    #[test]
    fn progress_is_cleared_before_the_report_and_the_error() {
        use tls_check_engine::progress::{Event, Phase, Progress};
        let console = Console {
            stderr_terminal: true,
            progress_interval: Some(Duration::from_millis(1)),
            ..Console::default()
        };
        let busy = |options: &Options| {
            options
                .progress
                .as_ref()
                .unwrap()
                .call(Progress { endpoint: None, event: Event::Started(Phase::Dns) });
            std::thread::sleep(Duration::from_millis(30));
        };
        let (exit, out, err) = console_capture(&["example.com"], console, |_, options| {
            busy(options);
            Ok(report_with(&[]))
        });
        assert_eq!(exit, Exit::Ok);
        assert!(out.starts_with("Connection\n"), "{out:?}");
        assert!(err.contains("example.com:443: DNS"), "{err:?}");
        assert!(err.ends_with("\r\x1b[J"), "{err:?}");
        let (exit, _, err) = console_capture(&["nope.example"], console, |_, options| {
            busy(options);
            Err(CheckError::Dns(DnsError::NxDomain { name: "nope.example".into() }))
        });
        assert_eq!(exit, Exit::CheckFailed);
        assert!(err.ends_with("\r\x1b[Jerror: DNS: 'nope.example' does not exist (NXDOMAIN)\n"), "{err:?}");
    }

    fn report_with(severities: &[Severity]) -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.findings =
            severities.iter().map(|&s| Finding::new(FindingId::KxNoPq, s, "Test finding")).collect();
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
                assert_eq!(options.sni, Sni::Target);
                assert_eq!(options.ip, None);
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
    fn passes_client_cert_files_to_the_check() {
        let args = ["--client-cert", "me.pem", "--client-key", "me.key", "example.com"];
        let (exit, _, _) = check_capture(&args, |_, options| {
            assert_eq!(
                options.client_cert,
                Some(ClientCertFiles { cert: "me.pem".into(), key: "me.key".into() })
            );
            Ok(report_with(&[]))
        });
        assert_eq!(exit, Exit::Ok);
        let (_, _, _) = check_capture(&["example.com"], |_, options| {
            assert_eq!(options.client_cert, None);
            Ok(report_with(&[]))
        });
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
    fn passes_sni_to_the_check() {
        for (args, expected) in [
            (&["--sni", "Internal.Example", "example.com"][..], Sni::Name("internal.example".into())),
            (&["--no-sni", "example.com"], Sni::None),
        ] {
            let (exit, _, _) = check_capture(args, |_, options| {
                assert_eq!(options.sni, expected);
                Ok(report_with(&[]))
            });
            assert_eq!(exit, Exit::Ok, "{args:?}");
        }
    }

    #[test]
    fn passes_ip_to_the_check() {
        for (args, expected) in [
            (&["--ip", "192.0.2.10", "example.com"][..], "192.0.2.10"),
            (&["--ip", "2001:db8::10", "--sni", "a.example", "example.com"], "2001:db8::10"),
        ] {
            let (exit, _, err) = check_capture(args, |target, options| {
                assert_eq!(*target, "example.com".parse().unwrap());
                assert_eq!(options.ip, Some(expected.parse().unwrap()));
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn passes_family_to_the_check() {
        for (args, expected) in [
            (&["example.com"][..], None),
            (&["-4", "example.com"], Some(Family::Ipv4)),
            (&["-6", "example.com"], Some(Family::Ipv6)),
        ] {
            let (exit, _, err) = check_capture(args, |_, options| {
                assert_eq!(options.family, expected);
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn passes_alpn_to_the_check() {
        for (args, expected) in [
            (&["example.com"][..], None),
            (&["--alpn", "h2,http/1.1", "example.com"], Some(vec!["h2".to_owned(), "http/1.1".to_owned()])),
            (&["--alpn", "", "example.com"], Some(vec![])),
        ] {
            let (exit, _, err) = check_capture(args, |_, options| {
                assert_eq!(options.alpn, expected);
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn passes_starttls_to_the_check() {
        for (args, mode, ehlo) in [
            (&["example.com:25"][..], StartTlsMode::Auto, "localhost"),
            (&["--no-starttls", "example.com:25"], StartTlsMode::Off, "localhost"),
            (
                &["--starttls", "pop3", "--starttls-ehlo", "client.example", "example.com"],
                StartTlsMode::Protocol(tls_check_model::StartTls::Pop3),
                "client.example",
            ),
        ] {
            let (exit, _, err) = check_capture(args, |_, options| {
                assert_eq!((options.starttls, options.ehlo_name.as_str()), (mode, ehlo));
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn empty_alpn_entry_exits_4() {
        let (exit, _, err) = check_capture(&["--alpn", "h2,", "example.com"], |_, _| panic!("must not run"));
        assert_eq!(exit, Exit::Usage);
        assert_eq!(err.trim(), "error: --alpn: empty protocol name in the list");
    }

    #[test]
    fn passes_max_connections_to_the_check() {
        let (exit, _, err) = check_capture(&["--max-connections", "2", "example.com"], |_, options| {
            assert_eq!(options.max_connections.get(), 2);
            Ok(report_with(&[]))
        });
        assert_eq!((exit, err.as_str()), (Exit::Ok, ""));
    }

    #[test]
    fn passes_all_ips_to_the_check() {
        for (args, expected) in [(&["example.com"][..], false), (&["--all-ips", "-4", "example.com"], true)] {
            let (exit, _, err) = check_capture(args, |_, options| {
                assert_eq!(options.all_ips, expected);
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn passes_full_to_the_check() {
        for (args, expected) in [(&["example.com"][..], false), (&["--full", "example.com"], true)] {
            let (exit, _, err) = check_capture(args, |_, options| {
                assert_eq!(options.full, expected);
                Ok(report_with(&[]))
            });
            assert_eq!((exit, err.as_str()), (Exit::Ok, ""), "{args:?}");
        }
    }

    #[test]
    fn family_filter_against_an_ip_literal_of_the_other_family_exits_4() {
        let (exit, _, err) = check_capture(&["-6", "192.0.2.1"], |_, _| panic!("must not run"));
        assert_eq!(exit, Exit::Usage);
        assert_eq!(err.trim(), "error: -6 cannot be used with the IPv4 target 192.0.2.1");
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
            assert!(out.contains("Test finding (kx.no_pq)"), "{out}");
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

    fn json(text: &str) -> serde_json::Value {
        assert!(text.ends_with("}\n"), "{text:?}");
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn json_output_is_the_serialized_report() {
        let report = report_with(&[Severity::Warn]);
        let (exit, out, err) =
            check_capture_with_terminal(&["--json", "example.com"], true, |_, _| Ok(report.clone()));
        assert_eq!(exit, Exit::Warn);
        assert_eq!(err, "");
        assert!(!out.contains('\x1b'), "{out:?}");
        assert!(out.starts_with("{\n  \""), "pretty-printed: {out:?}");
        assert_eq!(json(&out), serde_json::to_value(&report).unwrap());
        assert_eq!(json(&out)["findings"][0]["id"], "kx.no_pq");
    }

    #[test]
    fn json_check_error_is_an_object_on_stdout() {
        let (exit, out, err) = check_capture(&["--json", "nope.example:8443"], |_, _| {
            Err(CheckError::Dns(DnsError::NxDomain { name: "nope.example".into() }))
        });
        assert_eq!(exit, Exit::CheckFailed);
        assert_eq!(err, "error: DNS: 'nope.example' does not exist (NXDOMAIN)\n");
        assert_eq!(
            json(&out),
            serde_json::json!({
                "schema_version": 1,
                "target": {"host": {"type": "name", "value": "nope.example"}, "port": 8443},
                "error": {"kind": "dns", "message": "DNS: 'nope.example' does not exist (NXDOMAIN)"}
            })
        );
    }

    #[test]
    fn json_usage_errors_stay_on_stderr() {
        let (exit, out, _) = run_capture(&["--json", "foo:bar"]);
        assert_eq!(exit, Exit::Usage);
        assert_eq!(out, "");
        let (exit, out, _) = run_capture(&["--json", "--quick", "--full", "x"]);
        assert_eq!(exit, Exit::Usage);
        assert_eq!(out, "");
    }

    #[test]
    fn usage_errors_do_not_run_the_check() {
        let (exit, _, _) = check_capture(&["--warn-days", "1", "x"], |_, _| panic!("must not run"));
        assert_eq!(exit, Exit::Usage);
    }
}
