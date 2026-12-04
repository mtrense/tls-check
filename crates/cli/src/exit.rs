//! Process exit codes.

use tls_check_model::Severity;

/// Exit status of a `tls-check` run, see README "Exit codes".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Only `OK`/`INFO` findings.
    Ok = 0,
    /// At least one `WARN` finding.
    Warn = 1,
    /// At least one `CRIT` finding.
    Crit = 2,
    /// The check could not be performed.
    CheckFailed = 3,
    /// Invalid usage.
    Usage = 4,
}

impl Exit {
    /// Exit status for the worst severity of a completed check.
    pub fn from_worst_severity(worst: Option<Severity>) -> Self {
        match worst {
            None | Some(Severity::Ok | Severity::Info) => Exit::Ok,
            Some(Severity::Warn) => Exit::Warn,
            Some(Severity::Crit) => Exit::Crit,
        }
    }

    pub fn code(self) -> u8 {
        self as u8
    }
}

impl From<Exit> for std::process::ExitCode {
    fn from(exit: Exit) -> Self {
        std::process::ExitCode::from(exit.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let all = [Exit::Ok, Exit::Warn, Exit::Crit, Exit::CheckFailed, Exit::Usage];
        assert_eq!(all.map(Exit::code), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn from_worst_severity() {
        assert_eq!(Exit::from_worst_severity(None), Exit::Ok);
        assert_eq!(Exit::from_worst_severity(Some(Severity::Ok)), Exit::Ok);
        assert_eq!(Exit::from_worst_severity(Some(Severity::Info)), Exit::Ok);
        assert_eq!(Exit::from_worst_severity(Some(Severity::Warn)), Exit::Warn);
        assert_eq!(Exit::from_worst_severity(Some(Severity::Crit)), Exit::Crit);
    }

    #[test]
    fn converts_to_process_exit_code() {
        assert_eq!(std::process::ExitCode::from(Exit::Usage), std::process::ExitCode::from(4));
    }
}
