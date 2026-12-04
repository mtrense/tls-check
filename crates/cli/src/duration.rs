//! Parsing of `--timeout` values such as `5s`, `500ms` or `1m`.

use std::time::Duration;

/// Parses `<integer><unit>` with unit `ms`, `s` or `m`; must be greater than zero.
pub(crate) fn parse_duration(s: &str) -> Result<Duration, String> {
    const MALFORMED: &str = "expected a number followed by ms, s or m, e.g. 5s or 500ms";

    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).ok_or(MALFORMED)?;
    let (number, unit) = s.split_at(split);
    let value: u64 = number.parse().map_err(|_| MALFORMED)?;
    let millis_per_unit = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        _ => return Err(MALFORMED.into()),
    };
    let millis = value.checked_mul(millis_per_unit).ok_or("too large")?;
    if millis == 0 {
        return Err("must be greater than zero".into());
    }
    Ok(Duration::from_millis(millis))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("5s"), Ok(Duration::from_secs(5)));
        assert_eq!(parse_duration("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration(" 10s "), Ok(Duration::from_secs(10)));
    }

    #[test]
    fn rejects_zero() {
        assert_eq!(parse_duration("0s"), Err("must be greater than zero".into()));
        assert_eq!(parse_duration("0ms"), Err("must be greater than zero".into()));
    }

    #[test]
    fn rejects_malformed() {
        let expected = "expected a number followed by ms, s or m, e.g. 5s or 500ms";
        for input in ["", "s", "5", "5h", "5 s", "-1s", "+1s", "1.5s", "soon", "99999999999999999999s"] {
            assert_eq!(parse_duration(input), Err(expected.to_owned()), "{input:?}");
        }
    }

    #[test]
    fn rejects_overflow() {
        assert_eq!(parse_duration(&format!("{}m", u64::MAX)), Err("too large".into()));
    }
}
