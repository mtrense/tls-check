use std::process::ExitCode;

fn main() -> ExitCode {
    tls_check::run(std::env::args_os(), &mut std::io::stdout(), &mut std::io::stderr()).into()
}
