#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    io::{self, Write as _},
    process::ExitCode,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args = std::env::args_os()
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>();
    let Ok(args) = args else {
        let _ = writeln!(
            io::stderr().lock(),
            "{{\"code\":\"INVALID_ARGUMENTS\",\"message\":\"Expected UTF-8 arguments.\"}}"
        );
        return ExitCode::from(2);
    };
    match traceloom_cli::run_with_args(args).await {
        Ok(output) => {
            let text = output.as_str();
            let mut stdout = io::stdout().lock();
            let result = if text.ends_with('\n') {
                write!(stdout, "{text}")
            } else {
                writeln!(stdout, "{text}")
            };
            if result.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::from(error.exit_code())
        }
    }
}
