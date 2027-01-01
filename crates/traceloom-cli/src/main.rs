#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    io::{self, Write as _},
    process::ExitCode,
};

fn main() -> ExitCode {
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
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(
            io::stderr().lock(),
            "{{\"code\":\"RUNTIME_ERROR\",\"message\":\"Could not start the CLI.\"}}"
        );
        return ExitCode::FAILURE;
    };
    let result = runtime.block_on(traceloom_cli::run_with_args(args));
    // A timed-out HTTPS lookup can still be in the blocking DNS resolver.
    // Do not extend the provider deadline waiting for it at process shutdown.
    runtime.shutdown_background();
    match result {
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
