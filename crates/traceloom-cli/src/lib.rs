//! Agents-first TraceLoom CLI library.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod auth;
mod cli;
mod client;
mod output;

use clap::{Parser, error::ErrorKind};

use cli::{Action, Cli};
use client::{ApiClient, STATUS_PATH};
pub use output::{CliError, CliOutput};

/// Run one invocation, including the executable name as the first argument.
pub async fn run_with_args(args: impl IntoIterator<Item = String>) -> Result<CliOutput, CliError> {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return Ok(CliOutput::text(error.to_string()));
        }
        Err(_) => {
            return Err(CliError::usage(
                "INVALID_ARGUMENTS",
                "Invalid arguments. Run traceloom --help or the command's --help for usage.",
            ));
        }
    };
    let action = cli.command.prepare(&cli.options)?;
    let api = ApiClient::new(&cli.options.url)?;
    match action {
        Action::Login(login) => auth::login(&api, &cli.options, *login).await,
        Action::Logout => auth::logout(&api, &cli.options).await,
        Action::Call(request) => {
            let token = request
                .authenticated
                .then(|| auth::token(&api, &cli.options, false))
                .transpose()?;
            let token = token
                .as_ref()
                .or(cli.options.token.as_ref())
                .map(|token| token.as_str());
            let status = request.path == STATUS_PATH;
            let response = api.send(request, token).await?;
            let response = if status {
                auth::status_summary(response)?
            } else {
                response
            };
            CliOutput::json(response, cli.options.format, token.as_slice())
        }
    }
}
