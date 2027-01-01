//! Agents-first TraceLoom CLI library.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod attach;
mod auth;
mod cli;
mod client;
mod custody;
mod output;
mod sso;
mod strict_json;

use clap::{Parser, error::ErrorKind};

use cli::{Action, Cli};
use client::{ApiClient, STATUS_PATH};
pub use output::{CliError, CliOutput};

/// Run one invocation, including the executable name as the first argument.
pub async fn run_with_args(args: impl IntoIterator<Item = String>) -> Result<CliOutput, CliError> {
    let args: Vec<_> = args.into_iter().collect();
    if let Some(parsed) = attach::parse(&args) {
        return attach::run(parsed?).await;
    }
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
            let response = api.send(&request, token).await?;
            let mut response = if status {
                auth::status_summary(response)?
            } else if let Some(filter) = &request.grants {
                filter.apply(response)?
            } else {
                response
            };
            if request.path.starts_with("/v1/sso/") {
                output::scrub_sso_fields(&mut response);
            }
            CliOutput::json(response, cli.options.format, &request.secrets(token))
        }
    }
}
