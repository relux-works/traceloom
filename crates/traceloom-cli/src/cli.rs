use std::path::PathBuf;

use clap::{Args, ColorChoice, Parser, Subcommand, ValueEnum};
use serde_json::json;
use traceloom_core::{
    CoreError,
    keys::MAX_DRAIN_SECS,
    query::{FtsLiteralQuery, parse_mutation_dsl, parse_read_dsl},
    scope::{validate_env, validate_product_id},
};
use zeroize::Zeroizing;

use crate::{
    CliError,
    client::{Request, STATUS_PATH},
};

#[derive(Parser)]
#[command(name = "traceloom", version, color = ColorChoice::Never,
    after_help = "Curator telemetry provider: traceloom attach-provider [--url URL] [--product ID]")]
pub(crate) struct Cli {
    #[command(flatten)]
    pub options: Options,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args)]
pub(crate) struct Options {
    #[arg(
        long,
        global = true,
        env = "TRACELOOM_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub url: String,
    #[arg(long, global = true, env = "TRACELOOM_PRODUCT")]
    pub product: Option<String>,
    #[arg(long, global = true, env = "TRACELOOM_TOKEN", hide_env_values = true, value_parser = secret)]
    pub token: Option<Zeroizing<String>>,
    #[arg(long, global = true, env = "TRACELOOM_SESSION_DIR")]
    pub session_dir: Option<PathBuf>,
    #[arg(long, global = true, value_enum, default_value = "json")]
    pub format: Format,
    /// Permit HTTP on loopback, which is also allowed by default.
    #[arg(long, global = true, env = "TRACELOOM_ALLOW_INSECURE_HTTP")]
    pub allow_insecure_http: bool,
}

fn secret(value: &str) -> Result<Zeroizing<String>, std::convert::Infallible> {
    Ok(Zeroizing::new(value.to_owned()))
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Compact,
    Json,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Run a read-only query. Requires --product.
    Q { dsl: String },
    /// Run an issue mutation. Requires --product.
    M { dsl: String },
    /// Search literal terms. Requires --product.
    Grep {
        query: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u64).range(1..))]
        take: u64,
    },
    #[command(subcommand)]
    Auth(Auth),
    #[command(subcommand)]
    Admin(Admin),
}

#[derive(Subcommand)]
pub(crate) enum Auth {
    Login(Box<Login>),
    Status,
    Logout,
    Methods,
}

#[derive(Args)]
pub(crate) struct Login {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub service_id: Option<String>,
    #[arg(long)]
    pub network: Option<String>,
    #[arg(long)]
    pub genesis: Option<String>,
    /// Private JSON file containing one SealLink signing key.
    #[arg(long, conflicts_with_all = ["signer_url", "seallink_home", "key_label", "key_alg"])]
    pub key_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["seallink_home", "key_label", "key_alg"])]
    pub signer_url: Option<String>,
    /// Private SealLink home. Defaults to SEALLINK_SSO_HOME or $HOME/.seallink-sso.
    #[arg(long, value_name = "DIR")]
    pub seallink_home: Option<PathBuf>,
    #[arg(long, value_name = "LABEL", conflicts_with = "key_alg")]
    pub key_label: Option<String>,
    #[arg(long, value_name = "ALG")]
    pub key_alg: Option<String>,
    #[arg(long, value_parser = secret)]
    pub invite: Option<Zeroizing<String>>,
}

#[derive(Subcommand)]
pub(crate) enum Admin {
    /// Manage SealLink identities, project grants and invitations.
    #[command(subcommand)]
    Sso(SsoCmd),
    #[command(subcommand)]
    Products(Products),
    /// Manage ingest keys. Requires --product.
    #[command(subcommand)]
    Keys(Keys),
    /// Manage the product webhook. Requires --product.
    #[command(subcommand)]
    Webhook(WebhookCmd),
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub(crate) struct Identity {
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub sub: Option<String>,
}

const LEVELS: [&str; 6] = [
    "viewer",
    "triager",
    "product_admin",
    "read",
    "write",
    "admin",
];

#[derive(Subcommand)]
pub(crate) enum SsoCmd {
    /// Approve an identity. Pair --product with --level for a project grant.
    Approve {
        #[command(flatten)]
        identity: Identity,
        #[arg(long)]
        role: Option<String>,
        #[arg(long, value_parser = LEVELS)]
        level: Option<String>,
    },
    #[command(subcommand)]
    Invite(InviteCmd),
    /// List grants by default, or modify a single product grant.
    Grants(GrantsCmd),
    /// Disable an identity, remove a product grant, or revoke an invite.
    #[command(group(clap::ArgGroup::new("target").required(true).args(["name", "sub", "jti"])))]
    Revoke {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        sub: Option<String>,
        #[arg(long, conflicts_with = "product")]
        jti: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum InviteCmd {
    /// Draft an unsigned invitation. Requires --product.
    Create {
        #[arg(long, value_parser = LEVELS)]
        level: String,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        ttl: Option<String>,
    },
    /// Read one signed invitation from standard input.
    Register {
        #[arg(long, required = true)]
        invite_token_stdin: bool,
    },
    List,
}

#[derive(Args)]
pub(crate) struct GrantsCmd {
    #[command(flatten)]
    pub filters: GrantFilters,
    #[command(subcommand)]
    pub action: Option<GrantsAction>,
}

#[derive(Args)]
pub(crate) struct GrantFilters {
    #[arg(long)]
    pub role: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum GrantsAction {
    List(GrantFilters),
    /// Set a grant. Requires --product.
    Set {
        #[command(flatten)]
        identity: Identity,
        #[arg(long, value_parser = LEVELS)]
        level: String,
    },
    /// Remove a grant. Requires --product.
    Revoke(Identity),
}

#[derive(Subcommand)]
pub(crate) enum WebhookCmd {
    Get,
    // Shadow the inherited collector argument by its clap ID at this leaf.
    // Keep its value in Options and give the destination a separate ID.
    #[command(arg(clap::Arg::new("url").long("server-url").help("Collector base URL")))]
    Set {
        /// Webhook destination. Place the collector --url before the command.
        #[arg(long = "url")]
        webhook_url: String,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(..=86_400))]
        cooldown_secs: u64,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=10_000))]
        max_per_hour: u64,
        #[arg(long)]
        disabled: bool,
    },
    Delete,
}

#[derive(Subcommand)]
pub(crate) enum Products {
    Create {
        product_id: String,
        #[arg(long)]
        display_name: Option<String>,
    },
    List,
    Archive {
        product_id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum Keys {
    Create {
        #[arg(long)]
        env: String,
        #[arg(long)]
        label: Option<String>,
    },
    List,
    Rotate {
        key_id: String,
        #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u64).range(..=MAX_DRAIN_SECS))]
        drain_secs: u64,
    },
    Revoke {
        key_id: String,
    },
}

pub(crate) enum Action {
    Login(Box<Login>),
    Logout,
    Call(Request),
}

const READ_QUERY_HELP: &str = "Invalid read query. Allowed operations: issues(), \
    detail(issue_id=\"...\"), events(issue_id=\"...\"), trace(trace_id=\"...\"), \
    regressions(), stats().";

impl Command {
    pub(crate) fn prepare(self, options: &Options) -> Result<Action, CliError> {
        let product_path = |suffix: &str| {
            let id = options.product.as_deref().ok_or_else(|| {
                CliError::usage("PRODUCT_REQUIRED", "This command requires --product.")
            })?;
            validate_product_id(id)?;
            Ok::<_, CliError>(format!("/v1/products/{id}/{suffix}"))
        };
        let request = match self {
            Self::Q { dsl } => {
                parse_read_dsl(&dsl).map_err(|err| match err {
                    CoreError::InvalidQuery => CliError::usage("INVALID_QUERY", READ_QUERY_HELP),
                    other => other.into(),
                })?;
                Request::post(product_path("query")?, json!({ "dsl": dsl }))
            }
            Self::M { dsl } => {
                parse_mutation_dsl(&dsl)?;
                Request::post(product_path("mutate")?, json!({ "dsl": dsl }))
            }
            Self::Grep { query, env, take } => {
                FtsLiteralQuery::parse(&query)?;
                if let Some(env) = &env {
                    validate_env(env)?;
                }
                Request::post(
                    product_path("grep")?,
                    json!({ "query": query, "env": env, "take": take }),
                )
            }
            Self::Auth(Auth::Login(login)) => return Ok(Action::Login(login)),
            Self::Auth(Auth::Logout) => return Ok(Action::Logout),
            Self::Auth(Auth::Status) => Request::get(STATUS_PATH),
            Self::Auth(Auth::Methods) => Request::get("/v1/auth/methods").public(),
            Self::Admin(Admin::Products(products)) => products.prepare()?,
            Self::Admin(Admin::Sso(cmd)) => cmd.prepare(options.product.as_deref())?,
            Self::Admin(Admin::Keys(keys)) => keys.prepare(product_path("keys")?)?,
            Self::Admin(Admin::Webhook(cmd)) => cmd.prepare(product_path("webhook")?),
        };
        Ok(Action::Call(request))
    }
}

impl WebhookCmd {
    fn prepare(self, path: String) -> Request {
        match self {
            Self::Get => Request::get(path),
            Self::Set {
                webhook_url,
                cooldown_secs,
                max_per_hour,
                disabled,
            } => Request::put(
                path,
                json!({
                    "enabled": !disabled, "url": webhook_url,
                    "cooldown_secs": cooldown_secs, "max_per_hour": max_per_hour,
                }),
            ),
            Self::Delete => Request::delete(path),
        }
    }
}

impl Products {
    fn prepare(self) -> Result<Request, CliError> {
        let path = "/v1/admin/products";
        Ok(match self {
            Self::Create {
                product_id,
                display_name,
            } => {
                validate_product_id(&product_id)?;
                Request::post(
                    path,
                    json!({ "product_id": product_id, "display_name": display_name }),
                )
            }
            Self::List => Request::get(path),
            Self::Archive { product_id } => {
                validate_product_id(&product_id)?;
                Request::post(format!("{path}/{product_id}/archive"), json!({}))
            }
        })
    }
}

impl Keys {
    fn prepare(self, path: String) -> Result<Request, CliError> {
        Ok(match self {
            Self::Create { env, label } => {
                validate_env(&env)?;
                Request::post(path, json!({ "env": env, "label": label }))
            }
            Self::List => Request::get(path),
            Self::Rotate { key_id, drain_secs } => {
                validate_key_id(&key_id)?;
                Request::post(
                    format!("{path}/{key_id}/rotate"),
                    json!({ "drain_secs": drain_secs }),
                )
            }
            Self::Revoke { key_id } => {
                validate_key_id(&key_id)?;
                Request::post(format!("{path}/{key_id}/revoke"), json!({}))
            }
        })
    }
}

fn validate_key_id(key_id: &str) -> Result<(), CliError> {
    if key_id.len() == 16
        && key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(CliError::usage(
            "INVALID_KEY_ID",
            "Expected a 16-character lowercase hexadecimal key ID.",
        ))
    }
}

#[test]
fn skill_bash_commands_parse() -> Result<(), String> {
    let mut in_bash = false;
    let mut parsed = 0;
    for (index, line) in include_str!("../../../SKILL.md").lines().enumerate() {
        let line = line.trim();
        if line.starts_with("```") {
            in_bash = line == "```bash";
            continue;
        }
        if !in_bash || line.split_whitespace().next() != Some("traceloom") {
            continue;
        }
        let number = index + 1;
        let args = shlex::split(line)
            .ok_or_else(|| format!("SKILL.md:{number} has invalid shell quoting"))?;
        if let Some(parsed) = crate::attach::parse(&args) {
            parsed.map_err(|error| format!("SKILL.md:{number} {error}"))?;
        } else {
            Cli::try_parse_from(args).map_err(|error| format!("SKILL.md:{number} {error}"))?;
        }
        parsed += 1;
    }
    assert!(parsed > 0, "no traceloom commands found in bash blocks");
    Ok(())
}
