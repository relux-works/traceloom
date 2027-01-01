use crate::{
    CoreError::{self, InvalidQuery},
    envelope::valid_id,
    fsm::{IssueState, mutation_text},
    scope::validate_env,
};
use agentic_query::{
    BoundedWriter, MutationMetadata, MutationParameter, QueryLimits, QueryStatement,
    default_query_limits, parse_dsl_call, parse_query_model, validate_mutation_args,
};
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use obs_kit_rs::trace::TraceId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadQuery {
    Issues {
        state: Option<IssueState>,
        env: Option<String>,
        take: u64,
    },
    Detail {
        issue_id: String,
    },
    Events {
        issue_id: String,
        take: u64,
    },
    Trace {
        trace_id: String,
        take: u64,
    },
    Regressions {
        env: Option<String>,
        take: u64,
    },
    Stats {
        env: Option<String>,
    },
}

impl ReadQuery {
    #[must_use]
    pub fn op(&self) -> &'static str {
        match self {
            Self::Issues { .. } => "issues",
            Self::Detail { .. } => "detail",
            Self::Events { .. } => "events",
            Self::Trace { .. } => "trace",
            Self::Regressions { .. } => "regressions",
            Self::Stats { .. } => "stats",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MutationCmd {
    Triage {
        issue_id: String,
        expected_version: u64,
        assignee: Option<String>,
        priority: Option<String>,
    },
    Resolve {
        issue_id: String,
        expected_version: u64,
    },
    Mute {
        issue_id: String,
        expected_version: u64,
    },
    LinkRef {
        issue_id: String,
        expected_version: u64,
        ref_value: String,
    },
}

impl MutationCmd {
    #[must_use]
    pub fn op(&self) -> &'static str {
        match self {
            Self::Triage { .. } => "triage",
            Self::Resolve { .. } => "resolve",
            Self::Mute { .. } => "mute",
            Self::LinkRef { .. } => "link_ref",
        }
    }

    #[must_use]
    pub fn issue_id(&self) -> &str {
        match self {
            Self::Triage { issue_id, .. }
            | Self::Resolve { issue_id, .. }
            | Self::Mute { issue_id, .. }
            | Self::LinkRef { issue_id, .. } => issue_id,
        }
    }

    #[must_use]
    pub fn expected_version(&self) -> u64 {
        match self {
            Self::Triage {
                expected_version, ..
            }
            | Self::Resolve {
                expected_version, ..
            }
            | Self::Mute {
                expected_version, ..
            }
            | Self::LinkRef {
                expected_version, ..
            } => *expected_version,
        }
    }
}

type Arguments = BTreeMap<String, String>;

fn parse_call(dsl: &str) -> Result<(QueryStatement, Arguments), CoreError> {
    let limits = QueryLimits {
        max_statements: 1,
        max_source_bytes: 4096,
        ..default_query_limits()
    };
    let call = parse_dsl_call(dsl, limits).map_err(|_| InvalidQuery)?;
    // The convenience map collapses repeated names. Retain the ordered AST for validation.
    let statement = parse_query_model(dsl, limits)
        .map_err(|_| InvalidQuery)?
        .statements
        .pop()
        .ok_or(InvalidQuery)?;
    if !call.positional_args.is_empty()
        || call.named_args.len() != statement.call.args.len()
        || call.where_expr.is_some()
        || !call.sort_order.is_empty()
        || call.group_by.is_some()
        || call.skip.is_some()
        || !call.fields.is_empty()
        || call
            .take
            .is_some_and(|n| !(1..=limits.max_take).contains(&n))
    {
        return Err(InvalidQuery);
    }
    let args = statement
        .call
        .args
        .iter()
        .map(|a| (a.key.clone(), a.value.clone()))
        .collect();
    Ok((statement, args))
}

fn issue_id(args: &mut Arguments) -> Result<String, CoreError> {
    args.remove("issue_id")
        .filter(|s| valid_id(s))
        .ok_or(InvalidQuery)
}

fn env(args: &mut Arguments) -> Result<Option<String>, CoreError> {
    let env = args.remove("env");
    if let Some(s) = &env {
        validate_env(s).map_err(|_| InvalidQuery)?;
    }
    Ok(env)
}

pub fn parse_read_dsl(dsl: &str) -> Result<ReadQuery, CoreError> {
    let (stmt, mut args) = parse_call(dsl)?;
    let take = stmt.take.unwrap_or(50);
    let query = match stmt.call.operation.as_str() {
        "issues" => ReadQuery::Issues {
            state: args
                .remove("state")
                .map(|s| s.parse())
                .transpose()
                .map_err(|_| InvalidQuery)?,
            env: env(&mut args)?,
            take,
        },
        "detail" if stmt.take.is_none() => ReadQuery::Detail {
            issue_id: issue_id(&mut args)?,
        },
        "events" => ReadQuery::Events {
            issue_id: issue_id(&mut args)?,
            take,
        },
        "trace" => {
            let trace_id = args.remove("trace_id").ok_or(InvalidQuery)?;
            TraceId::parse(&trace_id).map_err(|_| InvalidQuery)?;
            ReadQuery::Trace { trace_id, take }
        }
        "regressions" => ReadQuery::Regressions {
            env: env(&mut args)?,
            take,
        },
        "stats" if stmt.take.is_none() => ReadQuery::Stats {
            env: env(&mut args)?,
        },
        _ => return Err(InvalidQuery),
    };
    if !args.is_empty() {
        return Err(InvalidQuery);
    }
    Ok(query)
}

fn parameter(name: &str, param_type: &str, required: bool) -> MutationParameter {
    MutationParameter {
        name: name.into(),
        param_type: param_type.into(),
        optional: !required,
        required,
        ..MutationParameter::default()
    }
}

/// The SDK's metadata has no name field. Each description is the registry operation.
#[must_use]
pub fn mutation_metadata_catalog() -> Vec<MutationMetadata> {
    ["triage", "resolve", "mute", "link_ref"]
        .into_iter()
        .map(|op| {
            let mut parameters = vec![
                parameter("issue_id", "string", true),
                parameter("expected_version", "integer", true),
            ];
            match op {
                "triage" => {
                    parameters.push(parameter("assignee", "string", false));
                    parameters.push(parameter("priority", "string", false));
                }
                "link_ref" => parameters.push(parameter("ref_value", "string", true)),
                _ => {}
            }
            MutationMetadata {
                description: op.into(),
                parameters,
                ..MutationMetadata::default()
            }
        })
        .collect()
}

pub fn parse_mutation_dsl(dsl: &str) -> Result<MutationCmd, CoreError> {
    let (stmt, mut args) = parse_call(dsl)?;
    let meta = mutation_metadata_catalog()
        .into_iter()
        .find(|m| m.description == stmt.call.operation)
        .ok_or(InvalidQuery)?;
    if stmt.take.is_some()
        || args.contains_key("dry_run")
        || !validate_mutation_args(&stmt.call.args, &args, &meta).is_empty()
    {
        return Err(InvalidQuery);
    }
    let issue_id = issue_id(&mut args)?;
    let expected_version = args
        .get("expected_version")
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .ok_or(InvalidQuery)?;
    let text = |s: &String| mutation_text(s).map_err(|_| InvalidQuery);
    Ok(match stmt.call.operation.as_str() {
        "triage" => MutationCmd::Triage {
            issue_id,
            expected_version,
            assignee: args.get("assignee").map(text).transpose()?,
            priority: args.get("priority").map(text).transpose()?,
        },
        "resolve" => MutationCmd::Resolve {
            issue_id,
            expected_version,
        },
        "mute" => MutationCmd::Mute {
            issue_id,
            expected_version,
        },
        "link_ref" => MutationCmd::LinkRef {
            issue_id,
            expected_version,
            ref_value: text(args.get("ref_value").ok_or(InvalidQuery)?)?,
        },
        _ => return Err(InvalidQuery),
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FtsLiteralQuery(String);

impl FtsLiteralQuery {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > 256
            || raw.contains(['*', '^', ':', '(', ')'])
            || raw.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{200e}'..='\u{200f}'
                            | '\u{061c}'
                    )
            })
        {
            return Err(InvalidQuery);
        }
        let mut out = BoundedWriter::new(256 + 2 * 8);
        let mut rest = raw.trim();
        let mut count = 0;
        while !rest.is_empty() {
            let (phrase, tail) = if let Some(quoted) = rest.strip_prefix('"') {
                quoted.split_once('"').ok_or(InvalidQuery)?
            } else {
                rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()))
            };
            if phrase.trim().is_empty()
                || phrase.contains('"')
                || (!tail.is_empty() && !tail.starts_with(char::is_whitespace))
            {
                return Err(InvalidQuery);
            }
            for word in phrase.split_whitespace() {
                count += 1;
                if count > 8
                    || ["AND", "OR", "NOT", "NEAR"]
                        .iter()
                        .any(|op| word.eq_ignore_ascii_case(op))
                {
                    return Err(InvalidQuery);
                }
            }
            if !out.is_empty() {
                out.push_byte(b' ').map_err(|_| InvalidQuery)?;
            }
            out.push_str(&format!("\"{phrase}\""))
                .map_err(|_| InvalidQuery)?;
            rest = tail.trim_start();
        }
        if out.is_empty() {
            return Err(InvalidQuery);
        }
        String::from_utf8(out.into_bytes())
            .map(Self)
            .map_err(|_| InvalidQuery)
    }

    #[must_use]
    pub fn match_expr(&self) -> &str {
        &self.0
    }
}
