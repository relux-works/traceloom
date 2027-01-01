use crate::{
    CoreError::{self, InvalidTransition, VersionConflict},
    SanitizedEnvelope,
    query::MutationCmd,
    sanitize::sanitize_text,
};
use alloc::{borrow::ToOwned, string::String};
use core::str::FromStr;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssueState {
    Open,
    Triaged,
    Muted,
    Resolved,
    Regressed,
}

impl IssueState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Triaged => "triaged",
            Self::Muted => "muted",
            Self::Resolved => "resolved",
            Self::Regressed => "regressed",
        }
    }
}

impl FromStr for IssueState {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, CoreError> {
        match s {
            "open" => Ok(Self::Open),
            "triaged" => Ok(Self::Triaged),
            "muted" => Ok(Self::Muted),
            "resolved" => Ok(Self::Resolved),
            "regressed" => Ok(Self::Regressed),
            _ => Err(InvalidTransition),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueRecord {
    pub state: IssueState,
    pub issue_version: u64,
    pub transition_gen: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub occurrence_count: u64,
    pub resolved_watermark_seq: Option<u64>,
    pub last_release_sha: Option<String>,
    pub assignee: Option<String>,
    pub priority: Option<String>,
    pub ref_value: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DedupDecision {
    Duplicate,
    Insert,
}

/// Check the appropriate unexpired dedup index before allocating a sequence or ring slot.
pub fn decide_dedup(
    unexpired_hit: bool,
    live_rows: u64,
    max_rows: u64,
) -> Result<DedupDecision, CoreError> {
    if unexpired_hit {
        Ok(DedupDecision::Duplicate)
    } else if live_rows >= max_rows {
        Err(CoreError::DedupQuotaExceeded)
    } else {
        Ok(DedupDecision::Insert)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventIngestOutcome {
    Deduplicated,
    Accepted(IssueRecord),
}

fn increment(n: u64) -> Result<u64, CoreError> {
    n.checked_add(1).ok_or(InvalidTransition)
}

pub fn apply_event_to_issue(
    current: Option<&IssueRecord>,
    event: &SanitizedEnvelope,
    decision: DedupDecision,
    server_seq: u64,
) -> Result<EventIngestOutcome, CoreError> {
    if decision == DedupDecision::Duplicate {
        return Ok(EventIngestOutcome::Deduplicated);
    }
    if server_seq == 0 || current.is_some_and(|issue| server_seq <= issue.last_seq) {
        return Err(InvalidTransition);
    }
    let last_release_sha = event.release_sha().map(ToOwned::to_owned);
    let Some(issue) = current else {
        return Ok(EventIngestOutcome::Accepted(IssueRecord {
            state: IssueState::Open,
            issue_version: 1,
            transition_gen: 1,
            first_seq: server_seq,
            last_seq: server_seq,
            occurrence_count: 1,
            resolved_watermark_seq: None,
            last_release_sha,
            assignee: None,
            priority: None,
            ref_value: None,
        }));
    };
    let mut next = issue.clone();
    next.occurrence_count = increment(issue.occurrence_count)?;
    next.last_seq = server_seq;
    next.last_release_sha = last_release_sha;
    next.issue_version = increment(issue.issue_version)?;
    if issue.state == IssueState::Resolved
        && server_seq > issue.resolved_watermark_seq.ok_or(InvalidTransition)?
    {
        next.state = IssueState::Regressed;
        next.transition_gen = increment(issue.transition_gen)?;
    }
    Ok(EventIngestOutcome::Accepted(next))
}

pub(crate) fn mutation_text(value: &str) -> Result<String, CoreError> {
    if value.len() > 256 {
        return Err(InvalidTransition);
    }
    let clean = sanitize_text(value, 256, true);
    if clean.is_empty() {
        return Err(InvalidTransition);
    }
    Ok(clean)
}

/// The store selects the current row by authorized product and command issue ID.
pub fn apply_mutation_to_issue(
    current: &IssueRecord,
    cmd: &MutationCmd,
) -> Result<IssueRecord, CoreError> {
    if cmd.expected_version() != current.issue_version {
        return Err(VersionConflict);
    }
    let mut next = current.clone();
    match cmd {
        MutationCmd::Triage {
            assignee, priority, ..
        } if current.state != IssueState::Resolved => {
            next.state = IssueState::Triaged;
            if let Some(name) = assignee {
                next.assignee = Some(mutation_text(name)?);
            }
            if let Some(value) = priority {
                next.priority = Some(mutation_text(value)?);
            }
        }
        MutationCmd::Mute { .. }
            if matches!(
                current.state,
                IssueState::Open | IssueState::Triaged | IssueState::Regressed
            ) =>
        {
            next.state = IssueState::Muted;
        }
        MutationCmd::Resolve { .. } if current.state != IssueState::Resolved => {
            next.state = IssueState::Resolved;
            next.resolved_watermark_seq = Some(current.last_seq);
            next.transition_gen = increment(current.transition_gen)?;
        }
        MutationCmd::LinkRef { ref_value, .. } => {
            next.ref_value = Some(mutation_text(ref_value)?);
        }
        _ => return Err(InvalidTransition),
    }
    next.issue_version = increment(current.issue_version)?;
    Ok(next)
}
