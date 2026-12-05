//! `privsec.report/v1` envelope and finding model.
//! See privsec-tools `docs/schema/privsec-report-v1.md`.

use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA: &str = "privsec.report/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    AttentionRecommended,
    ConfigurationIssue,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Informational => "info",
            Self::AttentionRecommended => "attention",
            Self::ConfigurationIssue => "config issue",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Observed,
    Unavailable,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_tool: Option<String>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        check: &str,
        severity: Severity,
        confidence: Confidence,
        title: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity,
            status: Status::Observed,
            confidence,
            evidence: Vec::new(),
            limitation: None,
            remediation_hints: Vec::new(),
            check: Some(check.to_string()),
            related_tool: None,
        }
    }

    /// Evidence could not be collected: never a pass.
    pub fn unavailable(
        id: impl Into<String>,
        check: &str,
        title: impl Into<String>,
        why: impl Into<String>,
    ) -> Self {
        Self::new(id, check, Severity::AttentionRecommended, Confidence::High, title)
            .status(Status::Unavailable)
            .evidence("dnscheck", why)
            .limitation("The evidence for this check could not be collected, so the result is unknown — not passed.")
    }

    pub fn status(mut self, s: Status) -> Self {
        self.status = s;
        self
    }

    pub fn evidence(mut self, source: impl Into<String>, observation: impl Into<String>) -> Self {
        self.evidence.push(Evidence {
            source: source.into(),
            observation: observation.into(),
        });
        self
    }

    pub fn limitation(mut self, l: impl Into<String>) -> Self {
        self.limitation = Some(l.into());
        self
    }

    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.remediation_hints.push(h.into());
        self
    }

    pub fn tool(mut self, t: &str) -> Self {
        self.related_tool = Some(t.to_string());
        self
    }

    /// Whether this finding should make the process exit with "attention" (3).
    /// Unverified informational findings (e.g. "configured but not observed")
    /// do not by themselves require attention; unavailable evidence does.
    pub fn needs_attention(&self) -> bool {
        self.severity != Severity::Informational || self.status == Status::Unavailable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Succeeded,
    Partial,
    Failed,
    Unavailable,
    Unverified,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Completed,
    Failed,
    TimedOut,
    Skipped,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRun {
    pub name: String,
    pub state: CheckState,
    pub duration_ms: u64,
    pub findings: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorEntry {
    pub code: String,
    pub message: String,
}

/// The `privsec.report/v1` document. `dns` is an additive, tool-specific
/// field (allowed by the schema's additive-evolution rule).
#[derive(Debug, Clone, Serialize)]
pub struct Report<T: Serialize> {
    pub schema: &'static str,
    pub tool: &'static str,
    pub version: &'static str,
    pub operation: Operation,
    pub state: OperationState,
    pub checks: Vec<CheckRun>,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ErrorEntry>,
    pub dns: T,
}

pub fn operation_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    h.write_u32(std::process::id());
    format!("dnscheck-{:016x}", h.finish())
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Overall state from the check runs.
pub fn overall_state(checks: &[CheckRun]) -> OperationState {
    let ran: Vec<_> = checks
        .iter()
        .filter(|c| c.state != CheckState::Skipped)
        .collect();
    if ran.iter().any(|c| c.state == CheckState::Cancelled) {
        return OperationState::Cancelled;
    }
    if !ran.is_empty()
        && ran
            .iter()
            .all(|c| matches!(c.state, CheckState::Failed | CheckState::TimedOut))
    {
        return OperationState::Failed;
    }
    if ran
        .iter()
        .any(|c| matches!(c.state, CheckState::Failed | CheckState::TimedOut))
    {
        return OperationState::Partial;
    }
    OperationState::Succeeded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(name: &str, state: CheckState) -> CheckRun {
        CheckRun {
            name: name.into(),
            state,
            duration_ms: 0,
            findings: 0,
            error: None,
        }
    }

    #[test]
    fn severity_serializes_to_schema_values() {
        assert_eq!(
            serde_json::to_string(&Severity::AttentionRecommended).unwrap(),
            "\"attention_recommended\""
        );
        assert_eq!(
            serde_json::to_string(&Status::Unavailable).unwrap(),
            "\"unavailable\""
        );
    }

    #[test]
    fn unavailable_finding_needs_attention() {
        let f = Finding::unavailable("dns.x.unavailable", "x", "x", "missing");
        assert_eq!(f.status, Status::Unavailable);
        assert!(f.needs_attention());
    }

    #[test]
    fn overall_state_rules() {
        assert_eq!(
            overall_state(&[run("a", CheckState::Completed)]),
            OperationState::Succeeded
        );
        assert_eq!(
            overall_state(&[
                run("a", CheckState::Completed),
                run("b", CheckState::TimedOut)
            ]),
            OperationState::Partial
        );
        assert_eq!(
            overall_state(&[run("a", CheckState::Failed)]),
            OperationState::Failed
        );
        assert_eq!(
            overall_state(&[
                run("a", CheckState::Completed),
                run("b", CheckState::Skipped)
            ]),
            OperationState::Succeeded
        );
    }
}
