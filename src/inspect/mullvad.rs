//! Mullvad VPN state via the `mullvad` CLI (bounded, read-only).

use super::SourceStatus;
use crate::proc;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct MullvadDns {
    pub cli_present: bool,
    pub source: SourceStatus,
    /// "connected", "connecting", "disconnected", "error", … (None = unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Custom DNS servers reported by `mullvad dns get` (empty = Mullvad default DNS or unknown).
    pub dns_servers: Vec<String>,
    /// Raw `mullvad dns get` lines (non-sensitive settings text).
    pub notes: Vec<String>,
    /// Back-compat with 0.1.x JSON: first line of `mullvad status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_raw: Option<String>,
}

pub fn query(timeout: Duration) -> MullvadDns {
    if proc::which("mullvad").is_none() {
        return MullvadDns {
            cli_present: false,
            source: SourceStatus::not_installed("mullvad"),
            notes: vec!["mullvad CLI not found in PATH".into()],
            ..Default::default()
        };
    }
    let mut m = MullvadDns {
        cli_present: true,
        source: SourceStatus::ok("mullvad status"),
        ..Default::default()
    };
    match proc::run("mullvad", &["status", "--json"], timeout) {
        Ok(out) => m.state = parse_status_json(&out.stdout),
        Err(e) if e.is_timeout() => {
            m.source = SourceStatus::from_error(&e);
            return m;
        }
        Err(_) => {}
    }
    if m.state.is_none() {
        match proc::run("mullvad", &["status"], timeout) {
            Ok(out) => {
                m.status_raw = out.stdout.lines().next().map(|l| l.trim().to_string());
                m.state = m.status_raw.as_deref().and_then(parse_status_text);
            }
            Err(e) => {
                m.source = SourceStatus::from_error(&e);
                return m;
            }
        }
    }
    if m.status_raw.is_none() {
        m.status_raw = m.state.clone();
    }
    match proc::run("mullvad", &["dns", "get"], timeout) {
        Ok(out) => {
            for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                for tok in line.split(|c: char| c.is_whitespace() || c == ',') {
                    if tok.parse::<std::net::IpAddr>().is_ok()
                        && !m.dns_servers.iter().any(|d| d == tok)
                    {
                        m.dns_servers.push(tok.to_string());
                    }
                }
                m.notes.push(line.to_string());
            }
        }
        Err(e) => m
            .notes
            .push(format!("mullvad dns get unavailable: {}", e.describe())),
    }
    m
}

pub fn parse_status_json(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    v.get("state")
        .and_then(|s| s.as_str())
        .map(|s| s.to_ascii_lowercase())
}

pub fn parse_status_text(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    [
        "disconnected",
        "disconnecting",
        "connected",
        "connecting",
        "blocked",
        "error",
    ]
    .into_iter()
    .find(|w| l.starts_with(w))
    .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_parsing() {
        assert_eq!(
            parse_status_json(r#"{"state":"connected","details":{}}"#).as_deref(),
            Some("connected")
        );
        assert_eq!(
            parse_status_text("Disconnected").as_deref(),
            Some("disconnected")
        );
        assert_eq!(
            parse_status_text("Connected to xx-yyy-wg-001").as_deref(),
            Some("connected")
        );
        assert_eq!(parse_status_text("weird"), None);
    }
}
