//! XDG-aware configuration loading (JSON, `~/.config/dnscheck/config.json`).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Highest config `schema_version` this build understands.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    /// Optional; absent means 1 (0.1.x configs had no version).
    pub schema_version: Option<u32>,
    /// Resolver addresses (or prefixes) you consider your ISP's; flagged when seen.
    pub known_isp_resolvers: Vec<String>,
    /// Resolver addresses you expect to see. A resolver outside this list
    /// appearing after a recorded snapshot is reported as an unexpected change.
    /// Empty = no allow-list (only heuristic change classification).
    pub expected_resolvers: Vec<String>,
    /// Legacy 0.1.x key: names for `--probe`. Used as leak-test endpoints
    /// (type A) only when `leak_test.endpoints` is not set.
    pub probe_domains: Option<Vec<String>>,
    pub notes: Option<String>,
    pub timeouts: Timeouts,
    pub history: HistoryConfig,
    pub leak_test: LeakTestConfig,
    pub latency: LatencyConfig,
    pub dnssec_test: DnssecTestConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Timeouts {
    /// Per external command (resolvectl, nmcli, ip, mullvad), seconds. 1–60.
    pub command_secs: u64,
    /// Per DNS query in active checks, milliseconds. 100–10000.
    pub query_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            command_secs: 5,
            query_ms: 2000,
        }
    }
}

impl Timeouts {
    pub fn command(&self) -> Duration {
        Duration::from_secs(self.command_secs.clamp(1, 60))
    }
    pub fn query(&self) -> Duration {
        Duration::from_millis(self.query_ms.clamp(100, 10_000))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryConfig {
    /// Record a snapshot (only when it changed) after `status`, `report`, `changes`.
    pub enabled: bool,
    /// Keep at most this many snapshots (1–10000).
    pub max_entries: usize,
    /// Drop snapshots older than this many days (0 = no age limit).
    pub max_age_days: u32,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 200,
            max_age_days: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Endpoint {
    pub name: String,
    /// "A", "AAAA" or "TXT".
    #[serde(default = "default_qtype")]
    pub qtype: String,
}

fn default_qtype() -> String {
    "A".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LeakTestConfig {
    /// "Who is my resolver" names. Each query is answered by a third-party
    /// authoritative server, which learns the egress address of your
    /// recursive resolver. Disclosed in README and `--help`.
    pub endpoints: Option<Vec<Endpoint>>,
    /// Resolver egress addresses you expect (e.g. your VPN provider's). When
    /// set, observed egress outside the list is reported.
    pub expected_egress: Vec<String>,
}

pub fn default_leak_endpoints() -> Vec<Endpoint> {
    vec![
        // Akamai: A record = address of the resolver that asked.
        Endpoint {
            name: "whoami.akamai.net".into(),
            qtype: "A".into(),
        },
        // Google: TXT record = resolver address (and EDNS client subnet if sent).
        Endpoint {
            name: "o-o.myaddr.l.google.com".into(),
            qtype: "TXT".into(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LatencyConfig {
    /// Name queried for latency measurement (resolvers may forward it upstream).
    pub query_name: String,
    /// Queries per resolver (1–10).
    pub attempts: u32,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        Self {
            query_name: "example.com".into(),
            attempts: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnssecTestConfig {
    /// A DNSSEC-signed name; a validating path returns it with the AD flag.
    pub signed_domain: String,
    /// Optional deliberately broken-signature name; a validating path must
    /// refuse it (SERVFAIL). Not queried unless set.
    pub bogus_domain: Option<String>,
}

impl Default for DnssecTestConfig {
    fn default() -> Self {
        Self {
            signed_domain: "example.com".into(),
            bogus_domain: None,
        }
    }
}

impl Config {
    pub fn leak_endpoints(&self) -> Vec<Endpoint> {
        if let Some(e) = &self.leak_test.endpoints {
            return e.clone();
        }
        if let Some(d) = &self.probe_domains {
            return d
                .iter()
                .map(|n| Endpoint {
                    name: n.clone(),
                    qtype: "A".into(),
                })
                .collect();
        }
        default_leak_endpoints()
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = serde_json::from_str(text)?;
        if let Some(v) = cfg.schema_version {
            if v > CONFIG_SCHEMA_VERSION {
                bail!("config schema_version {v} is newer than this dnscheck supports ({CONFIG_SCHEMA_VERSION})");
            }
        }
        for e in cfg.leak_test.endpoints.iter().flatten() {
            if !matches!(e.qtype.to_ascii_uppercase().as_str(), "A" | "AAAA" | "TXT") {
                bail!(
                    "leak_test endpoint {} has unsupported qtype {:?} (use A, AAAA or TXT)",
                    e.name,
                    e.qtype
                );
            }
        }
        Ok(cfg)
    }

    pub fn load(explicit: Option<&Path>) -> Result<(Self, Option<PathBuf>)> {
        if let Some(p) = explicit {
            let text =
                fs::read_to_string(p).with_context(|| format!("reading config {}", p.display()))?;
            let cfg =
                Self::parse(&text).with_context(|| format!("parsing config {}", p.display()))?;
            return Ok((cfg, Some(p.to_path_buf())));
        }
        if let Some(dir) = config_dir() {
            let path = dir.join("config.json");
            if path.exists() {
                let text = fs::read_to_string(&path)
                    .with_context(|| format!("reading config {}", path.display()))?;
                let cfg = Self::parse(&text)
                    .with_context(|| format!("parsing config {}", path.display()))?;
                return Ok((cfg, Some(path)));
            }
        }
        Ok((Config::default(), None))
    }
}

fn xdg_base(var: &str, fallback: &str) -> Option<PathBuf> {
    match std::env::var_os(var) {
        Some(v) if Path::new(&v).is_absolute() => Some(PathBuf::from(v)),
        _ => std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)),
    }
}

pub fn config_dir() -> Option<PathBuf> {
    xdg_base("XDG_CONFIG_HOME", ".config").map(|p| p.join("dnscheck"))
}

pub fn state_dir() -> Option<PathBuf> {
    xdg_base("XDG_STATE_HOME", ".local/state").map(|p| p.join("dnscheck"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_config_still_parses() {
        let c = Config::parse(
            r#"{"probe_domains":["whoami.example.com"],"known_isp_resolvers":[],"notes":null}"#,
        )
        .unwrap();
        assert_eq!(
            c.leak_endpoints(),
            vec![Endpoint {
                name: "whoami.example.com".into(),
                qtype: "A".into()
            }]
        );
        assert!(c.history.enabled);
    }

    #[test]
    fn explicit_endpoints_win_and_are_validated() {
        let c = Config::parse(r#"{"leak_test":{"endpoints":[{"name":"t.example.com","qtype":"TXT"}]},"probe_domains":["x.example.com"]}"#).unwrap();
        assert_eq!(c.leak_endpoints()[0].qtype, "TXT");
        assert!(Config::parse(
            r#"{"leak_test":{"endpoints":[{"name":"t.example.com","qtype":"MX"}]}}"#
        )
        .is_err());
    }

    #[test]
    fn newer_schema_is_refused() {
        assert!(Config::parse(r#"{"schema_version": 99}"#).is_err());
    }

    #[test]
    fn timeouts_are_clamped() {
        let t = Timeouts {
            command_secs: 0,
            query_ms: 1,
        };
        assert_eq!(t.command(), Duration::from_secs(1));
        assert_eq!(t.query(), Duration::from_millis(100));
    }
}
