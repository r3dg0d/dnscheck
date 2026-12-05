//! Local state under `$XDG_STATE_HOME/dnscheck/` (dir 0700, files 0600):
//! - `history.json`: resolver-configuration snapshots (only when changed),
//!   with retention by count and age.
//! - `verification.json`: last result of each opt-in active check.
//!
//! Writes are atomic (O_EXCL temp + fsync + rename + dir fsync), never follow
//! symlinks, and run under an exclusive flock on `state.lock`.

use crate::view::DnsView;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

pub const HISTORY_SCHEMA_VERSION: u32 = 1;
pub const VERIFICATION_SCHEMA_VERSION: u32 = 1;

pub struct Store {
    dir: PathBuf,
}

pub struct Lock {
    _f: File,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn default_location() -> Option<Self> {
        crate::config::state_dir().map(Self::new)
    }

    #[cfg(test)]
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    fn ensure_dir(&self) -> Result<()> {
        match fs::symlink_metadata(&self.dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                bail!(
                    "{} is not a directory (or is a symlink); refusing to use it",
                    self.dir.display()
                )
            }
            Ok(_) => {}
            Err(_) => fs::create_dir_all(&self.dir)
                .with_context(|| format!("create {}", self.dir.display()))?,
        }
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 700 {}", self.dir.display()))
    }

    pub fn lock(&self) -> Result<Lock> {
        self.ensure_dir()?;
        let p = self.dir.join("state.lock");
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)
            .with_context(|| format!("open {}", p.display()))?;
        f.lock().with_context(|| format!("lock {}", p.display()))?;
        Ok(Lock { _f: f })
    }

    fn read(&self, name: &str) -> Result<Option<String>> {
        let p = self.dir.join(name);
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("stat {}", p.display())),
            Ok(m) if !m.file_type().is_file() => {
                bail!("{} is not a regular file; refusing to read it", p.display())
            }
            Ok(_) => Ok(Some(
                fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?,
            )),
        }
    }

    fn write_atomic(&self, _lock: &Lock, name: &str, data: &[u8]) -> Result<()> {
        self.ensure_dir()?;
        let target = self.dir.join(name);
        if let Ok(m) = fs::symlink_metadata(&target) {
            if !m.file_type().is_file() {
                bail!(
                    "{} is not a regular file; refusing to replace it",
                    target.display()
                );
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        let tmp = self
            .dir
            .join(format!(".{name}.{}.{nonce:x}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .with_context(|| format!("create {}", tmp.display()))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("rename into {}", target.display()));
        }
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("fsync {}", self.dir.display()))
    }

    // ---------- history ----------

    pub fn load_history(&self) -> Result<History> {
        match self.read("history.json")? {
            None => Ok(History::default()),
            Some(t) => parse_history(&t).context("history.json"),
        }
    }

    /// Append `summary` if it differs from the last entry, apply retention,
    /// always update `last_checked_at`. Returns the previous summary.
    pub fn record(
        &self,
        summary: &Summary,
        now: &str,
        retention: &crate::config::HistoryConfig,
    ) -> Result<Option<HistoryEntry>> {
        let lock = self.lock()?;
        let mut h = self.load_history()?;
        let prev = h.entries.last().cloned();
        if prev.as_ref().map(|p| &p.summary) != Some(summary) {
            h.entries.push(HistoryEntry {
                recorded_at: now.to_string(),
                summary: summary.clone(),
            });
        }
        h.last_checked_at = Some(now.to_string());
        h.apply_retention(retention, now);
        self.write_atomic(&lock, "history.json", &serde_json::to_vec_pretty(&h)?)?;
        Ok(prev)
    }

    // ---------- verification ----------

    pub fn load_verification(&self) -> Result<Verification> {
        match self.read("verification.json")? {
            None => Ok(Verification::default()),
            Some(t) => {
                let v: serde_json::Value =
                    serde_json::from_str(&t).context("verification.json: invalid JSON")?;
                match v.get("schema_version").and_then(|x| x.as_u64()) {
                    Some(1) => Ok(serde_json::from_value(v)?),
                    other => bail!("verification.json schema_version {other:?} is not supported (expects {VERIFICATION_SCHEMA_VERSION})"),
                }
            }
        }
    }

    pub fn save_verification(&self, kind: &str, rec: VerificationRecord) -> Result<()> {
        let lock = self.lock()?;
        let mut v = self.load_verification()?.normalized();
        match kind {
            "leaktest" => v.leaktest = Some(rec),
            "latency" => v.latency = Some(rec),
            "dnssec" => v.dnssec = Some(rec),
            _ => bail!("unknown verification kind {kind}"),
        }
        self.write_atomic(&lock, "verification.json", &serde_json::to_vec_pretty(&v)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct History {
    pub schema_version: u32,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    pub entries: Vec<HistoryEntry>,
}

impl Default for History {
    fn default() -> Self {
        Self {
            schema_version: HISTORY_SCHEMA_VERSION,
            last_checked_at: None,
            entries: Vec::new(),
        }
    }
}

pub fn parse_history(text: &str) -> Result<History> {
    let v: serde_json::Value = serde_json::from_str(text).context("invalid JSON")?;
    match v.get("schema_version").and_then(|x| x.as_u64()) {
        Some(n) if n == u64::from(HISTORY_SCHEMA_VERSION) => Ok(serde_json::from_value(v)?),
        Some(n) => bail!("history schema_version {n} is not supported by this dnscheck (expects {HISTORY_SCHEMA_VERSION}); move the file aside"),
        None => bail!("history file has no schema_version"),
    }
}

impl History {
    pub fn apply_retention(&mut self, r: &crate::config::HistoryConfig, now: &str) {
        if r.max_age_days > 0 {
            if let Ok(now) = chrono::DateTime::parse_from_rfc3339(now) {
                let cutoff = now - chrono::Duration::days(i64::from(r.max_age_days));
                let last = self.entries.len().saturating_sub(1);
                let mut i = 0;
                // Keep the newest entry regardless of age: it is the current baseline.
                self.entries.retain(|e| {
                    let keep = i == last
                        || chrono::DateTime::parse_from_rfc3339(&e.recorded_at)
                            .is_ok_and(|t| t >= cutoff);
                    i += 1;
                    keep
                });
            }
        }
        let max = r.max_entries.clamp(1, 10_000);
        if self.entries.len() > max {
            let drop = self.entries.len() - max;
            self.entries.drain(..drop);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub recorded_at: String,
    pub summary: Summary,
}

/// What is compared between snapshots. Stored unredacted in the private state file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Summary {
    pub resolver_manager: String,
    pub resolv_conf_nameservers: Vec<String>,
    pub global_servers: Vec<String>,
    pub fallback_servers: Vec<String>,
    pub links: Vec<LinkSummary>,
    pub dot_configured: String,
    pub dnssec_configured: String,
    pub vpn_links_up: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LinkSummary {
    pub ifname: String,
    pub vpn: bool,
    pub servers: Vec<String>,
    pub routing_domains: Vec<String>,
    pub search_domains: Vec<String>,
    pub default_route: Option<bool>,
    pub dns_over_tls: Option<String>,
}

impl Summary {
    pub fn from_view(v: &DnsView) -> Self {
        let addrs = |s: &[crate::view::ServerView]| {
            let mut a: Vec<String> = s.iter().map(|x| x.address.clone()).collect();
            a.sort();
            a
        };
        let mut links: Vec<LinkSummary> = v
            .links
            .iter()
            .filter(|l| !l.servers.is_empty() || !l.routing_domains.is_empty())
            .map(|l| LinkSummary {
                ifname: l.ifname.clone(),
                vpn: l.vpn,
                servers: addrs(&l.servers),
                routing_domains: l.routing_domains.clone(),
                search_domains: l.search_domains.clone(),
                default_route: l.default_route_dns,
                dns_over_tls: l.dns_over_tls.clone(),
            })
            .collect();
        links.sort_by(|a, b| a.ifname.cmp(&b.ifname));
        let mut vpn = v.vpn.vpn_links_up.clone();
        vpn.sort();
        Summary {
            resolver_manager: v.resolver_manager.clone(),
            resolv_conf_nameservers: v
                .resolv_conf
                .as_ref()
                .map(|r| addrs(&r.nameservers))
                .unwrap_or_default(),
            global_servers: v
                .global
                .as_ref()
                .map(|g| addrs(&g.servers))
                .unwrap_or_default(),
            fallback_servers: addrs(&v.fallback_servers),
            links,
            dot_configured: v.encryption.dot_configured.clone(),
            dnssec_configured: v.dnssec.configured.clone(),
            vpn_links_up: vpn,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Change {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
    pub detail: String,
    /// Heuristic: the change weakens privacy or contradicts `expected_resolvers`.
    pub unexpected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn strength(dot: &str) -> u8 {
    match dot {
        "enforced" | "yes" => 3,
        "mixed" => 2,
        "opportunistic" => 1,
        _ => 0,
    }
}

fn dnssec_strength(m: &str) -> u8 {
    match m {
        "yes" | "true" => 2,
        "allow-downgrade" => 1,
        _ => 0,
    }
}

/// Classify the differences between two snapshots. `show` formats addresses
/// for output (redaction).
pub fn diff(
    prev: &Summary,
    cur: &Summary,
    expected: &[String],
    show: &dyn Fn(&str) -> String,
) -> Vec<Change> {
    let mut out = Vec::new();
    let vpn_up = !cur.vpn_links_up.is_empty();
    let list = |v: &[String]| v.iter().map(|a| show(a)).collect::<Vec<_>>().join(", ");
    let not_expected = |a: &String| !expected.is_empty() && !expected.iter().any(|e| e == a);

    if prev.resolver_manager != cur.resolver_manager {
        out.push(Change {
            kind: "resolver_manager_changed".into(),
            ifname: None,
            detail: format!("{} → {}", prev.resolver_manager, cur.resolver_manager),
            unexpected: true,
            reason: Some(
                "the system resolver changed; split-DNS/DoT/DNSSEC settings may no longer apply"
                    .into(),
            ),
        });
    }
    for (kind, a, b) in [
        (
            "resolv_conf_changed",
            &prev.resolv_conf_nameservers,
            &cur.resolv_conf_nameservers,
        ),
        (
            "global_servers_changed",
            &prev.global_servers,
            &cur.global_servers,
        ),
        (
            "fallback_servers_changed",
            &prev.fallback_servers,
            &cur.fallback_servers,
        ),
    ] {
        if a != b {
            let added: Vec<String> = b.iter().filter(|x| !a.contains(x)).cloned().collect();
            let unexp = added.iter().any(not_expected);
            out.push(Change {
                kind: kind.into(),
                ifname: None,
                detail: format!("[{}] → [{}]", list(a), list(b)),
                unexpected: unexp,
                reason: unexp.then(|| "a resolver outside expected_resolvers appeared".into()),
            });
        }
    }
    if prev.vpn_links_up != cur.vpn_links_up {
        out.push(Change {
            kind: "vpn_links_changed".into(),
            ifname: None,
            detail: format!(
                "[{}] → [{}]",
                prev.vpn_links_up.join(", "),
                cur.vpn_links_up.join(", ")
            ),
            unexpected: false,
            reason: None,
        });
    }
    if prev.dot_configured != cur.dot_configured {
        let weaker = strength(&cur.dot_configured) < strength(&prev.dot_configured);
        out.push(Change {
            kind: "dot_changed".into(),
            ifname: None,
            detail: format!("{} → {}", prev.dot_configured, cur.dot_configured),
            unexpected: weaker,
            reason: weaker.then(|| "DNS-over-TLS became weaker".into()),
        });
    }
    if prev.dnssec_configured != cur.dnssec_configured {
        let weaker =
            dnssec_strength(&cur.dnssec_configured) < dnssec_strength(&prev.dnssec_configured);
        out.push(Change {
            kind: "dnssec_changed".into(),
            ifname: None,
            detail: format!("{} → {}", prev.dnssec_configured, cur.dnssec_configured),
            unexpected: weaker,
            reason: weaker.then(|| "DNSSEC mode became weaker".into()),
        });
    }

    for l in &cur.links {
        match prev.links.iter().find(|p| p.ifname == l.ifname) {
            None => {
                let leak = vpn_up
                    && !l.vpn
                    && (l.default_route == Some(true)
                        || l.routing_domains.iter().any(|d| d == "."));
                let unexp_addr = l.servers.iter().any(not_expected);
                out.push(Change {
                    kind: "link_added".into(),
                    ifname: Some(l.ifname.clone()),
                    detail: format!("servers [{}]", list(&l.servers)),
                    unexpected: leak || unexp_addr,
                    reason: if leak {
                        Some("non-VPN link became a DNS default route while a VPN is up".into())
                    } else if unexp_addr {
                        Some("a resolver outside expected_resolvers appeared".into())
                    } else {
                        None
                    },
                });
            }
            Some(p) => {
                if p.servers != l.servers {
                    let added: Vec<String> = l
                        .servers
                        .iter()
                        .filter(|x| !p.servers.contains(x))
                        .cloned()
                        .collect();
                    let vpn_lost = l.vpn && vpn_up && l.servers.is_empty();
                    let leak =
                        vpn_up && !l.vpn && !added.is_empty() && l.default_route == Some(true);
                    let unexp_addr = added.iter().any(not_expected);
                    let reason = if vpn_lost {
                        Some("VPN link lost its DNS servers while the VPN is up")
                    } else if leak {
                        Some("new resolver on a non-VPN default-route link while a VPN is up")
                    } else if unexp_addr {
                        Some("a resolver outside expected_resolvers appeared")
                    } else {
                        None
                    };
                    out.push(Change {
                        kind: "servers_changed".into(),
                        ifname: Some(l.ifname.clone()),
                        detail: format!("[{}] → [{}]", list(&p.servers), list(&l.servers)),
                        unexpected: reason.is_some(),
                        reason: reason.map(Into::into),
                    });
                }
                if p.default_route != l.default_route || p.routing_domains != l.routing_domains {
                    let leak = vpn_up
                        && !l.vpn
                        && l.default_route == Some(true)
                        && p.default_route != Some(true);
                    out.push(Change {
                        kind: "routing_changed".into(),
                        ifname: Some(l.ifname.clone()),
                        detail: format!(
                            "default route {:?} → {:?}; routing domains [{}] → [{}]",
                            p.default_route,
                            l.default_route,
                            p.routing_domains.join(" "),
                            l.routing_domains.join(" ")
                        ),
                        unexpected: leak,
                        reason: leak.then(|| {
                            "non-VPN link became a DNS default route while a VPN is up".into()
                        }),
                    });
                }
                if p.dns_over_tls != l.dns_over_tls {
                    let weaker = strength(l.dns_over_tls.as_deref().unwrap_or(""))
                        < strength(p.dns_over_tls.as_deref().unwrap_or(""));
                    out.push(Change {
                        kind: "link_dot_changed".into(),
                        ifname: Some(l.ifname.clone()),
                        detail: format!("{:?} → {:?}", p.dns_over_tls, l.dns_over_tls),
                        unexpected: weaker,
                        reason: weaker.then(|| "DNS-over-TLS became weaker".into()),
                    });
                }
            }
        }
    }
    for p in &prev.links {
        if !cur.links.iter().any(|l| l.ifname == p.ifname) {
            let vpn_lost = p.vpn && vpn_up;
            out.push(Change {
                kind: "link_removed".into(),
                ifname: Some(p.ifname.clone()),
                detail: format!("servers were [{}]", list(&p.servers)),
                unexpected: vpn_lost,
                reason: vpn_lost
                    .then(|| "a VPN link's DNS disappeared while a VPN is still up".into()),
            });
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Verification {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaktest: Option<VerificationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<VerificationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<VerificationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationRecord {
    pub at: String,
    /// The report `state` of that run.
    pub state: String,
    /// Redacted result summary (same shape as the command's `dns` field).
    pub result: serde_json::Value,
}

impl Verification {
    pub fn normalized(mut self) -> Self {
        self.schema_version = VERIFICATION_SCHEMA_VERSION;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HistoryConfig;

    fn summary(servers: &[&str]) -> Summary {
        Summary {
            resolver_manager: "systemd-resolved".into(),
            links: vec![LinkSummary {
                ifname: "eth0".into(),
                servers: servers.iter().map(|s| s.to_string()).collect(),
                default_route: Some(true),
                ..Default::default()
            }],
            dot_configured: "off".into(),
            dnssec_configured: "no".into(),
            ..Default::default()
        }
    }

    fn mode(p: &std::path::Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn record_only_on_change_with_private_files() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("dnscheck"));
        let r = HistoryConfig::default();
        assert!(store
            .record(&summary(&["192.0.2.1"]), "2026-01-01T00:00:00Z", &r)
            .unwrap()
            .is_none());
        assert!(store
            .record(&summary(&["192.0.2.1"]), "2026-01-01T01:00:00Z", &r)
            .unwrap()
            .is_some());
        store
            .record(&summary(&["192.0.2.2"]), "2026-01-01T02:00:00Z", &r)
            .unwrap();
        let h = store.load_history().unwrap();
        assert_eq!(h.entries.len(), 2);
        assert_eq!(h.last_checked_at.as_deref(), Some("2026-01-01T02:00:00Z"));
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(mode(&store.dir().join("history.json")), 0o600);
        // no temp files left behind
        assert!(fs::read_dir(store.dir())
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")));
    }

    #[test]
    fn retention_by_count_and_age_keeps_newest() {
        let mut h = History::default();
        for i in 0..5 {
            h.entries.push(HistoryEntry {
                recorded_at: format!("2026-01-0{}T00:00:00Z", i + 1),
                summary: summary(&[]),
            });
        }
        h.apply_retention(
            &HistoryConfig {
                enabled: true,
                max_entries: 3,
                max_age_days: 0,
            },
            "2026-01-05T00:00:00Z",
        );
        assert_eq!(h.entries.len(), 3);
        h.apply_retention(
            &HistoryConfig {
                enabled: true,
                max_entries: 100,
                max_age_days: 1,
            },
            "2026-03-01T00:00:00Z",
        );
        assert_eq!(h.entries.len(), 1, "newest entry is kept as baseline");
        assert_eq!(h.entries[0].recorded_at, "2026-01-05T00:00:00Z");
    }

    #[test]
    fn refuses_newer_schema_and_symlinks() {
        assert!(parse_history(r#"{"schema_version":2,"entries":[]}"#).is_err());
        assert!(parse_history(r#"{"entries":[]}"#).is_err());
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("dnscheck");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(d.path().join("elsewhere"), dir.join("history.json")).unwrap();
        let store = Store::new(dir);
        assert!(store.load_history().is_err());
        assert!(store
            .record(
                &summary(&[]),
                "2026-01-01T00:00:00Z",
                &HistoryConfig::default()
            )
            .is_err());
        assert!(!d.path().join("elsewhere").exists());
    }

    #[test]
    fn verification_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::new(d.path().join("s"));
        store
            .save_verification(
                "latency",
                VerificationRecord {
                    at: "2026-01-01T00:00:00Z".into(),
                    state: "succeeded".into(),
                    result: serde_json::json!({"x":1}),
                },
            )
            .unwrap();
        let v = store.load_verification().unwrap();
        assert_eq!(v.latency.unwrap().state, "succeeded");
        assert!(v.leaktest.is_none());
    }

    #[test]
    fn diff_classifies_unexpected_changes() {
        let show = |a: &str| a.to_string();
        let mut prev = summary(&["192.0.2.1"]);
        prev.links.push(LinkSummary {
            ifname: "wg0".into(),
            vpn: true,
            servers: vec!["10.64.0.1".into()],
            routing_domains: vec![".".into()],
            default_route: Some(true),
            ..Default::default()
        });
        prev.vpn_links_up = vec!["wg0".into()];
        prev.dot_configured = "enforced".into();
        let mut cur = prev.clone();
        cur.links[0].servers.push("192.0.2.99".into());
        cur.dot_configured = "opportunistic".into();
        cur.links[1].servers.clear();
        let ch = diff(&prev, &cur, &[], &show);
        let eth = ch
            .iter()
            .find(|c| c.kind == "servers_changed" && c.ifname.as_deref() == Some("eth0"))
            .unwrap();
        assert!(
            eth.unexpected,
            "new resolver on non-VPN default route while VPN up"
        );
        assert!(
            ch.iter()
                .find(|c| c.kind == "dot_changed")
                .unwrap()
                .unexpected
        );
        assert!(
            ch.iter()
                .find(|c| c.ifname.as_deref() == Some("wg0"))
                .unwrap()
                .unexpected
        );

        // Without VPN, a new LAN resolver is expected unless an allow-list says otherwise.
        let a = summary(&["192.0.2.1"]);
        let b = summary(&["192.0.2.1", "192.0.2.2"]);
        assert!(!diff(&a, &b, &[], &show)[0].unexpected);
        assert!(diff(&a, &b, &["192.0.2.1".into()], &show)[0].unexpected);
        assert!(diff(&a, &a, &[], &show).is_empty());
    }
}
