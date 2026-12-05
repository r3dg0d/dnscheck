//! systemd-resolved via `resolvectl`.
//!
//! Prefers `resolvectl --json=short status` (systemd ≥ 257). Falls back to
//! parsing the human `resolvectl status` output on older systemd. DNSSEC
//! verdict counters come from `resolvectl statistics` (JSON or text).

use super::SourceStatus;
use crate::proc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ResolvedStatus {
    pub source: SourceStatus,
    /// "json" or "text" — which resolvectl output was parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub global: ResolvedScope,
    pub links: Vec<ResolvedScope>,
    pub fallback_servers: Vec<ServerAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolv_conf_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics: Option<ResolvedStatistics>,
}

/// The global scope (no ifname) or one link.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ResolvedScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    /// Effective DefaultRoute flag (links only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_route: Option<bool>,
    pub servers: Vec<ServerAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_server: Option<ServerAddr>,
    /// Search and routing domains. `route_only` = configured as `~domain`.
    pub domains: Vec<Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_over_tls: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_supported: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llmnr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerAddr {
    /// IP address without port, zone or server name.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// TLS server name (SNI) for DNS-over-TLS, from `addr#name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

impl ServerAddr {
    pub fn plain(address: &str) -> Self {
        Self {
            address: address.to_string(),
            port: None,
            server_name: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Domain {
    /// Without leading `~`; the root routing domain is ".".
    pub name: String,
    pub route_only: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ResolvedStatistics {
    pub dnssec_secure: u64,
    pub dnssec_insecure: u64,
    pub dnssec_bogus: u64,
    pub dnssec_indeterminate: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_transactions: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_timeouts: Option<u64>,
}

/// Query resolvectl. `None` when resolvectl is not installed.
pub fn query(timeout: Duration) -> Option<ResolvedStatus> {
    let mut status = query_status_only(timeout)?;
    if status.source.is_ok() {
        status.statistics = statistics(timeout);
    }
    Some(status)
}

/// Status without statistics (used for the consistency re-read).
pub fn query_status_only(timeout: Duration) -> Option<ResolvedStatus> {
    proc::which("resolvectl")?;
    let status = match proc::run(
        "resolvectl",
        &["--no-ask-password", "--json=short", "status"],
        timeout,
    ) {
        Ok(out) => match parse_json_status(&out.stdout) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("resolvectl JSON unusable ({e}); using text output");
                text_status(timeout)
            }
        },
        // Older resolvectl rejects --json; a timeout is reported as-is.
        Err(e) if e.is_timeout() => ResolvedStatus {
            source: SourceStatus::from_error(&e),
            ..Default::default()
        },
        Err(_) => text_status(timeout),
    };
    Some(status)
}

fn text_status(timeout: Duration) -> ResolvedStatus {
    match proc::run(
        "resolvectl",
        &["--no-ask-password", "status", "--no-pager"],
        timeout,
    ) {
        Ok(out) => {
            let mut s = parse_text_status(&out.stdout);
            s.source = SourceStatus::ok("resolvectl status");
            s
        }
        Err(e) => ResolvedStatus {
            source: SourceStatus::from_error(&e),
            ..Default::default()
        },
    }
}

fn statistics(timeout: Duration) -> Option<ResolvedStatistics> {
    match proc::run(
        "resolvectl",
        &["--no-ask-password", "--json=short", "statistics"],
        timeout,
    ) {
        Ok(out) => {
            if let Some(s) = parse_json_statistics(&out.stdout) {
                return Some(s);
            }
        }
        // Statistics need privileges on recent systemd. --no-ask-password makes
        // that a plain "access denied" instead of a polkit password dialog on
        // the desktop; the text form would fail the same way.
        Err(proc::CmdError::Failed { stderr, .. })
            if stderr.contains("ermission denied") || stderr.contains("ccess denied") =>
        {
            return None;
        }
        Err(e) if e.is_timeout() => return None,
        Err(_) => {}
    }
    let out = proc::run(
        "resolvectl",
        &["--no-ask-password", "statistics", "--no-pager"],
        timeout,
    )
    .ok()?;
    parse_text_statistics(&out.stdout)
}

// ---------- JSON ----------

fn server_from_json(v: &Value) -> Option<ServerAddr> {
    let addr = v.get("addressString").and_then(Value::as_str)?;
    let port = v
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 53);
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut s = parse_server_token(addr)?;
    if s.port.is_none() {
        s.port = port;
    }
    if s.server_name.is_none() {
        s.server_name = name;
    }
    Some(s)
}

fn servers_from(v: Option<&Value>) -> Vec<ServerAddr> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(server_from_json).collect())
        .unwrap_or_default()
}

fn domains_from(v: Option<&Value>) -> Vec<Domain> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|d| {
                    let name = d.get("name").and_then(Value::as_str)?;
                    let route_only = d.get("routeOnly").and_then(Value::as_bool).unwrap_or(false);
                    Some(normalize_domain(name, route_only))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_domain(raw: &str, route_only: bool) -> Domain {
    let (name, tilde) = match raw.strip_prefix('~') {
        Some(rest) => (rest, true),
        None => (raw, false),
    };
    let name = name.trim_end_matches('.');
    Domain {
        name: if name.is_empty() {
            ".".into()
        } else {
            name.to_ascii_lowercase()
        },
        route_only: route_only || tilde,
    }
}

fn str_field(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn scope_from_json(v: &Value) -> ResolvedScope {
    ResolvedScope {
        ifname: str_field(v, "ifname"),
        ifindex: v
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|i| u32::try_from(i).ok()),
        default_route: v.get("defaultRoute").and_then(Value::as_bool),
        servers: servers_from(v.get("servers")),
        current_server: v.get("currentServer").and_then(server_from_json),
        domains: domains_from(v.get("searchDomains")),
        dns_over_tls: str_field(v, "dnsOverTLS"),
        dnssec: str_field(v, "dnssec"),
        dnssec_supported: v.get("dnssecSupported").and_then(Value::as_bool),
        llmnr: str_field(v, "llmnr"),
        mdns: str_field(v, "mDNS"),
    }
}

pub fn parse_json_status(text: &str) -> Result<ResolvedStatus, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|e| e.to_string())?;
    let arr = v.as_array().ok_or("expected a JSON array")?;
    let mut st = ResolvedStatus {
        source: SourceStatus::ok("resolvectl --json=short status"),
        format: Some("json".into()),
        ..Default::default()
    };
    let mut saw_global = false;
    for e in arr {
        if e.get("ifname").is_some() || e.get("ifindex").is_some() {
            st.links.push(scope_from_json(e));
        } else {
            saw_global = true;
            st.global = scope_from_json(e);
            st.fallback_servers = servers_from(e.get("fallbackServers"));
            st.resolv_conf_mode = str_field(e, "resolvConfMode");
        }
    }
    if !saw_global && st.links.is_empty() {
        return Err("no global or link entries".into());
    }
    st.links.sort_by_key(|l| l.ifindex.unwrap_or(u32::MAX));
    Ok(st)
}

pub fn parse_json_statistics(text: &str) -> Option<ResolvedStatistics> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let d = v.get("dnssec")?;
    let n = |k: &str| d.get(k).and_then(Value::as_u64).unwrap_or(0);
    let t = v.get("transactions");
    Some(ResolvedStatistics {
        dnssec_secure: n("secure"),
        dnssec_insecure: n("insecure"),
        dnssec_bogus: n("bogus"),
        dnssec_indeterminate: n("indeterminate"),
        total_transactions: t
            .and_then(|t| t.get("totalTransactions"))
            .and_then(Value::as_u64),
        total_timeouts: t
            .and_then(|t| t.get("totalTimeouts"))
            .and_then(Value::as_u64),
    })
}

// ---------- text ----------

/// Parse one server token as printed by resolvectl:
/// `192.0.2.1`, `192.0.2.1:853`, `192.0.2.1#dns.example`, `[2001:db8::1]:853#dns.example`,
/// `2001:db8::1%3#dns.example`, `fe80::1%eth0`.
pub fn parse_server_token(tok: &str) -> Option<ServerAddr> {
    let (addr_part, name) = match tok.split_once('#') {
        Some((a, n)) if !n.is_empty() => (a, Some(n.to_string())),
        Some((a, _)) => (a, None),
        None => (tok, None),
    };
    let (host, port) = if let Some(rest) = addr_part.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
        (h, port)
    } else if addr_part.matches(':').count() == 1 {
        let (h, p) = addr_part.split_once(':')?;
        (h, Some(p.parse().ok()?))
    } else {
        (addr_part, None)
    };
    let host = host.split('%').next().unwrap_or(host);
    host.parse::<std::net::IpAddr>().ok()?;
    Some(ServerAddr {
        address: host.to_string(),
        port: port.filter(|p| *p != 53),
        server_name: name,
    })
}

fn servers_in(rest: &str) -> Vec<ServerAddr> {
    rest.split_whitespace()
        .filter_map(parse_server_token)
        .collect()
}

fn parse_protocols(rest: &str, scope: &mut ResolvedScope) {
    for tok in rest.split_whitespace() {
        let (on, name) = match tok.chars().next() {
            Some('+') => (true, &tok[1..]),
            Some('-') => (false, &tok[1..]),
            _ => {
                if let Some(v) = tok.strip_prefix("DNSOverTLS=") {
                    scope.dns_over_tls = Some(v.to_string());
                } else if let Some(v) = tok.strip_prefix("DNSSEC=") {
                    let (mode, sup) = v.split_once('/').unwrap_or((v, ""));
                    scope.dnssec = Some(mode.to_string());
                    scope.dnssec_supported = match sup {
                        "supported" => Some(true),
                        "unsupported" => Some(false),
                        _ => None,
                    };
                }
                continue;
            }
        };
        match name {
            "DefaultRoute" => scope.default_route = Some(on),
            "DNSOverTLS" => {
                scope
                    .dns_over_tls
                    .get_or_insert_with(|| if on { "yes" } else { "no" }.to_string());
            }
            "LLMNR" => {
                scope
                    .llmnr
                    .get_or_insert_with(|| if on { "yes" } else { "no" }.to_string());
            }
            "mDNS" => {
                scope
                    .mdns
                    .get_or_insert_with(|| if on { "yes" } else { "no" }.to_string());
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum LastList {
    None,
    Servers,
    Fallback,
    Domains,
}

pub fn parse_text_status(text: &str) -> ResolvedStatus {
    let mut st = ResolvedStatus {
        format: Some("text".into()),
        ..Default::default()
    };
    let mut cur: Option<ResolvedScope> = None; // None = global
    let mut last = LastList::None;

    fn scope<'a>(
        st: &'a mut ResolvedStatus,
        cur: &'a mut Option<ResolvedScope>,
    ) -> &'a mut ResolvedScope {
        match cur {
            Some(s) => s,
            None => &mut st.global,
        }
    }

    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            last = LastList::None;
            continue;
        }
        if t == "Global" {
            if let Some(s) = cur.take() {
                st.links.push(s);
            }
            last = LastList::None;
            continue;
        }
        if let Some(rest) = t.strip_prefix("Link ") {
            // "Link 3 (wlan0)"
            if let Some((idx, name)) = rest.split_once(' ') {
                if let (Ok(i), Some(n)) = (
                    idx.parse::<u32>(),
                    name.strip_prefix('(').and_then(|n| n.strip_suffix(')')),
                ) {
                    if let Some(s) = cur.take() {
                        st.links.push(s);
                    }
                    cur = Some(ResolvedScope {
                        ifname: Some(n.to_string()),
                        ifindex: Some(i),
                        ..Default::default()
                    });
                    last = LastList::None;
                    continue;
                }
            }
        }
        // Keys start with an uppercase letter ("DNS Servers") or contain a
        // space ("resolv.conf mode"); IPv6 continuation lines are lowercase hex.
        let kv = t.split_once(':').filter(|(k, _)| {
            k.chars().next().is_some_and(|c| c.is_ascii_uppercase()) || k.contains(' ')
        });
        let Some((key, val)) = kv else {
            // continuation line
            match last {
                LastList::Servers => scope(&mut st, &mut cur).servers.extend(servers_in(t)),
                LastList::Fallback => st.fallback_servers.extend(servers_in(t)),
                LastList::Domains => {
                    let s = scope(&mut st, &mut cur);
                    s.domains
                        .extend(t.split_whitespace().map(|d| normalize_domain(d, false)));
                }
                LastList::None => {}
            }
            continue;
        };
        let val = val.trim();
        last = LastList::None;
        match key.trim() {
            "Protocols" => parse_protocols(val, scope(&mut st, &mut cur)),
            "resolv.conf mode" => st.resolv_conf_mode = Some(val.to_string()),
            "Current DNS Server" => {
                scope(&mut st, &mut cur).current_server =
                    parse_server_token(val.split_whitespace().next().unwrap_or(""))
            }
            "DNS Servers" | "DNS Server" => {
                scope(&mut st, &mut cur).servers.extend(servers_in(val));
                last = LastList::Servers;
            }
            "Fallback DNS Servers" | "Fallback DNS Server" => {
                st.fallback_servers.extend(servers_in(val));
                last = LastList::Fallback;
            }
            "DNS Domain" | "DNS Domains" => {
                scope(&mut st, &mut cur)
                    .domains
                    .extend(val.split_whitespace().map(|d| normalize_domain(d, false)));
                last = LastList::Domains;
            }
            "DNSOverTLS setting" => scope(&mut st, &mut cur).dns_over_tls = Some(val.to_string()),
            "DNSSEC setting" => scope(&mut st, &mut cur).dnssec = Some(val.to_string()),
            "DNSSEC supported" => scope(&mut st, &mut cur).dnssec_supported = Some(val == "yes"),
            "LLMNR setting" => scope(&mut st, &mut cur).llmnr = Some(val.to_string()),
            "MulticastDNS setting" => scope(&mut st, &mut cur).mdns = Some(val.to_string()),
            "DefaultRoute setting" | "Default Route" => {
                scope(&mut st, &mut cur).default_route = Some(val == "yes")
            }
            _ => {}
        }
    }
    if let Some(s) = cur.take() {
        st.links.push(s);
    }
    st
}

pub fn parse_text_statistics(text: &str) -> Option<ResolvedStatistics> {
    let mut s = ResolvedStatistics::default();
    let mut in_dnssec = false;
    let mut seen = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("DNSSEC Verdicts") {
            in_dnssec = true;
            continue;
        }
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let Ok(n) = v.trim().parse::<u64>() else {
            continue;
        };
        match (in_dnssec, k.trim()) {
            (true, "Secure") => (s.dnssec_secure, seen) = (n, true),
            (true, "Insecure") => s.dnssec_insecure = n,
            (true, "Bogus") => s.dnssec_bogus = n,
            (true, "Indeterminate") => s.dnssec_indeterminate = n,
            (_, "Total Transactions") => s.total_transactions = Some(n),
            (_, "Total Timeouts") => s.total_timeouts = Some(n),
            _ => {}
        }
    }
    seen.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = include_str!("../../tests/fixtures/resolvectl_status.json");
    const TEXT: &str = include_str!("../../tests/fixtures/resolvectl_status.txt");

    #[test]
    fn parses_json_status() {
        let st = parse_json_status(JSON).unwrap();
        assert_eq!(st.resolv_conf_mode.as_deref(), Some("stub"));
        assert_eq!(st.global.dns_over_tls.as_deref(), Some("opportunistic"));
        assert_eq!(st.fallback_servers.len(), 2);
        assert_eq!(
            st.fallback_servers[0].server_name.as_deref(),
            Some("dns.example")
        );
        let wg = st
            .links
            .iter()
            .find(|l| l.ifname.as_deref() == Some("wg0"))
            .unwrap();
        assert_eq!(wg.default_route, Some(true));
        assert_eq!(
            wg.domains,
            vec![Domain {
                name: ".".into(),
                route_only: true
            }]
        );
        assert_eq!(wg.servers[0].address, "10.64.0.1");
        let eth = st
            .links
            .iter()
            .find(|l| l.ifname.as_deref() == Some("eth0"))
            .unwrap();
        assert_eq!(eth.default_route, Some(false));
        assert!(eth.servers.iter().any(|s| s.address == "2001:db8:1::1"));
        assert_eq!(
            eth.domains[0],
            Domain {
                name: "lan.example".into(),
                route_only: false
            }
        );
    }

    #[test]
    fn parses_text_status_equivalently() {
        let st = parse_text_status(TEXT);
        assert_eq!(st.resolv_conf_mode.as_deref(), Some("stub"));
        assert_eq!(st.global.dns_over_tls.as_deref(), Some("opportunistic"));
        assert_eq!(st.global.dnssec.as_deref(), Some("allow-downgrade"));
        assert_eq!(st.global.dnssec_supported, Some(false));
        assert_eq!(st.fallback_servers.len(), 2);
        assert_eq!(
            st.fallback_servers[0].server_name.as_deref(),
            Some("dns.example")
        );
        let wg = st
            .links
            .iter()
            .find(|l| l.ifname.as_deref() == Some("wg0"))
            .unwrap();
        assert_eq!(wg.ifindex, Some(5));
        assert_eq!(wg.default_route, Some(true));
        assert_eq!(
            wg.domains,
            vec![Domain {
                name: ".".into(),
                route_only: true
            }]
        );
        let eth = st
            .links
            .iter()
            .find(|l| l.ifname.as_deref() == Some("eth0"))
            .unwrap();
        assert_eq!(eth.default_route, Some(false));
        assert_eq!(
            eth.servers.len(),
            3,
            "continuation lines are part of the list"
        );
        assert_eq!(eth.current_server.as_ref().unwrap().address, "192.0.2.53");
    }

    #[test]
    fn server_tokens() {
        assert_eq!(
            parse_server_token("192.0.2.1").unwrap(),
            ServerAddr::plain("192.0.2.1")
        );
        let s = parse_server_token("[2001:db8::1]:853#dns.example").unwrap();
        assert_eq!(
            (s.address.as_str(), s.port, s.server_name.as_deref()),
            ("2001:db8::1", Some(853), Some("dns.example"))
        );
        let s = parse_server_token("198.51.100.1:853#dot.example").unwrap();
        assert_eq!(s.port, Some(853));
        assert_eq!(parse_server_token("fe80::1%3").unwrap().address, "fe80::1");
        assert!(parse_server_token("not-an-ip").is_none());
    }

    #[test]
    fn statistics_both_formats() {
        let j = r#"{"transactions":{"totalTransactions":10,"totalTimeouts":1},"cache":{},"dnssec":{"secure":4,"insecure":2,"bogus":1,"indeterminate":0}}"#;
        let s = parse_json_statistics(j).unwrap();
        assert_eq!(
            (s.dnssec_secure, s.dnssec_bogus, s.total_transactions),
            (4, 1, Some(10))
        );
        let t = "Transactions\n  Total Transactions: 10\n  Total Timeouts: 1\n\nDNSSEC Verdicts\n  Secure: 4\n  Insecure: 2\n  Bogus: 1\n  Indeterminate: 0\n";
        assert_eq!(parse_text_statistics(t).unwrap(), s);
    }

    #[test]
    fn garbage_json_is_an_error() {
        assert!(parse_json_status("{}").is_err());
        assert!(parse_json_status("[]").is_err());
        assert!(parse_json_status("not json").is_err());
    }
}
