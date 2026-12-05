//! Which link/resolver a name would be sent to, following systemd-resolved's
//! documented routing rules (systemd-resolved.service(8), "Protocols and
//! Routing"). Computed from configuration — no query is sent.

use crate::view::{DnsView, LinkView, ServerView};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteDecision {
    pub domain: String,
    /// "unicast-dns", "mdns", "llmnr-or-search", or "resolv.conf-order".
    pub mechanism: String,
    /// The routing/search domain that matched (None = default route).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_domain: Option<String>,
    pub scopes: Vec<RouteScope>,
    /// Only resolved's fallback servers would be used.
    pub uses_fallback: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteScope {
    pub ifname: String,
    pub vpn: bool,
    pub servers: Vec<ServerView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_over_tls: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<String>,
    pub reason: String,
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Labels of `suffix` if `name` equals or is below it; "." matches everything with 0.
fn match_len(name: &str, suffix: &str) -> Option<usize> {
    if suffix == "." || suffix.is_empty() {
        return Some(0);
    }
    if name == suffix || name.ends_with(&format!(".{suffix}")) {
        Some(suffix.split('.').count())
    } else {
        None
    }
}

fn scope(l: &LinkView, reason: String) -> RouteScope {
    RouteScope {
        ifname: l.ifname.clone(),
        vpn: l.vpn,
        servers: l.servers.clone(),
        dns_over_tls: l.dns_over_tls.clone(),
        dnssec: l.dnssec.clone(),
        reason,
    }
}

/// Scopes that receive names matching no routing domain.
pub fn default_scopes(view: &DnsView) -> Vec<RouteScope> {
    let mut out = Vec::new();
    if let Some(g) = view.global.as_ref().filter(|g| !g.servers.is_empty()) {
        out.push(scope(
            g,
            "global DNS servers receive unmatched names".into(),
        ));
    }
    for l in view.links.iter().filter(|l| !l.servers.is_empty() && l.up) {
        if l.default_route_dns == Some(true) || l.routing_domains.iter().any(|d| d == ".") {
            out.push(scope(l, "link is a DNS default route".into()));
        }
    }
    out
}

pub fn route(view: &DnsView, domain: &str) -> RouteDecision {
    let name = normalize(domain);
    let mut d = RouteDecision {
        domain: name.clone(),
        mechanism: "unicast-dns".into(),
        matched_domain: None,
        scopes: Vec::new(),
        uses_fallback: false,
        notes: Vec::new(),
    };

    if view.resolver_manager != "systemd-resolved" {
        d.mechanism = "resolv.conf-order".into();
        if let Some(rc) = &view.resolv_conf {
            d.scopes.push(RouteScope {
                ifname: "resolv.conf".into(),
                vpn: false,
                servers: rc.nameservers.clone(),
                dns_over_tls: None,
                dnssec: None,
                reason: "glibc tries resolv.conf nameservers in order".into(),
            });
        }
        d.notes.push(format!(
            "systemd-resolved is not the system resolver (manager: {}); per-link routing does not apply.",
            view.resolver_manager
        ));
        return d;
    }

    if name.ends_with(".local") || name == "local" {
        d.mechanism = "mdns".into();
        d.notes.push("Names under .local are resolved with multicast DNS on the local network when mDNS is enabled, not sent to unicast resolvers.".into());
        return d;
    }
    if !name.contains('.') {
        d.mechanism = "llmnr-or-search".into();
        d.notes.push("Single-label names are expanded with search domains and/or resolved via LLMNR on the local network; they are not sent to unicast DNS as-is unless ResolveUnicastSingleLabel=yes.".into());
    }

    // Longest non-root routing/search-domain match wins; all scopes tied at that length get the query.
    let g = view.global.iter().filter(|g| !g.servers.is_empty());
    let candidates: Vec<&LinkView> = g
        .chain(view.links.iter().filter(|l| !l.servers.is_empty() && l.up))
        .collect();
    let mut best = 0usize;
    let mut matched: Vec<(&LinkView, String)> = Vec::new();
    for l in &candidates {
        for dom in l.routing_domains.iter().chain(&l.search_domains) {
            if let Some(n) = match_len(&name, dom).filter(|n| *n > 0) {
                if n > best {
                    best = n;
                    matched.clear();
                }
                if n == best && !matched.iter().any(|(m, _)| m.ifname == l.ifname) {
                    matched.push((l, dom.clone()));
                }
            }
        }
    }
    if !matched.is_empty() {
        d.matched_domain = Some(matched[0].1.clone());
        d.scopes = matched
            .into_iter()
            .map(|(l, dom)| scope(l, format!("matches domain {dom}")))
            .collect();
    } else {
        d.scopes = default_scopes(view);
        if d.scopes.len() > 1 {
            d.notes.push("systemd-resolved sends unmatched names to all of these scopes in parallel and uses the first answer.".into());
        }
    }
    if d.scopes.is_empty() && !view.fallback_servers.is_empty() {
        d.uses_fallback = true;
        d.scopes.push(RouteScope {
            ifname: "fallback".into(),
            vpn: false,
            servers: view.fallback_servers.clone(),
            dns_over_tls: view.global.as_ref().and_then(|g| g.dns_over_tls.clone()),
            dnssec: view.global.as_ref().and_then(|g| g.dnssec.clone()),
            reason: "no other DNS servers are known; resolved uses FallbackDNS".into(),
        });
    }
    if d.scopes.is_empty() {
        d.notes
            .push("No resolver would receive this name (lookup would fail).".into());
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{build, tests::fixture_inspection};

    #[test]
    fn unmatched_name_goes_to_vpn_default_route() {
        let v = build(&fixture_inspection(), &[]);
        let r = route(&v, "example.org");
        assert_eq!(r.scopes.len(), 1);
        assert_eq!(r.scopes[0].ifname, "wg0");
        assert!(r.scopes[0].vpn);
        assert!(r.matched_domain.is_none());
    }

    #[test]
    fn search_domain_routes_to_lan_link() {
        let v = build(&fixture_inspection(), &[]);
        let r = route(&v, "printer.lan.example.");
        assert_eq!(r.matched_domain.as_deref(), Some("lan.example"));
        assert_eq!(r.scopes.len(), 1);
        assert_eq!(r.scopes[0].ifname, "eth0");
    }

    #[test]
    fn longest_match_wins_and_ties_share() {
        let mut v = build(&fixture_inspection(), &[]);
        let wg = v.links.iter_mut().find(|l| l.ifname == "wg0").unwrap();
        wg.routing_domains.push("corp.lan.example".into());
        let r = route(&v, "git.corp.lan.example");
        assert_eq!(
            r.scopes
                .iter()
                .map(|s| s.ifname.as_str())
                .collect::<Vec<_>>(),
            vec!["wg0"]
        );
        let eth = v.links.iter_mut().find(|l| l.ifname == "eth0").unwrap();
        eth.routing_domains.push("corp.lan.example".into());
        assert_eq!(route(&v, "git.corp.lan.example").scopes.len(), 2);
    }

    #[test]
    fn multiple_default_routes_are_all_used() {
        let mut v = build(&fixture_inspection(), &[]);
        v.links
            .iter_mut()
            .find(|l| l.ifname == "eth0")
            .unwrap()
            .default_route_dns = Some(true);
        let r = route(&v, "example.org");
        assert_eq!(r.scopes.len(), 2);
        assert!(!r.notes.is_empty());
    }

    #[test]
    fn fallback_when_nothing_configured() {
        let mut v = build(&fixture_inspection(), &[]);
        for l in &mut v.links {
            l.servers.clear();
        }
        let r = route(&v, "example.org");
        assert!(r.uses_fallback);
        assert_eq!(r.scopes[0].ifname, "fallback");
    }

    #[test]
    fn special_names() {
        let v = build(&fixture_inspection(), &[]);
        assert_eq!(route(&v, "host.local").mechanism, "mdns");
        assert_eq!(route(&v, "printer").mechanism, "llmnr-or-search");
    }

    #[test]
    fn match_len_rules() {
        assert_eq!(match_len("a.example.com", "example.com"), Some(2));
        assert_eq!(match_len("badexample.com", "example.com"), None);
        assert_eq!(match_len("x", "."), Some(0));
    }
}
