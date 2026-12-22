//! Unified, widget-facing view of the DNS configuration, built from all
//! inspectors. Configured state only: nothing here is observed behaviour.

use crate::detect::classifiers::{classify_with, display_addr, family};
use crate::inspect::networkmanager::NmConnectionDns;
use crate::inspect::systemd_resolved::{ResolvedScope, ResolvedStatistics, ServerAddr};
use crate::inspect::{Consistency, DnsInspection, SourceStatus};
use serde::{Deserialize, Serialize};

pub const VIEW_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsView {
    pub schema_version: u32,
    /// "systemd-resolved", "resolv.conf" (direct), or "unknown".
    pub resolver_manager: String,
    pub resolv_conf: Option<ResolvConfView>,
    /// systemd-resolved global scope (resolved.conf `DNS=` / `Domains=`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<LinkView>,
    pub fallback_servers: Vec<ServerView>,
    pub links: Vec<LinkView>,
    pub encryption: EncryptionView,
    pub dnssec: DnssecView,
    pub vpn: VpnView,
    /// NetworkManager's own connectivity verdict ("portal" = captive portal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectivity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_dns_mode: Option<String>,
    pub sources: Sources,
    pub consistency: Consistency,
    pub addresses_redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvConfView {
    pub nameservers: Vec<ServerView>,
    pub search: Vec<String>,
    pub uses_resolved_stub: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerView {
    pub address: String,
    pub family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// DoT server name (SNI) when configured as `addr#name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    pub class: String,
    /// Which sources list this server: "systemd-resolved", "networkmanager", "resolv.conf".
    pub origin: Vec<String>,
    /// Best-effort provenance: "static", "dhcp", "ra-or-dhcpv6", "vpn", "unknown".
    pub attribution: String,
    /// Interface the kernel routes this address over (`ip route get`), when looked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_dev: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LinkView {
    pub ifname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operstate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub vpn: bool,
    pub up: bool,
    /// resolved DefaultRoute: receives queries that match no routing domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_route_dns: Option<bool>,
    pub servers: Vec<ServerView>,
    pub search_domains: Vec<String>,
    /// Route-only domains (`~example.com`; `.` means "all domains").
    pub routing_domains: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_connection: Option<String>,
    pub ipv6: Ipv6View,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Ipv6View {
    pub has_global_address: bool,
    /// Default route learned from router advertisements.
    pub ra_default_route: bool,
    /// RA processing is active (kernel accept_ra > 0, or NM ipv6.method auto).
    pub ra_accepted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptionView {
    /// Configured DoT across scopes with servers: "enforced", "opportunistic",
    /// "off", "mixed" or "unknown". Configured ≠ verified. "enforced" also when
    /// only links of an active VPN use plain DNS (inside the tunnel).
    pub dot_configured: String,
    /// DoH inside browsers/apps is out of scope for dnscheck.
    pub doh: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnssecView {
    /// resolved DNSSEC mode ("yes", "allow-downgrade", "no") or "unknown".
    pub configured: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_by_servers: Option<bool>,
    /// "secure_answers_observed" (resolved counted validated answers),
    /// "no_secure_answers_observed", or "unavailable". Never "validated" from config alone.
    pub validation_evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics: Option<ResolvedStatistics>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnView {
    pub vpn_links_up: Vec<String>,
    pub vpn_links_with_dns: Vec<String>,
    /// Links (VPN or not) whose resolvers receive queries matching no routing domain.
    pub default_route_dns_links: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mullvad_state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sources {
    pub resolv_conf: SourceStatus,
    pub systemd_resolved: SourceStatus,
    pub network_manager: SourceStatus,
    pub interfaces: SourceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mullvad: Option<SourceStatus>,
}

fn sv(s: &ServerAddr, origin: &str, known_isp: &[String]) -> ServerView {
    ServerView {
        address: s.address.clone(),
        family: family(&s.address).into(),
        port: s.port,
        server_name: s.server_name.clone(),
        class: classify_with(&s.address, known_isp).as_str().into(),
        origin: vec![origin.into()],
        attribution: "unknown".into(),
        route_dev: None,
        current: false,
    }
}

fn add_server(list: &mut Vec<ServerView>, addr: &str, origin: &str, known_isp: &[String]) {
    if let Some(e) = list.iter_mut().find(|e| e.address == addr) {
        if !e.origin.iter().any(|o| o == origin) {
            e.origin.push(origin.into());
        }
    } else {
        list.push(sv(&ServerAddr::plain(addr), origin, known_isp));
    }
}

fn link_from_scope(s: &ResolvedScope, known_isp: &[String]) -> LinkView {
    let mut servers: Vec<ServerView> = s
        .servers
        .iter()
        .map(|x| sv(x, "systemd-resolved", known_isp))
        .collect();
    if let Some(cur) = &s.current_server {
        if let Some(e) = servers.iter_mut().find(|e| e.address == cur.address) {
            e.current = true;
        }
    }
    LinkView {
        ifname: s.ifname.clone().unwrap_or_else(|| "global".into()),
        ifindex: s.ifindex,
        default_route_dns: s.default_route,
        servers,
        search_domains: s
            .domains
            .iter()
            .filter(|d| !d.route_only)
            .map(|d| d.name.clone())
            .collect(),
        routing_domains: s
            .domains
            .iter()
            .filter(|d| d.route_only)
            .map(|d| d.name.clone())
            .collect(),
        dns_over_tls: s.dns_over_tls.clone(),
        dnssec: s.dnssec.clone(),
        dnssec_supported: s.dnssec_supported,
        llmnr: s.llmnr.clone(),
        mdns: s.mdns.clone(),
        ..Default::default()
    }
}

fn attribute(server: &mut ServerView, link: &LinkView, conn: Option<&NmConnectionDns>) {
    if link.vpn {
        server.attribution = "vpn".into();
        return;
    }
    let Some(c) = conn else { return };
    let v6 = server.family == "ipv6";
    let configured = if v6 {
        &c.ipv6_dns_configured
    } else {
        &c.ipv4_dns_configured
    };
    if configured.iter().any(|a| a == &server.address) {
        server.attribution = "static".into();
        return;
    }
    if matches!(
        c.conn_type.as_deref(),
        Some("wireguard") | Some("vpn") | Some("tun")
    ) {
        server.attribution = "vpn".into();
        return;
    }
    let method = if v6 {
        c.ipv6_method.as_deref()
    } else {
        c.ipv4_method.as_deref()
    };
    server.attribution = match (v6, method) {
        (false, Some("auto")) => "dhcp",
        (true, Some("auto")) => "ra-or-dhcpv6",
        (true, Some("dhcp")) => "dhcpv6",
        _ => "unknown",
    }
    .into();
}

pub fn build(insp: &DnsInspection, known_isp: &[String]) -> DnsView {
    let rs = insp.systemd_resolved.as_ref().filter(|r| r.source.is_ok());
    let nm = insp.network_manager.as_ref();
    let mut links: Vec<LinkView> = rs
        .map(|r| {
            r.links
                .iter()
                .map(|l| link_from_scope(l, known_isp))
                .collect()
        })
        .unwrap_or_default();

    if let Some(nm) = nm.filter(|n| n.source.is_ok()) {
        for d in &nm.devices {
            if d.device_type.as_deref() == Some("loopback") {
                continue;
            }
            let idx = match links.iter().position(|l| l.ifname == d.device) {
                Some(i) => i,
                None => {
                    if d.ipv4_dns.is_empty() && d.ipv6_dns.is_empty() {
                        continue;
                    }
                    links.push(LinkView {
                        ifname: d.device.clone(),
                        ..Default::default()
                    });
                    links.len() - 1
                }
            };
            let l = &mut links[idx];
            for a in d.ipv4_dns.iter().chain(&d.ipv6_dns) {
                add_server(&mut l.servers, a, "networkmanager", known_isp);
            }
            if rs.is_none() {
                for dom in &d.domains {
                    if !l.search_domains.contains(dom) {
                        l.search_domains.push(dom.clone());
                    }
                }
            }
            l.nm_connection = d.connection.clone();
        }
    }

    for l in &mut links {
        if let Some(i) = insp.interfaces.links.iter().find(|i| i.name == l.ifname) {
            l.ifindex = l.ifindex.or(i.ifindex);
            l.operstate = i.operstate.clone();
            l.kind = i.kind.clone();
            l.vpn = i.is_vpn_like;
            l.up = i.is_up();
            l.ipv6.has_global_address = i.ipv6_addrs.iter().any(|a| {
                let h = a.split('/').next().unwrap_or("");
                h.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| {
                    let s0 = ip.segments()[0];
                    !ip.is_loopback() && s0 & 0xffc0 != 0xfe80 && s0 & 0xfe00 != 0xfc00
                })
            });
            l.ipv6.ra_default_route = i.ipv6_ra_default_route;
            l.ipv6.ra_accepted = i.accept_ra.map(|a| a > 0);
        } else {
            l.vpn = crate::inspect::interfaces::looks_vpn(&l.ifname, None);
            l.up = !insp.interfaces.source.is_ok(); // unknown: do not hide it
        }
        let conn = nm.and_then(|n| {
            n.connections
                .iter()
                .find(|c| c.device.as_deref() == Some(l.ifname.as_str()))
        });
        if let Some(c) = conn {
            l.ipv6.nm_method = c.ipv6_method.clone();
            if c.ipv6_method.as_deref() == Some("auto") {
                l.ipv6.ra_accepted = Some(true);
            }
            if matches!(
                c.conn_type.as_deref(),
                Some("wireguard") | Some("vpn") | Some("tun")
            ) {
                l.vpn = true;
            }
        }
        let snapshot = l.clone();
        for s in &mut l.servers {
            attribute(s, &snapshot, conn);
        }
    }
    links.sort_by_key(|l| (l.ifindex.unwrap_or(u32::MAX), l.ifname.clone()));

    let global = rs.map(|r| link_from_scope(&r.global, known_isp));
    let fallback_servers: Vec<ServerView> = rs
        .map(|r| {
            r.fallback_servers
                .iter()
                .map(|s| sv(s, "systemd-resolved", known_isp))
                .collect()
        })
        .unwrap_or_default();

    let resolv_conf = insp.resolv_conf.as_ref().map(|rc| {
        let mut ns = Vec::new();
        for a in &rc.nameservers {
            add_server(&mut ns, a, "resolv.conf", known_isp);
        }
        ResolvConfView {
            nameservers: ns,
            search: rc.search.clone(),
            uses_resolved_stub: rc.is_stub_resolved,
            symlink_target: rc.symlink_target.clone(),
        }
    });

    let resolver_manager = match (&resolv_conf, rs) {
        (Some(rc), _) if rc.uses_resolved_stub => "systemd-resolved",
        (Some(rc), _) if !rc.nameservers.is_empty() => "resolv.conf",
        _ => "unknown",
    }
    .to_string();

    // Encryption: modes of scopes that actually have servers.
    let mut modes: Vec<&str> = Vec::new();
    let mut outside_vpn: Vec<&str> = Vec::new();
    let g = global.as_ref();
    for s in g.into_iter().chain(links.iter()) {
        if !s.servers.is_empty() || (s.ifname == "global" && !fallback_servers.is_empty()) {
            let mode = s.dns_over_tls.as_deref().unwrap_or("unknown");
            modes.push(mode);
            if !(s.vpn && s.up) {
                outside_vpn.push(mode);
            }
        }
    }
    let norm = |m: &str| match m {
        "yes" | "true" => "enforced",
        "opportunistic" => "opportunistic",
        "no" | "false" => "off",
        _ => "unknown",
    };
    let dot_configured = if resolver_manager != "systemd-resolved" || modes.is_empty() {
        if resolver_manager == "resolv.conf" {
            "off".to_string()
        } else {
            "unknown".to_string()
        }
    } else {
        let set: std::collections::BTreeSet<&str> = modes.iter().map(|m| norm(m)).collect();
        // Plain DNS to a resolver on a VPN link travels inside the tunnel, so it
        // does not weaken DNS-over-TLS that every other scope requires.
        let enforced_outside =
            !outside_vpn.is_empty() && outside_vpn.iter().all(|m| norm(m) == "enforced");
        if enforced_outside {
            "enforced".into()
        } else if set.len() == 1 {
            set.into_iter().next().unwrap_or("unknown").to_string()
        } else {
            "mixed".into()
        }
    };

    let stats = rs.and_then(|r| r.statistics);
    let dnssec = DnssecView {
        configured: g
            .and_then(|g| g.dnssec.clone())
            .unwrap_or_else(|| "unknown".into()),
        supported_by_servers: g.and_then(|g| g.dnssec_supported),
        validation_evidence: match stats {
            Some(s) if s.dnssec_secure > 0 => "secure_answers_observed",
            Some(_) => "no_secure_answers_observed",
            None => "unavailable",
        }
        .into(),
        statistics: stats,
    };

    let vpn = VpnView {
        vpn_links_up: insp
            .interfaces
            .links
            .iter()
            .filter(|i| i.is_vpn_like && i.is_up())
            .map(|i| i.name.clone())
            .collect(),
        vpn_links_with_dns: links
            .iter()
            .filter(|l| l.vpn && !l.servers.is_empty())
            .map(|l| l.ifname.clone())
            .collect(),
        default_route_dns_links: links
            .iter()
            .filter(|l| l.default_route_dns == Some(true) && !l.servers.is_empty())
            .map(|l| l.ifname.clone())
            .collect(),
        mullvad_state: insp.mullvad.as_ref().and_then(|m| m.state.clone()),
    };

    let resolv_src = match (&insp.resolv_conf, &insp.resolv_conf_error) {
        (Some(_), _) => SourceStatus::ok("read /etc/resolv.conf"),
        (None, Some(e)) => SourceStatus::failed(e),
        _ => SourceStatus::default(),
    };

    DnsView {
        schema_version: VIEW_SCHEMA_VERSION,
        resolver_manager,
        resolv_conf,
        global,
        fallback_servers,
        links,
        encryption: EncryptionView {
            dot_configured,
            doh: "not_inspected".into(),
        },
        dnssec,
        vpn,
        connectivity: nm.and_then(|n| n.connectivity.clone()),
        nm_dns_mode: nm.and_then(|n| n.dns_mode.clone()),
        sources: Sources {
            resolv_conf: resolv_src,
            systemd_resolved: insp
                .systemd_resolved
                .as_ref()
                .map(|r| r.source.clone())
                .unwrap_or_else(|| SourceStatus::not_installed("resolvectl")),
            network_manager: nm
                .map(|n| n.source.clone())
                .unwrap_or_else(|| SourceStatus::not_installed("nmcli")),
            interfaces: insp.interfaces.source.clone(),
            mullvad: insp.mullvad.as_ref().map(|m| m.source.clone()),
        },
        consistency: insp.consistency.clone(),
        addresses_redacted: false,
    }
}

impl DnsView {
    /// All servers (with where they are configured), for route lookups etc.
    pub fn servers_mut(&mut self) -> impl Iterator<Item = &mut ServerView> {
        let rc = self
            .resolv_conf
            .iter_mut()
            .flat_map(|r| r.nameservers.iter_mut());
        let g = self.global.iter_mut().flat_map(|g| g.servers.iter_mut());
        let l = self.links.iter_mut().flat_map(|l| l.servers.iter_mut());
        rc.chain(g).chain(self.fallback_servers.iter_mut()).chain(l)
    }

    /// Look up the kernel route for servers that are not link-scoped in
    /// resolved (resolv.conf direct servers and global servers).
    /// Link servers are sent on their link by resolved.
    pub fn resolve_routes(&mut self, timeout: std::time::Duration) {
        let mut n = 0;
        let rc = self
            .resolv_conf
            .iter_mut()
            .flat_map(|r| r.nameservers.iter_mut());
        let g = self.global.iter_mut().flat_map(|g| g.servers.iter_mut());
        for s in rc.chain(g) {
            if n >= 32 || s.class == "loopback-stub" {
                continue;
            }
            n += 1;
            s.route_dev = crate::inspect::interfaces::route_get(&s.address, timeout);
        }
    }

    /// Replace identifying addresses unless `reveal`.
    pub fn redact(&mut self, reveal: bool) {
        if reveal {
            return;
        }
        for s in self.servers_mut() {
            s.address = display_addr(&s.address, false);
        }
        self.addresses_redacted = true;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::inspect::interfaces::{parse_ip_addr_json, Interfaces};
    use crate::inspect::networkmanager::{parse_device_show, NmDns};
    use crate::inspect::resolv::parse_resolv_text;
    use crate::inspect::systemd_resolved::{parse_json_statistics, parse_json_status};

    pub fn fixture_inspection() -> DnsInspection {
        let mut rs =
            parse_json_status(include_str!("../tests/fixtures/resolvectl_status.json")).unwrap();
        rs.statistics = parse_json_statistics(
            r#"{"dnssec":{"secure":0,"insecure":3,"bogus":0,"indeterminate":0}}"#,
        );
        let links = parse_ip_addr_json(include_str!("../tests/fixtures/ip_addr.json")).unwrap();
        DnsInspection {
            resolv_conf: Some(parse_resolv_text(
                "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan.example\n",
            )),
            systemd_resolved: Some(rs),
            network_manager: Some(NmDns {
                source: SourceStatus::ok("fixture"),
                devices: parse_device_show(include_str!("../tests/fixtures/nmcli_device_show.txt")),
                connections: vec![NmConnectionDns {
                    name: "Wired fixture".into(),
                    device: Some("eth0".into()),
                    conn_type: Some("802-3-ethernet".into()),
                    ipv4_method: Some("auto".into()),
                    ipv6_method: Some("auto".into()),
                    ..Default::default()
                }],
                connectivity: Some("full".into()),
                dns_mode: Some("systemd-resolved".into()),
                ..Default::default()
            }),
            interfaces: Interfaces {
                source: SourceStatus::ok("fixture"),
                links,
            },
            consistency: Consistency {
                state: "consistent".into(),
                attempts: 1,
            },
            ..Default::default()
        }
    }

    #[test]
    fn builds_per_interface_view() {
        let v = build(&fixture_inspection(), &[]);
        assert_eq!(v.resolver_manager, "systemd-resolved");
        let eth = v.links.iter().find(|l| l.ifname == "eth0").unwrap();
        assert!(!eth.vpn && eth.up);
        assert_eq!(eth.default_route_dns, Some(false));
        let v6 = eth
            .servers
            .iter()
            .find(|s| s.address == "2001:db8:1::1")
            .unwrap();
        assert_eq!(v6.attribution, "ra-or-dhcpv6");
        assert_eq!(v6.origin, vec!["systemd-resolved", "networkmanager"]);
        let v4 = eth
            .servers
            .iter()
            .find(|s| s.address == "192.0.2.53")
            .unwrap();
        assert_eq!(v4.attribution, "dhcp");
        assert!(v4.current);
        let wg = v.links.iter().find(|l| l.ifname == "wg0").unwrap();
        assert!(wg.vpn && wg.up);
        assert_eq!(wg.routing_domains, vec!["."]);
        assert_eq!(wg.servers[0].attribution, "vpn");
        // wlan0 exists only in NM (not in resolved, not in ip): still shown.
        assert!(v.links.iter().any(|l| l.ifname == "wlan0"));
        assert_eq!(v.vpn.vpn_links_up, vec!["wg0"]);
        assert_eq!(v.vpn.default_route_dns_links, vec!["wg0"]);
        assert_eq!(v.encryption.dot_configured, "mixed");
        assert_eq!(v.dnssec.configured, "allow-downgrade");
        assert_eq!(v.dnssec.validation_evidence, "no_secure_answers_observed");
        assert_eq!(v.fallback_servers.len(), 2);
    }

    #[test]
    fn redaction_applies_to_all_server_lists() {
        let mut insp = fixture_inspection();
        insp.resolv_conf = Some(parse_resolv_text("nameserver 2a00:1:2:3::1\n"));
        let mut v = build(&insp, &[]);
        v.redact(false);
        assert_eq!(
            v.resolv_conf.unwrap().nameservers[0].address,
            "redacted-ipv6"
        );
        assert!(v.addresses_redacted);
    }
}
