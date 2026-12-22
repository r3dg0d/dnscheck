//! Findings from the configured-state view. Configuration findings say what
//! is *configured*; they never claim observed behaviour (that needs the
//! opt-in active checks).

pub mod classifiers;
pub mod routing;

use crate::inspect::SourceState;
use crate::report::{Confidence, Finding, Severity, Status};
use crate::view::{DnsView, ServerView};
use classifiers::display_addr;

#[derive(Debug, Clone, Copy, Default)]
pub struct Ctx {
    pub reveal: bool,
    pub nixos: bool,
}

impl Ctx {
    fn addr(&self, a: &str) -> String {
        display_addr(a, self.reveal)
    }
    fn servers(&self, s: &[ServerView]) -> String {
        s.iter()
            .map(|x| self.addr(&x.address))
            .collect::<Vec<_>>()
            .join(", ")
    }
    /// A NixOS hint when on NixOS, otherwise the generic one.
    fn hint(&self, nixos: &str, generic: &str) -> String {
        if self.nixos {
            format!("NixOS: {nixos} (option names differ between releases; check `man configuration.nix`)")
        } else {
            generic.to_string()
        }
    }
}

const SRC_RESOLVED: &str = "resolvectl";
const LIMIT_CONFIG: &str =
    "Derived from configuration; does not show where queries actually went. Use `dnscheck leaktest` (opt-in, contacts third parties) for observed behaviour.";

pub const LIMITATIONS: &[&str] = &[
    "Passive inspection reads configuration only; it cannot prove where DNS queries actually egress.",
    "DNS-over-HTTPS inside browsers and apps (and their own resolvers) is not visible to dnscheck and not inspected.",
    "DNS-over-TLS status is the configured mode; dnscheck does not see whether individual queries used TLS.",
    "DNSSEC 'configured' is not 'validated': validation is only reported from resolved's counters or the opt-in dnssec-verify check.",
    "IPv6 resolver attribution (RDNSS vs DHCPv6) is inferred from NetworkManager method and RA routes; systemd-networkd's per-server source is not read.",
    "Applications with hard-coded resolvers, VPN kill-switch firewall rules and policy routing are not evaluated.",
    "Nothing dnscheck reports means DNS is leak-proof.",
];

pub fn analyze(view: &DnsView, ctx: Ctx) -> Vec<Finding> {
    let mut f = Vec::new();
    sources(view, ctx, &mut f);
    resolv_conf(view, ctx, &mut f);
    vpn_and_split(view, ctx, &mut f);
    ipv6(view, ctx, &mut f);
    encryption(view, ctx, &mut f);
    dnssec(view, ctx, &mut f);
    misc(view, ctx, &mut f);
    f.push(
        Finding::new("dns.leak_resistance.not_established", "summary", Severity::Informational, Confidence::High,
            "Local configuration alone cannot establish that DNS does not leak")
            .status(Status::Unverified)
            .evidence("dnscheck", "Only configuration was inspected in this run.")
            .limitation("A correct-looking configuration is not proof; applications, browsers (DoH), IPv6 paths and policy routing can bypass it.")
            .hint("Run `dnscheck leaktest` (opt-in; contacts the disclosed third-party endpoints) to observe which resolver actually answers."),
    );
    f
}

fn sources(v: &DnsView, _ctx: Ctx, f: &mut Vec<Finding>) {
    let s = &v.sources;
    if s.resolv_conf.state != SourceState::Ok {
        f.push(Finding::unavailable(
            "dns.resolv_conf.unavailable",
            "sources",
            "/etc/resolv.conf could not be read",
            s.resolv_conf
                .error
                .clone()
                .unwrap_or_else(|| "not read".into()),
        ));
    }
    match s.systemd_resolved.state {
        SourceState::Ok | SourceState::NotQueried => {}
        SourceState::NotInstalled if v.resolver_manager != "systemd-resolved" => {}
        _ => f.push(Finding::unavailable("dns.resolved.unavailable", "sources",
            "systemd-resolved state could not be read",
            s.systemd_resolved.error.clone().unwrap_or_else(|| "resolvectl unavailable".into()))
            .limitation("resolv.conf points at the resolved stub, so the real upstream servers, routing domains, DoT and DNSSEC modes are unknown — not passed.")),
    }
    if matches!(
        s.network_manager.state,
        SourceState::Failed | SourceState::TimedOut
    ) {
        f.push(Finding::unavailable(
            "dns.networkmanager.unavailable",
            "sources",
            "NetworkManager DNS state could not be read",
            s.network_manager.error.clone().unwrap_or_default(),
        ));
    }
    if s.interfaces.state != SourceState::Ok {
        f.push(Finding::unavailable("dns.interfaces.unavailable", "sources", "Interface and route information is incomplete",
            s.interfaces.error.clone().unwrap_or_default())
            .limitation("Without `ip`, VPN links are guessed from interface names only and IPv6/RA state is unknown."));
    }
    if let Some(m) = &s.mullvad {
        if matches!(m.state, SourceState::Failed | SourceState::TimedOut) {
            f.push(
                Finding::unavailable(
                    "dns.mullvad.unavailable",
                    "sources",
                    "Mullvad CLI state could not be read",
                    m.error.clone().unwrap_or_default(),
                )
                .tool("mullvadctl"),
            );
        }
    }
    if v.consistency.state == "inconsistent" {
        f.push(Finding::new("dns.snapshot.inconsistent", "consistency", Severity::AttentionRecommended, Confidence::High,
            "DNS configuration changed while it was being inspected")
            .status(Status::Unverified)
            .evidence("dnscheck", format!("Re-reading resolver state differed from the collected snapshot after {} attempts.", v.consistency.attempts))
            .limitation("The results below may mix two configurations (e.g. a VPN connecting). Run the command again once the network is stable."));
    }
}

fn resolv_conf(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    let Some(rc) = &v.resolv_conf else { return };
    if rc.nameservers.is_empty() {
        f.push(Finding::new("dns.resolv_conf.no_nameservers", "resolv_conf", Severity::ConfigurationIssue, Confidence::High,
            "No nameservers in /etc/resolv.conf")
            .evidence("/etc/resolv.conf", "no `nameserver` lines")
            .limitation("glibc then falls back to 127.0.0.1; lookups may fail or go to an unexpected local service."));
    }
    let resolved_has_state = v.sources.systemd_resolved.state == SourceState::Ok
        && v.links.iter().any(|l| {
            l.servers
                .iter()
                .any(|s| s.origin.iter().any(|o| o == "systemd-resolved"))
        });
    if resolved_has_state && !rc.uses_resolved_stub && !rc.nameservers.is_empty() {
        f.push(Finding::new("dns.resolved.bypassed_by_resolv_conf", "resolv_conf", Severity::AttentionRecommended, Confidence::Medium,
            "systemd-resolved has per-link DNS, but /etc/resolv.conf does not use its stub")
            .evidence("/etc/resolv.conf", format!("nameservers: {}", ctx.servers(&rc.nameservers)))
            .evidence(SRC_RESOLVED, format!("resolv.conf mode {}", v.nm_dns_mode.as_deref().map_or("unknown".into(), |m| format!("(NetworkManager dns={m})"))))
            .limitation("Programs using glibc query the resolv.conf servers directly, ignoring resolved's split-DNS routing, DoT and DNSSEC settings.")
            .hint(ctx.hint("set `services.resolved.enable = true;` and `networking.networkmanager.dns = \"systemd-resolved\";`",
                "Point /etc/resolv.conf at /run/systemd/resolve/stub-resolv.conf, and set NetworkManager `dns=systemd-resolved`.")));
    }
}

fn vpn_and_split(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    let vpn_up = !v.vpn.vpn_links_up.is_empty();
    let defaults = routing::default_scopes(v);
    let resolved = v.resolver_manager == "systemd-resolved"
        && v.sources.systemd_resolved.state == SourceState::Ok;

    if let Some(state) = &v.vpn.mullvad_state {
        if state == "disconnected" {
            f.push(
                Finding::new(
                    "dns.mullvad.disconnected",
                    "vpn",
                    Severity::Informational,
                    Confidence::High,
                    "Mullvad reports disconnected",
                )
                .evidence("mullvad status", state.clone())
                .tool("mullvadctl"),
            );
        }
    }

    if vpn_up && resolved {
        if v.vpn.vpn_links_with_dns.is_empty() {
            f.push(Finding::new("dns.vpn.no_vpn_dns", "vpn", Severity::AttentionRecommended, Confidence::Medium,
                "A VPN interface is up but has no DNS servers configured")
                .evidence("ip", format!("VPN-like links up: {}", v.vpn.vpn_links_up.join(", ")))
                .evidence(SRC_RESOLVED, format!("DNS default-route links: {}", if v.vpn.default_route_dns_links.is_empty() { "none".into() } else { v.vpn.default_route_dns_links.join(", ") }))
                .limitation(LIMIT_CONFIG)
                .hint("Configure the VPN's resolver on the VPN link (most VPN clients do this; check the client's DNS setting).")
                .tool("mullvadctl"));
        }
        let leaky: Vec<_> = defaults
            .iter()
            .filter(|s| !s.vpn && s.ifname != "global")
            .collect();
        if !leaky.is_empty() {
            let mut fi = Finding::new("dns.vpn.non_vpn_default_route", "vpn", Severity::AttentionRecommended, Confidence::Medium,
                "Names not covered by a routing domain can be sent to non-VPN resolvers while a VPN is up")
                .limitation(LIMIT_CONFIG)
                .hint("Give the VPN link the routing domain `~.` and set DefaultRoute=no on other links (e.g. `resolvectl domain <vpn-if> '~.'` for a test; persist it in your VPN/network config).")
                .hint("NetworkManager: a negative `ipv4.dns-priority`/`ipv6.dns-priority` on the VPN connection makes its DNS exclusive.");
            for s in &leaky {
                fi = fi.evidence(
                    SRC_RESOLVED,
                    format!(
                        "{} (non-VPN) is a DNS default route with servers {}",
                        s.ifname,
                        ctx.servers(&s.servers)
                    ),
                );
            }
            fi = fi.evidence(
                "ip",
                format!("VPN-like links up: {}", v.vpn.vpn_links_up.join(", ")),
            );
            f.push(fi);
        }
        if let Some(g) = defaults.iter().find(|s| s.ifname == "global") {
            let outside: Vec<_> = g
                .servers
                .iter()
                .filter(|s| {
                    s.route_dev
                        .as_ref()
                        .is_some_and(|d| !v.vpn.vpn_links_up.contains(d))
                })
                .collect();
            if !outside.is_empty() {
                f.push(Finding::new("dns.vpn.resolver_routed_outside_vpn", "vpn", Severity::AttentionRecommended, Confidence::Medium,
                    "Global DNS servers are routed outside the VPN")
                    .evidence("ip route get", outside.iter().map(|s| format!("{} via {}", ctx.addr(&s.address), s.route_dev.as_deref().unwrap_or("?"))).collect::<Vec<_>>().join("; "))
                    .limitation("Kernel route lookup without the VPN's firewall marks; policy-routing VPNs (e.g. WireGuard with fwmark) may still capture this traffic."));
            }
        }
    }

    if vpn_up && !resolved {
        if let Some(rc) = &v.resolv_conf {
            let outside: Vec<_> = rc
                .nameservers
                .iter()
                .filter(|s| {
                    s.class != "loopback-stub"
                        && s.route_dev
                            .as_ref()
                            .is_some_and(|d| !v.vpn.vpn_links_up.contains(d))
                })
                .collect();
            if !outside.is_empty() {
                f.push(Finding::new("dns.vpn.resolver_routed_outside_vpn", "vpn", Severity::AttentionRecommended, Confidence::Medium,
                    "resolv.conf nameservers are routed outside the VPN")
                    .evidence("ip route get", outside.iter().map(|s| format!("{} via {}", ctx.addr(&s.address), s.route_dev.as_deref().unwrap_or("?"))).collect::<Vec<_>>().join("; "))
                    .limitation("Kernel route lookup without the VPN's firewall marks; policy-routing VPNs may still capture this traffic."));
            }
        }
    }

    if resolved {
        let non_default: Vec<_> = v
            .links
            .iter()
            .filter(|l| {
                l.up && !l.servers.is_empty()
                    && (!l.routing_domains.is_empty()
                        || (!l.search_domains.is_empty() && l.default_route_dns == Some(false)))
            })
            .collect();
        if !non_default.is_empty() {
            let mut fi = Finding::new(
                "dns.split.routing_domains",
                "split_dns",
                Severity::Informational,
                Confidence::High,
                "Split DNS: some domains are routed to specific links",
            );
            for l in non_default {
                let doms: Vec<String> = l
                    .routing_domains
                    .iter()
                    .map(|d| format!("~{d}"))
                    .chain(l.search_domains.iter().cloned())
                    .collect();
                fi = fi.evidence(
                    SRC_RESOLVED,
                    format!(
                        "{}{}: {} (default route: {})",
                        l.ifname,
                        if l.vpn { " (VPN)" } else { "" },
                        doms.join(" "),
                        l.default_route_dns
                            .map_or("unknown".into(), |b| b.to_string())
                    ),
                );
            }
            f.push(fi.hint("Use `dnscheck route <domain>` to see which link a name would use."));
        }
        if !vpn_up && defaults.iter().filter(|s| s.ifname != "global").count() > 1 {
            f.push(Finding::new("dns.split.multiple_default_routes", "split_dns", Severity::Informational, Confidence::High,
                "Several links are DNS default routes; unmatched names are sent to all of them")
                .evidence(SRC_RESOLVED, defaults.iter().map(|s| s.ifname.clone()).collect::<Vec<_>>().join(", "))
                .limitation("systemd-resolved queries these links in parallel and uses the first answer, so each network's resolver sees your lookups."));
        }
    }
}

fn ipv6(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    let any_v6_server = v
        .links
        .iter()
        .flat_map(|l| &l.servers)
        .chain(v.global.iter().flat_map(|g| &g.servers))
        .chain(v.resolv_conf.iter().flat_map(|r| &r.nameservers))
        .any(|s| s.family == "ipv6");
    let v6_links: Vec<_> = v
        .links
        .iter()
        .filter(|l| l.up && l.ipv6.has_global_address)
        .map(|l| l.ifname.clone())
        .collect();
    if !v6_links.is_empty() && !any_v6_server {
        f.push(Finding::new("dns.ipv6.no_ipv6_resolver", "ipv6", Severity::Informational, Confidence::Low,
            "Global IPv6 addresses present but no IPv6 resolver is configured")
            .evidence("ip", format!("links with global IPv6: {}", v6_links.join(", ")))
            .limitation("Lookups still work over IPv4; RDNSS servers ignored by the network manager would not appear here."));
    }
    let vpn_up = !v.vpn.vpn_links_up.is_empty();
    if !vpn_up {
        return;
    }
    let defaults = routing::default_scopes(v);
    for l in v.links.iter().filter(|l| !l.vpn && l.up) {
        let ra: Vec<_> = l
            .servers
            .iter()
            .filter(|s| {
                s.family == "ipv6"
                    && (s.attribution == "ra-or-dhcpv6"
                        || s.attribution == "dhcpv6"
                        || (s.attribution == "unknown" && l.ipv6.ra_default_route))
            })
            .collect();
        if ra.is_empty() {
            continue;
        }
        let is_default = defaults.iter().any(|d| d.ifname == l.ifname);
        f.push(Finding::new(format!("dns.ipv6.ra_dns_outside_vpn.{}", l.ifname), "ipv6",
            if is_default { Severity::AttentionRecommended } else { Severity::Informational }, Confidence::Medium,
            format!("Router-advertised IPv6 DNS on {} while a VPN is up", l.ifname))
            .evidence(SRC_RESOLVED, format!("{}: {} (attribution: {}); DNS default route: {}", l.ifname, ctx.servers(&l.servers.iter().filter(|s| s.family == "ipv6").cloned().collect::<Vec<_>>()), ra[0].attribution, is_default))
            .evidence("ip", format!("RA default route: {}; RA accepted: {}", l.ipv6.ra_default_route, l.ipv6.ra_accepted.map_or("unknown".into(), |b| b.to_string())))
            .limitation("IPv6 DNS learned from the local network is a common VPN leak path when the VPN does not capture IPv6. Attribution is inferred, not read from the RA itself.")
            .hint(ctx.hint("set `networking.networkmanager` connection `ipv6.ignore-auto-dns=yes` for that network, or ensure the VPN link owns `~.`",
                "Set `ipv6.ignore-auto-dns yes` on that NetworkManager connection, or ensure the VPN link owns `~.`")));
    }
}

fn encryption(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    let lim = "Configured mode only; dnscheck cannot see whether individual queries used TLS. DoH in browsers is not inspected.";
    let modes: Vec<String> = v
        .global
        .iter()
        .chain(v.links.iter())
        .filter(|l| !l.servers.is_empty())
        .map(|l| {
            format!(
                "{}: {}",
                l.ifname,
                l.dns_over_tls.as_deref().unwrap_or("unknown")
            )
        })
        .collect();
    let ev = if modes.is_empty() {
        "no scopes with servers".to_string()
    } else {
        modes.join("; ")
    };
    let dot_hint = ctx.hint("`services.resolved.dnsovertls = \"true\";` with servers that support DoT (e.g. `networking.nameservers = [ \"<ip>#<tls-name>\" ];`)",
        "Set `DNSOverTLS=yes` in resolved.conf with DoT-capable servers given as `IP#tls-name`.");
    match v.encryption.dot_configured.as_str() {
        "off" => f.push(Finding::new("dns.dot.off", "encryption", Severity::Informational, Confidence::High, "DNS-over-TLS is not configured; queries to these resolvers are unencrypted")
            .evidence(SRC_RESOLVED, ev).limitation(lim).hint(dot_hint)),
        "opportunistic" => f.push(Finding::new("dns.dot.opportunistic", "encryption", Severity::Informational, Confidence::High,
            "DNS-over-TLS is opportunistic: it silently falls back to cleartext and does not authenticate the server")
            .evidence(SRC_RESOLVED, ev).limitation(lim).hint(dot_hint)),
        "enforced" => f.push(Finding::new("dns.dot.enforced", "encryption", Severity::Informational, Confidence::High, "DNS-over-TLS is configured as required")
            .status(Status::Unverified).evidence(SRC_RESOLVED, ev).limitation(format!("{lim} Plain DNS on an active VPN link is accepted: the tunnel encrypts it up to the VPN provider."))),
        "mixed" => f.push(Finding::new("dns.dot.mixed", "encryption", Severity::AttentionRecommended, Confidence::High,
            "DNS-over-TLS mode differs between scopes; some queries may be unencrypted")
            .evidence(SRC_RESOLVED, ev).limitation(lim).hint(dot_hint)),
        _ => {}
    }
    let _ = ctx;
}

fn dnssec(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    if v.sources.systemd_resolved.state != SourceState::Ok {
        return;
    }
    let d = &v.dnssec;
    let hint = ctx.hint(
        "`services.resolved.dnssec = \"true\";`",
        "Set `DNSSEC=yes` in resolved.conf (needs DNSSEC-capable upstream resolvers).",
    );
    let lim = "Configuration says whether resolved will try to validate, not whether answers were validated.";
    match d.configured.as_str() {
        "no" | "false" => f.push(Finding::new("dns.dnssec.disabled", "dnssec", Severity::Informational, Confidence::High, "DNSSEC validation is disabled in systemd-resolved")
            .evidence(SRC_RESOLVED, "DNSSEC=no").limitation(lim).hint(hint)),
        "allow-downgrade" => f.push(Finding::new("dns.dnssec.allow_downgrade", "dnssec", Severity::Informational, Confidence::High,
            "DNSSEC is allow-downgrade: validation is skipped whenever the upstream does not support it")
            .evidence(SRC_RESOLVED, format!("DNSSEC=allow-downgrade; servers support DNSSEC: {}", d.supported_by_servers.map_or("unknown".into(), |b| b.to_string())))
            .limitation("An on-path attacker can force the downgrade; treat this as not validating unless validation is observed.").hint(hint)),
        "yes" | "true" if d.supported_by_servers == Some(false) => f.push(Finding::new("dns.dnssec.unsupported_upstream", "dnssec", Severity::AttentionRecommended, Confidence::High,
            "DNSSEC is required but the current servers do not support it; lookups may fail")
            .evidence(SRC_RESOLVED, "DNSSEC=yes; dnssecSupported=false")),
        _ => {}
    }
    if !matches!(d.configured.as_str(), "no" | "false" | "unknown") {
        match (d.validation_evidence.as_str(), d.statistics) {
            ("secure_answers_observed", Some(s)) => f.push(Finding::new("dns.dnssec.validation_observed", "dnssec", Severity::Informational, Confidence::High,
                "systemd-resolved has validated DNSSEC-signed answers")
                .evidence("resolvectl statistics", format!("secure {}, insecure {}, bogus {}, indeterminate {}", s.dnssec_secure, s.dnssec_insecure, s.dnssec_bogus, s.dnssec_indeterminate))
                .limitation("Counters since resolved started (or statistics reset); they do not show that every answer was validated.")),
            _ => f.push(Finding::new("dns.dnssec.validation_not_observed", "dnssec", Severity::Informational, Confidence::Medium,
                "DNSSEC validation is configured but no validated answers have been observed")
                .status(Status::Unverified)
                .evidence("resolvectl statistics", d.statistics.map_or("unavailable".into(), |s| format!("secure 0, insecure {}", s.dnssec_insecure)))
                .limitation(lim)
                .hint("Run `dnscheck dnssec-verify` (opt-in; sends a query for the configured signed domain).")),
        }
    }
    if let Some(s) = d.statistics.filter(|s| s.dnssec_bogus > 0) {
        f.push(Finding::new("dns.dnssec.bogus_seen", "dnssec", Severity::AttentionRecommended, Confidence::High,
            "systemd-resolved counted DNSSEC-bogus answers")
            .evidence("resolvectl statistics", format!("bogus {}", s.dnssec_bogus))
            .limitation("Bogus answers can come from misconfigured zones, middleboxes stripping signatures, or tampering; the counter does not say which."));
    }
}

fn misc(v: &DnsView, ctx: Ctx, f: &mut Vec<Finding>) {
    if !v.fallback_servers.is_empty() && v.sources.systemd_resolved.state == SourceState::Ok {
        let active = routing::default_scopes(v).is_empty();
        let fb = ctx.servers(&v.fallback_servers);
        f.push(Finding::new(
            if active { "dns.resolved.fallback_active" } else { "dns.resolved.fallback_configured" },
            "fallback",
            if active { Severity::AttentionRecommended } else { Severity::Informational },
            Confidence::High,
            if active { "No DNS servers are configured, so systemd-resolved is using its fallback servers" } else { "systemd-resolved has fallback DNS servers configured (used only when no other servers are known)" })
            .evidence(SRC_RESOLVED, format!("FallbackDNS: {fb}"))
            .limitation("Fallback servers are compiled-in or set in resolved.conf; they become active whenever no link or global servers exist (e.g. VPN reconnecting).")
            .hint(ctx.hint("`services.resolved.fallbackDns = [ ];` to disable fallback servers", "Set an empty `FallbackDNS=` in resolved.conf to disable them.")));
    }
    if let Some(g) = &v.global {
        if g.llmnr.as_deref() == Some("yes") {
            f.push(
                Finding::new(
                    "dns.llmnr.enabled",
                    "privacy",
                    Severity::Informational,
                    Confidence::High,
                    "LLMNR is enabled: single-label lookups are multicast to the local network",
                )
                .evidence(SRC_RESOLVED, "LLMNR=yes")
                .limitation("Other devices on the network can see (and answer) these lookups.")
                .hint(ctx.hint(
                    "`services.resolved.llmnr = \"false\";`",
                    "Set `LLMNR=no` in resolved.conf.",
                )),
            );
        }
    }
    let isp: Vec<_> = v
        .links
        .iter()
        .flat_map(|l| &l.servers)
        .filter(|s| s.class == "isp-known")
        .collect();
    if !isp.is_empty() {
        f.push(
            Finding::new(
                "dns.resolver.isp_known",
                "resolvers",
                Severity::Informational,
                Confidence::High,
                "A resolver from your known_isp_resolvers list is configured",
            )
            .evidence(
                "config",
                isp.iter()
                    .map(|s| ctx.addr(&s.address))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
    }
    match v.connectivity.as_deref() {
        Some("portal") => f.push(Finding::new("dns.captive_portal.detected", "connectivity", Severity::AttentionRecommended, Confidence::Medium,
            "NetworkManager reports a captive portal")
            .evidence("nmcli general", "CONNECTIVITY=portal")
            .limitation("NetworkManager's own connectivity check decided this; dnscheck does not probe for portals. Portals often intercept DNS until you log in.")),
        Some("limited") => f.push(Finding::new("dns.connectivity.limited", "connectivity", Severity::Informational, Confidence::Medium,
            "NetworkManager reports limited connectivity")
            .evidence("nmcli general", "CONNECTIVITY=limited")),
        _ => {}
    }
}

/// 0.1.x `report --json` shape for consumers that still need it.
pub fn legacy_findings(findings: &[Finding]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "id": f.id,
                "severity": match f.severity { Severity::Informational => "info", Severity::AttentionRecommended => "warning", Severity::ConfigurationIssue => "critical" },
                "title": f.title,
                "detail": f.evidence.iter().map(|e| e.observation.clone()).collect::<Vec<_>>().join("; "),
                "confidence": match f.confidence { Confidence::High => "high", Confidence::Medium => "medium", Confidence::Low => "low" },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{build, tests::fixture_inspection};

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.id.as_str()).collect()
    }

    #[test]
    fn fixture_with_vpn_owning_default_route() {
        let v = build(&fixture_inspection(), &[]);
        let f = analyze(&v, Ctx::default());
        let ids = ids(&f);
        assert!(!ids.contains(&"dns.vpn.non_vpn_default_route"), "{ids:?}");
        assert!(ids.contains(&"dns.split.routing_domains"));
        assert!(ids.contains(&"dns.dot.mixed"));
        assert!(ids.contains(&"dns.dnssec.allow_downgrade"));
        assert!(ids.contains(&"dns.dnssec.validation_not_observed"));
        assert!(ids.contains(&"dns.resolved.fallback_configured"));
        assert!(ids.contains(&"dns.leak_resistance.not_established"));
        // eth0's RA DNS is not a default route here → informational only.
        let ra = f
            .iter()
            .find(|x| x.id == "dns.ipv6.ra_dns_outside_vpn.eth0")
            .unwrap();
        assert_eq!(ra.severity, Severity::Informational);
        // Never claims validation from configuration.
        assert!(!ids.contains(&"dns.dnssec.validation_observed"));
    }

    #[test]
    fn lan_default_route_with_vpn_is_flagged() {
        let mut insp = fixture_inspection();
        let rs = insp.systemd_resolved.as_mut().unwrap();
        rs.links
            .iter_mut()
            .find(|l| l.ifname.as_deref() == Some("eth0"))
            .unwrap()
            .default_route = Some(true);
        let v = build(&insp, &[]);
        let f = analyze(&v, Ctx::default());
        let leak = f
            .iter()
            .find(|x| x.id == "dns.vpn.non_vpn_default_route")
            .unwrap();
        assert_eq!(leak.severity, Severity::AttentionRecommended);
        assert!(leak.evidence.iter().any(|e| e.observation.contains("eth0")));
        assert_eq!(
            f.iter()
                .find(|x| x.id == "dns.ipv6.ra_dns_outside_vpn.eth0")
                .unwrap()
                .severity,
            Severity::AttentionRecommended
        );
    }

    #[test]
    fn plain_dns_inside_the_vpn_is_not_mixed() {
        let set = |eth0: &str, wg0: &str| {
            let mut insp = fixture_inspection();
            insp.network_manager = None; // its wlan0 is unknown to resolved
            let rs = insp.systemd_resolved.as_mut().unwrap();
            for s in std::iter::once(&mut rs.global).chain(rs.links.iter_mut()) {
                let vpn = s.ifname.as_deref() == Some("wg0");
                s.dns_over_tls = Some(if vpn { wg0 } else { eth0 }.into());
            }
            build(&insp, &[]).encryption.dot_configured
        };
        assert_eq!(set("yes", "no"), "enforced");
        assert_eq!(set("no", "yes"), "mixed");
        assert_eq!(set("opportunistic", "no"), "mixed");
        assert_eq!(set("no", "no"), "off");
    }

    #[test]
    fn vpn_without_dns() {
        let mut insp = fixture_inspection();
        let rs = insp.systemd_resolved.as_mut().unwrap();
        rs.links.retain(|l| l.ifname.as_deref() != Some("wg0"));
        let f = analyze(&build(&insp, &[]), Ctx::default());
        assert!(ids(&f).contains(&"dns.vpn.no_vpn_dns"));
    }

    #[test]
    fn dnssec_counters_are_the_only_validation_evidence() {
        let mut insp = fixture_inspection();
        insp.systemd_resolved
            .as_mut()
            .unwrap()
            .statistics
            .as_mut()
            .unwrap()
            .dnssec_secure = 7;
        let f = analyze(&build(&insp, &[]), Ctx::default());
        assert!(ids(&f).contains(&"dns.dnssec.validation_observed"));
        assert!(!ids(&f).contains(&"dns.dnssec.validation_not_observed"));
    }

    #[test]
    fn unavailable_resolved_is_not_a_pass() {
        let mut insp = fixture_inspection();
        insp.systemd_resolved = Some(crate::inspect::systemd_resolved::ResolvedStatus {
            source: crate::inspect::SourceStatus::failed("resolvectl exited with 1"),
            ..Default::default()
        });
        let f = analyze(&build(&insp, &[]), Ctx::default());
        let u = f
            .iter()
            .find(|x| x.id == "dns.resolved.unavailable")
            .unwrap();
        assert_eq!(u.status, Status::Unavailable);
        assert!(u.needs_attention());
        assert!(
            !ids(&f).iter().any(|i| i.starts_with("dns.dot.")),
            "no DoT claim without resolved data"
        );
    }

    #[test]
    fn fallback_active_when_no_servers() {
        let mut insp = fixture_inspection();
        for l in &mut insp.systemd_resolved.as_mut().unwrap().links {
            l.servers.clear();
        }
        insp.network_manager = None;
        let f = analyze(&build(&insp, &[]), Ctx::default());
        assert_eq!(
            f.iter()
                .find(|x| x.id == "dns.resolved.fallback_active")
                .unwrap()
                .severity,
            Severity::AttentionRecommended
        );
    }

    #[test]
    fn nixos_hints_and_redaction() {
        let mut insp = fixture_inspection();
        insp.systemd_resolved.as_mut().unwrap().fallback_servers[0].address =
            "2a00:1:2:3::53".into();
        let v = build(&insp, &[]);
        let f = analyze(
            &v,
            Ctx {
                reveal: false,
                nixos: true,
            },
        );
        let fb = f
            .iter()
            .find(|x| x.id == "dns.resolved.fallback_configured")
            .unwrap();
        assert!(fb.remediation_hints[0].contains("services.resolved.fallbackDns"));
        assert!(fb.evidence[0].observation.contains("redacted-ipv6"));
        assert!(!fb.evidence[0].observation.contains("2a00:1"));
        let f = analyze(
            &v,
            Ctx {
                reveal: false,
                nixos: false,
            },
        );
        assert!(!f
            .iter()
            .find(|x| x.id == "dns.resolved.fallback_configured")
            .unwrap()
            .remediation_hints[0]
            .contains("NixOS"));
    }

    #[test]
    fn captive_portal_from_nm() {
        let mut insp = fixture_inspection();
        insp.network_manager.as_mut().unwrap().connectivity = Some("portal".into());
        assert!(ids(&analyze(&build(&insp, &[]), Ctx::default()))
            .contains(&"dns.captive_portal.detected"));
    }

    #[test]
    fn inconsistent_snapshot_reported() {
        let mut insp = fixture_inspection();
        insp.consistency.state = "inconsistent".into();
        insp.consistency.attempts = 3;
        let f = analyze(&build(&insp, &[]), Ctx::default());
        assert_eq!(
            f.iter()
                .find(|x| x.id == "dns.snapshot.inconsistent")
                .unwrap()
                .status,
            Status::Unverified
        );
    }

    #[test]
    fn legacy_shape() {
        let f = vec![Finding::new(
            "a",
            "c",
            Severity::AttentionRecommended,
            Confidence::Low,
            "t",
        )
        .evidence("s", "o")];
        let l = legacy_findings(&f);
        assert_eq!(l[0]["severity"], "warning");
        assert_eq!(l[0]["detail"], "o");
    }
}
