//! `dnscheck status`: the widget-facing summary document.

use super::{needs_attention, recent_transitions, record_history, snapshot, Ctx, Transition};
use crate::detect;
use crate::exit_codes;
use crate::output::print_json;
use crate::report::{now_rfc3339, Finding, Severity};
use crate::state::{Store, Verification};
use crate::view::DnsView;
use anyhow::Result;
use serde::Serialize;

pub const STATUS_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct StatusDoc {
    schema_version: u32,
    tool: &'static str,
    version: &'static str,
    generated_at: String,
    /// true when any finding is attention_recommended/configuration_issue or unavailable.
    attention: bool,
    counts: Counts,
    dns: DnsView,
    findings: Vec<Finding>,
    /// When dnscheck last inspected the configuration (history file).
    last_checked_at: Option<String>,
    /// Newest first: differences between recorded snapshots.
    recent_changes: Vec<Transition>,
    /// Last results of the opt-in active checks (leaktest/latency/dnssec).
    verification: Verification,
    history_recorded: bool,
}

#[derive(Serialize, Default)]
struct Counts {
    informational: usize,
    attention_recommended: usize,
    configuration_issue: usize,
    unavailable: usize,
}

pub fn run(ctx: &Ctx) -> Result<i32> {
    let snap = snapshot(ctx, true);
    let mut findings = detect::analyze(&snap.view, ctx.detect_ctx(&snap.insp));
    if ctx.cli.probe {
        let o = super::active::run_leak_inline(ctx, &snap.view)?;
        findings.extend(o);
    }
    let (_, recorded) = record_history(ctx, &snap.view);
    let (recent_changes, last_checked_at) = recent_transitions(ctx, 5);
    let verification = Store::default_location()
        .and_then(|s| s.load_verification().ok())
        .unwrap_or_default()
        .normalized();

    let mut counts = Counts::default();
    for f in &findings {
        match (f.status, f.severity) {
            (crate::report::Status::Unavailable, _) => counts.unavailable += 1,
            (_, Severity::Informational) => counts.informational += 1,
            (_, Severity::AttentionRecommended) => counts.attention_recommended += 1,
            (_, Severity::ConfigurationIssue) => counts.configuration_issue += 1,
        }
    }
    let attention = needs_attention(&findings);
    let mut dns = snap.view;
    dns.redact(ctx.cli.show_addresses);
    let doc = StatusDoc {
        schema_version: STATUS_SCHEMA_VERSION,
        tool: "dnscheck",
        version: env!("CARGO_PKG_VERSION"),
        generated_at: now_rfc3339(),
        attention,
        counts,
        dns,
        findings,
        last_checked_at,
        recent_changes,
        verification,
        history_recorded: recorded,
    };

    if ctx.opts.json {
        print_json(ctx.opts, &doc)?;
    } else if !ctx.opts.quiet {
        print_human(&doc);
    }
    Ok(if attention {
        exit_codes::ATTENTION
    } else {
        exit_codes::SUCCESS
    })
}

fn print_human(d: &StatusDoc) {
    let v = &d.dns;
    println!("dnscheck status — resolver manager: {}", v.resolver_manager);
    if let Some(rc) = &v.resolv_conf {
        println!(
            "  resolv.conf: {}{}",
            rc.nameservers
                .iter()
                .map(|s| s.address.clone())
                .collect::<Vec<_>>()
                .join(", "),
            if rc.uses_resolved_stub {
                " (systemd-resolved stub)"
            } else {
                ""
            }
        );
    }
    if let Some(g) = v.global.as_ref().filter(|g| !g.servers.is_empty()) {
        println!(
            "  global: {}",
            g.servers
                .iter()
                .map(|s| s.address.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for l in &v.links {
        if l.servers.is_empty() && l.routing_domains.is_empty() {
            continue;
        }
        let doms: Vec<String> = l
            .routing_domains
            .iter()
            .map(|d| format!("~{d}"))
            .chain(l.search_domains.iter().cloned())
            .collect();
        println!(
            "  {}{}{}: {}  [default-route={} dot={} dnssec={}]{}",
            l.ifname,
            if l.vpn { " (vpn)" } else { "" },
            if l.up { "" } else { " (down)" },
            l.servers
                .iter()
                .map(|s| format!(
                    "{}{}",
                    s.address,
                    if s.attribution == "unknown" {
                        String::new()
                    } else {
                        format!(" ({})", s.attribution)
                    }
                ))
                .collect::<Vec<_>>()
                .join(", "),
            l.default_route_dns.map_or("?".into(), |b| b.to_string()),
            l.dns_over_tls.as_deref().unwrap_or("?"),
            l.dnssec.as_deref().unwrap_or("?"),
            if doms.is_empty() {
                String::new()
            } else {
                format!(" domains: {}", doms.join(" "))
            }
        );
    }
    println!("  DoT configured: {} · DNSSEC configured: {} (validation evidence: {}) · DoH: not inspected",
        v.encryption.dot_configured, v.dnssec.configured, v.dnssec.validation_evidence);
    if v.consistency.state == "inconsistent" {
        println!("  WARNING: configuration changed during inspection; results may mix states");
    }
    println!();
    for f in &d.findings {
        let st = match f.status {
            crate::report::Status::Observed => "",
            crate::report::Status::Unavailable => " [unavailable]",
            crate::report::Status::Unverified => " [unverified]",
        };
        println!("[{}]{st} {}", f.severity.label(), f.title);
        for e in &f.evidence {
            println!("    {}: {}", e.source, e.observation);
        }
        for h in &f.remediation_hints {
            println!("    hint: {h}");
        }
    }
    if let Some(c) = d.recent_changes.first() {
        println!();
        println!(
            "last recorded change ({}): {} item(s){}",
            c.at,
            c.changes.len(),
            if c.changes.iter().any(|x| x.unexpected) {
                ", some unexpected — see `dnscheck changes`"
            } else {
                ""
            }
        );
    }
    let last = [
        ("leaktest", &d.verification.leaktest),
        ("latency", &d.verification.latency),
        ("dnssec", &d.verification.dnssec),
    ]
    .iter()
    .filter_map(|(n, r)| r.as_ref().map(|r| format!("{n} {} ({})", r.at, r.state)))
    .collect::<Vec<_>>();
    println!();
    println!(
        "last active verification: {}",
        if last.is_empty() {
            "never".into()
        } else {
            last.join(", ")
        }
    );
}
