//! `dnscheck route <domain>…`: per-domain routing diagnostics (no query sent).

use super::{snapshot, Ctx};
use crate::detect::routing::{route, RouteDecision};
use crate::output::print_json;
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
struct RouteDoc {
    schema_version: u32,
    resolver_manager: String,
    consistency: String,
    decisions: Vec<RouteDecision>,
    addresses_redacted: bool,
    limitation: &'static str,
}

pub fn run(ctx: &Ctx, domains: &[String]) -> Result<i32> {
    let snap = snapshot(ctx, false);
    let mut v = snap.view;
    v.redact(ctx.cli.show_addresses);
    let decisions: Vec<RouteDecision> = domains.iter().map(|d| route(&v, d)).collect();
    let doc = RouteDoc {
        schema_version: 1,
        resolver_manager: v.resolver_manager.clone(),
        consistency: v.consistency.state.clone(),
        decisions,
        addresses_redacted: v.addresses_redacted,
        limitation: "Computed from configuration using systemd-resolved's documented routing rules; no query was sent. Applications that bypass the system resolver are not covered.",
    };
    if ctx.opts.json {
        print_json(ctx.opts, &doc)?;
    } else if !ctx.opts.quiet {
        for d in &doc.decisions {
            println!(
                "{} ({}){}",
                d.domain,
                d.mechanism,
                d.matched_domain
                    .as_ref()
                    .map_or(String::new(), |m| format!(" — matches {m}"))
            );
            for s in &d.scopes {
                println!(
                    "    → {}{}: {} [dot={} dnssec={}] ({})",
                    s.ifname,
                    if s.vpn { " (vpn)" } else { "" },
                    s.servers
                        .iter()
                        .map(|x| x.address.clone())
                        .collect::<Vec<_>>()
                        .join(", "),
                    s.dns_over_tls.as_deref().unwrap_or("?"),
                    s.dnssec.as_deref().unwrap_or("?"),
                    s.reason
                );
            }
            if d.uses_fallback {
                println!("    (fallback servers would be used)");
            }
            for n in &d.notes {
                println!("    note: {n}");
            }
        }
        println!();
        println!("{}", doc.limitation);
    }
    Ok(0)
}
