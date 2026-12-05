//! `dnscheck interfaces`: per-interface DNS configuration.

use super::{snapshot, Ctx};
use crate::output::print_json;
use crate::view::{LinkView, ServerView};
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
struct IfacesDoc {
    schema_version: u32,
    links: Vec<LinkView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    global: Option<LinkView>,
    fallback_servers: Vec<ServerView>,
    /// All interfaces seen by `ip` (including ones without DNS).
    interfaces: Vec<crate::inspect::interfaces::IfaceInfo>,
    addresses_redacted: bool,
}

pub fn run(ctx: &Ctx) -> Result<i32> {
    let snap = snapshot(ctx, false);
    let mut v = snap.view;
    v.redact(ctx.cli.show_addresses);
    let mut interfaces = snap.insp.interfaces.links;
    if !ctx.cli.show_addresses {
        // Interface addresses identify the host/network; omit them unless asked.
        for i in &mut interfaces {
            i.ipv4_addrs.clear();
            i.ipv6_addrs.clear();
        }
    }
    let doc = IfacesDoc {
        schema_version: 1,
        links: v.links,
        global: v.global,
        fallback_servers: v.fallback_servers,
        interfaces,
        addresses_redacted: v.addresses_redacted,
    };
    if ctx.opts.json {
        print_json(ctx.opts, &doc)?;
    } else if !ctx.opts.quiet {
        for l in &doc.links {
            println!(
                "{} (index {}){}{}",
                l.ifname,
                l.ifindex.map_or("?".into(), |i| i.to_string()),
                if l.vpn { " vpn" } else { "" },
                if l.up { "" } else { " down" }
            );
            for s in &l.servers {
                println!(
                    "    server {} [{}; {}; via {}]{}",
                    s.address,
                    s.class,
                    s.attribution,
                    s.origin.join("+"),
                    if s.current { " current" } else { "" }
                );
            }
            if !l.routing_domains.is_empty() {
                println!(
                    "    routing domains: {}",
                    l.routing_domains
                        .iter()
                        .map(|d| format!("~{d}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
            if !l.search_domains.is_empty() {
                println!("    search domains: {}", l.search_domains.join(" "));
            }
            println!(
                "    default-route={} dot={} dnssec={} ipv6: global={} ra-route={} ra-accepted={}",
                l.default_route_dns.map_or("?".into(), |b| b.to_string()),
                l.dns_over_tls.as_deref().unwrap_or("?"),
                l.dnssec.as_deref().unwrap_or("?"),
                l.ipv6.has_global_address,
                l.ipv6.ra_default_route,
                l.ipv6.ra_accepted.map_or("?".into(), |b| b.to_string())
            );
        }
        if !doc.fallback_servers.is_empty() {
            println!(
                "fallback: {}",
                doc.fallback_servers
                    .iter()
                    .map(|s| s.address.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(0)
}
