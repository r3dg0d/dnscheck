# dnscheck JSON interface

Everything a UI (e.g. the PrivSec Quickshell widget) needs is available from
non-interactive commands with `--json`. JSON goes to stdout as one complete
document; logs and warnings go to stderr. Add `-v` for pretty-printed JSON
(content is identical).

Stability: fields are only added, never renamed or removed, within a
`schema_version` (or within `privsec.report/v1`). Consumers must ignore unknown
fields. Every enum-like string below may gain new values; treat unknown values
as "unknown", never as "fine".

Addresses: public resolver addresses that are not on dnscheck's well-known
resolver list (typically ISP resolvers, or a router's global IPv6 address,
which embeds your prefix) are shown as `redacted-ipv4` / `redacted-ipv6`
unless `--show-addresses` is given. Loopback, private, link-local, ULA,
documentation and well-known public resolvers are shown as-is.

## Which command for what

| UI need | command | exit codes | sends DNS queries? |
|---|---|---|---|
| Current resolvers per interface, encryption / DNSSEC status, VPN DNS findings, recent changes, last verification time, last latency | `dnscheck --json status` | 0 ok, 3 attention | no |
| Per-interface detail only | `dnscheck --json interfaces` | 0 | no |
| Audit for opsec-check / `privsec` | `dnscheck --json report` (`privsec.report/v1`) | 0 / 3 | no |
| Which link a domain uses | `dnscheck --json route <domain>…` | 0 | no |
| Unexpected-change detection (notifications) | `dnscheck --json changes` | 0 / 3 (unexpected change) | no |
| Leak verification (user-initiated) | `dnscheck --json leaktest` | 0 / 3 | **yes, third parties** |
| Latency (user-initiated) | `dnscheck --json latency` | 0 / 3 | **yes, your resolvers** |
| DNSSEC verification (user-initiated) | `dnscheck --json dnssec-verify` | 0 / 3 | **yes, via your resolver** |

A widget should poll only the passive commands. Run the active ones only when
the user asks (they are skipped with `--offline` / `--dry-run`, which return a
`state: "unverified"` report describing what would be sent).

`status`, `report` and `changes` record a snapshot in local history when the
configuration changed (disable with `history.enabled = false`; never under
`--dry-run`).

On a fatal error with `--json`, stdout carries
`{"schema_version": 1, "tool": "dnscheck", "error": "…", "exit_code": N}`
(exit 1 general, 2 usage/config).

## `status` (schema_version 1)

```jsonc
{
  "schema_version": 1,
  "tool": "dnscheck",
  "version": "0.2.0",
  "generated_at": "2026-12-05T05:32:14Z",
  "attention": true,               // any finding attention_recommended/configuration_issue or unavailable
  "counts": { "informational": 7, "attention_recommended": 1, "configuration_issue": 0, "unavailable": 0 },
  "dns": { /* DnsView, below */ },
  "findings": [ /* privsec.report/v1 findings, below */ ],
  "last_checked_at": "2026-12-05T05:32:14Z",   // last time any passive command inspected (history file); null if never
  "recent_changes": [                          // newest first, max 5; diffs between recorded snapshots
    { "at": "…", "changes": [ /* Change, see `changes` */ ] }
  ],
  "verification": {                            // last opt-in active results; keys absent if never run
    "schema_version": 1,
    "leaktest": { "at": "…", "state": "succeeded", "result": { /* leaktest `dns` field */ } },
    "latency":  { "at": "…", "state": "succeeded", "result": { /* latency `dns` field */ } },
    "dnssec":   { "at": "…", "state": "succeeded", "result": { /* dnssec-verify `dns` field */ } }
  },
  "history_recorded": true
}
```

### DnsView (`status.dns`, `report.dns`)

```jsonc
{
  "schema_version": 1,
  "resolver_manager": "systemd-resolved",   // | "resolv.conf" (direct) | "unknown"
  "resolv_conf": { "nameservers": [Server], "search": ["lan.example"], "uses_resolved_stub": true, "symlink_target": "…"? },
  "global": Link?,                          // systemd-resolved global scope (ifname "global")
  "fallback_servers": [Server],
  "links": [Link],
  "encryption": {
    "dot_configured": "mixed",              // enforced | opportunistic | off | mixed | unknown  (configured, not verified)
    "doh": "not_inspected"                  // browser/app DoH is out of scope
  },
  "dnssec": {
    "configured": "allow-downgrade",        // yes | allow-downgrade | no | unknown
    "supported_by_servers": false,          // optional
    "validation_evidence": "unavailable",   // secure_answers_observed | no_secure_answers_observed | unavailable
    "statistics": { "dnssec_secure": 0, "dnssec_insecure": 3, "dnssec_bogus": 0, "dnssec_indeterminate": 0,
                    "total_transactions": 10?, "total_timeouts": 1? }   // optional; needs privileges on recent systemd
  },
  "vpn": {
    "vpn_links_up": ["wg0"],
    "vpn_links_with_dns": ["wg0"],
    "default_route_dns_links": ["wg0"],     // links that receive names matching no routing domain
    "mullvad_state": "connected"?           // from the mullvad CLI, if present
  },
  "connectivity": "full"?,                  // NetworkManager's verdict: full | limited | portal | none | unknown
  "nm_dns_mode": "systemd-resolved"?,       // NetworkManager.conf [main] dns=
  "sources": {                              // how each source was read; never infer "clean" from a non-ok source
    "resolv_conf":      { "state": "ok", "method": "…"?, "error": "…"? },
    "systemd_resolved": { "state": "ok" },  // ok | not_installed | failed | timed_out | not_queried
    "network_manager":  { "state": "ok" },
    "interfaces":       { "state": "ok" },
    "mullvad":          { "state": "not_installed" }?
  },
  "consistency": { "state": "consistent", "attempts": 1 },   // "inconsistent": config changed during inspection
  "addresses_redacted": true
}
```

`Link`:

```jsonc
{
  "ifname": "wg0", "ifindex": 5?, "operstate": "UNKNOWN"?, "kind": "wireguard"?,
  "vpn": true, "up": true,
  "default_route_dns": true?,       // resolved DefaultRoute
  "servers": [Server],
  "search_domains": ["lan.example"],
  "routing_domains": ["."],          // route-only (~domain); "." = all names
  "dns_over_tls": "no"?, "dnssec": "allow-downgrade"?, "dnssec_supported": false?,
  "llmnr": "no"?, "mdns": "no"?,
  "nm_connection": "Wired fixture"?,
  "ipv6": { "has_global_address": false, "ra_default_route": false, "ra_accepted": null, "nm_method": "auto"? }
}
```

`Server`:

```jsonc
{
  "address": "10.64.0.1",            // or redacted-ipv4 / redacted-ipv6
  "family": "ipv4",
  "port": 853?, "server_name": "dns.example"?,   // from addr:port#name (DoT)
  "class": "private",                // loopback-stub | private | link-local | public-privacy | public-other | isp-known | documentation | unknown-public
  "origin": ["systemd-resolved", "networkmanager"],   // which sources list it
  "attribution": "vpn",              // static | dhcp | ra-or-dhcpv6 | dhcpv6 | vpn | unknown  (inferred)
  "route_dev": "wg0"?,               // `ip route get` for global/resolv.conf servers
  "current": true?                   // resolved's current server on that link
}
```

## Findings (all commands that emit them)

Exactly the `privsec.report/v1` finding shape: `id`, `title`, `severity`
(`informational` / `attention_recommended` / `configuration_issue`), `status`
(`observed` / `unavailable` / `unverified`), `confidence`, `evidence[]`,
`limitation`, `remediation_hints[]`, `check`, `related_tool`.

Stable IDs (per-link suffixes are the interface name):

| id | meaning |
|---|---|
| `dns.resolv_conf.unavailable`, `dns.resolved.unavailable`, `dns.networkmanager.unavailable`, `dns.interfaces.unavailable`, `dns.mullvad.unavailable` | evidence missing → unknown, **not** passed |
| `dns.snapshot.inconsistent` | configuration changed during inspection |
| `dns.resolv_conf.no_nameservers` | empty resolv.conf |
| `dns.resolved.bypassed_by_resolv_conf` | resolved has per-link DNS but resolv.conf does not use its stub |
| `dns.vpn.non_vpn_default_route` | **VPN up and a non-VPN link receives unmatched names** |
| `dns.vpn.no_vpn_dns` | VPN up, no DNS on the VPN link |
| `dns.vpn.resolver_routed_outside_vpn` | global / resolv.conf resolver routed via a non-VPN link |
| `dns.ipv6.ra_dns_outside_vpn.<if>` | router-advertised IPv6 DNS on a non-VPN link while VPN up |
| `dns.ipv6.no_ipv6_resolver` | global IPv6 but no IPv6 resolver |
| `dns.split.routing_domains`, `dns.split.multiple_default_routes` | split-DNS layout |
| `dns.dot.off` / `.opportunistic` / `.enforced` / `.mixed` | configured DoT mode |
| `dns.dnssec.disabled` / `.allow_downgrade` / `.unsupported_upstream` | configured DNSSEC |
| `dns.dnssec.validation_observed` / `.validation_not_observed` / `.bogus_seen` | DNSSEC evidence from resolved counters |
| `dns.resolved.fallback_configured` / `.fallback_active` | FallbackDNS dormant / in use |
| `dns.llmnr.enabled`, `dns.resolver.isp_known` | privacy notes |
| `dns.captive_portal.detected`, `dns.connectivity.limited` | from NetworkManager's connectivity state |
| `dns.mullvad.disconnected` | Mullvad CLI says disconnected |
| `dns.leak_resistance.not_established` | always present for passive runs: config cannot prove no leak |
| `dns.leaktest.*`, `dns.latency.*`, `dns.dnssec_verify.*` | active checks (below) |

## `report` — `privsec.report/v1`

Envelope as specified in privsec-tools `docs/schema/privsec-report-v1.md`:
`schema`, `tool`, `version`, `operation {id, kind: "report", started_at,
finished_at, duration_ms}`, `state`, `checks` (`inspect`, `analyze`, plus
`leaktest` with the deprecated `--probe`), `findings`, `limitations`, `errors`
(when present). Additive field `dns` = DnsView. `state` is `unverified` when
the snapshot was inconsistent, `partial`/`failed` when sources failed.

`report --legacy-json` prints the 0.1.x shape (`tool`, `version`,
`generated_at`, `detection {findings, resolver_summary, can_detect,
cannot_detect}`, `honesty`) with exit 0, for consumers not yet on v1.

## `interfaces` (schema_version 1)

`{ schema_version, links: [Link], global: Link?, fallback_servers: [Server],
interfaces: [{name, ifindex, operstate, kind, ipv4_addrs, ipv6_addrs,
ipv6_dynamic_global, is_vpn_like, is_loopback, default_route_v4,
default_route_v6, ipv6_ra_default_route, accept_ra}], addresses_redacted }`.
Interface addresses are emptied unless `--show-addresses`.

## `route <domain>…` (schema_version 1)

```jsonc
{
  "schema_version": 1, "resolver_manager": "systemd-resolved", "consistency": "consistent",
  "decisions": [{
    "domain": "example.org",
    "mechanism": "unicast-dns",          // | mdns | llmnr-or-search | resolv.conf-order
    "matched_domain": "lan.example"?,    // null → default route
    "scopes": [{ "ifname": "wg0", "vpn": true, "servers": [Server], "dns_over_tls": "no"?, "dnssec": "…"?, "reason": "…" }],
    "uses_fallback": false,
    "notes": ["…"]
  }],
  "addresses_redacted": true, "limitation": "…"
}
```

## `changes` (schema_version 1)

```jsonc
{
  "schema_version": 1,
  "compared_to": "2026-12-05T05:32:14Z",   // last recorded snapshot; null on first run
  "changes_since_last": [Change],
  "unexpected": true,                      // exit 3 when true
  "recorded": true,
  "consistency": "consistent",
  "recent": [{ "at": "…", "changes": [Change] }],   // newest first, --limit N (default 10)
  "addresses_redacted": true
}
```

`Change`: `{ kind, ifname?, detail, unexpected, reason? }`. Kinds:
`resolver_manager_changed`, `resolv_conf_changed`, `global_servers_changed`,
`fallback_servers_changed`, `vpn_links_changed`, `dot_changed`,
`dnssec_changed`, `link_added`, `link_removed`, `servers_changed`,
`routing_changed`, `link_dot_changed`. `unexpected` is a heuristic: DoT/DNSSEC
weakened, a non-VPN link became a DNS default route or gained a resolver while
a VPN is up, a VPN link lost its DNS, the resolver manager changed, or a
resolver outside `expected_resolvers` appeared.

## Active checks: `leaktest`, `latency`, `dnssec-verify`

Each prints a `privsec.report/v1` envelope (`operation.kind` = `leaktest` /
`latency` / `dnssec`) whose `dns` field is:

- leaktest: `{ resolver_queried, endpoints: [{name, qtype, state, rcode?, error?, rtt_ms?}], observed_egress: [{address, class}], expected_egress_configured, matches_expected?, planned_only }`
- latency: `{ query_name, attempts, targets: [{address, scope, state: measured|unreachable|skipped, reason?, samples_ms, failures, min_ms?, median_ms?, max_ms?}], planned_only }`
- dnssec: `{ resolver_queried, signed_domain, signed?: {rcode?, authenticated, answers, error?}, bogus_domain?, bogus?, planned_only }`

The latest result of each is stored in `$XDG_STATE_HOME/dnscheck/verification.json`
and surfaced by `status.verification`.
