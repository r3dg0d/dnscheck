# dnscheck

**DNS privacy analyzer.** Shows which resolvers are *configured* per
interface (systemd-resolved, NetworkManager, resolv.conf), how split DNS
routes names, whether DNS-over-TLS and DNSSEC are configured, and which VPN
DNS pitfalls the configuration has. Separately, and only when you ask, it can
*observe* behaviour: which resolver actually reaches the internet (leak test),
resolver latency, and whether answers come back DNSSEC-authenticated.

Passive by default: `status`, `report`, `interfaces`, `route` and `changes`
send no DNS queries and contact nothing. **Nothing dnscheck reports means DNS
is leak-proof** — configuration that looks right is not proof.

Owner: **r3dg0d** · License: **MIT**

## Install

```bash
cargo install --path .        # or: nix build / nix run . -- status
dnscheck completions bash > ~/.local/share/bash-completion/completions/dnscheck   # zsh, fish, elvish, powershell
```

## Usage

```bash
dnscheck status                   # resolvers per interface + findings + recent changes
dnscheck interfaces               # per-link detail (servers, attribution, domains, IPv6/RA)
dnscheck report --json            # privsec.report/v1
dnscheck route example.org corp.example   # which link/resolver each name would use
dnscheck changes                  # what changed since the last recorded snapshot
dnscheck mullvad                  # Mullvad CLI state, if installed

# Active, opt-in (send DNS queries):
dnscheck leaktest                 # contacts third-party "who is my resolver" servers
dnscheck latency                  # queries your configured resolvers
dnscheck dnssec-verify            # queries a signed name via the system resolver
dnscheck --dry-run leaktest       # show what would be sent; send nothing
```

### Global flags

| flag | meaning |
|---|---|
| `--json` | JSON on stdout (see [docs/json.md](docs/json.md)); logs on stderr |
| `-v` / `-vv`, `-q` | log level (`-v` also pretty-prints JSON) |
| `--config PATH` | config file instead of `$XDG_CONFIG_HOME/dnscheck/config.json` |
| `--dry-run` | no history writes, no DNS queries (active checks print their plan) |
| `--offline` | no DNS queries (active checks print their plan) |
| `--show-addresses` | show public resolver addresses that are redacted by default |
| `--probe` | deprecated 0.1.x flag: `status`/`report` also run `leaktest` |

### Exit codes

| code | meaning |
|---|---|
| 0 | success, nothing needing attention |
| 1 | general error |
| 2 | usage error, invalid config, or `--resolver` not allowed |
| 3 | finished, but a finding needs attention, evidence was unavailable, or (`changes`) an unexpected change was detected |
| 130 | interrupted |

`interfaces`, `route`, `mullvad` and `report --legacy-json` exit 0 when they
complete.

## What it inspects (passive)

- `/etc/resolv.conf` (and whether it is the systemd-resolved stub / symlink).
- systemd-resolved via `resolvectl --json=short status` (systemd ≥ 257), falling
  back to parsing `resolvectl status` on older systemd: global and per-link
  servers (with `:port` and `#tls-name`), current server, search vs routing
  (`~domain`, `~.`) domains, effective DefaultRoute, DoT / DNSSEC / LLMNR /
  mDNS modes, fallback servers. DNSSEC verdict counters from `resolvectl
  statistics` — these need privileges on recent systemd; dnscheck passes
  `--no-ask-password` to every systemd CLI, so a denial is reported as
  unavailable and never triggers a password prompt.
- NetworkManager via `nmcli`: runtime DNS per device (`device show`, all active
  interfaces), per-connection method / static DNS / `ignore-auto-dns` /
  `dns-priority` / `dns-over-tls`, NM's connectivity verdict, and `dns=` /
  `rc-manager=` from NetworkManager.conf and conf.d.
- Interfaces via `ip -j -d addr` (link kind such as wireguard/tun for VPN
  detection), default routes (`proto ra` for RA-learned IPv6), `accept_ra`, and
  `ip route get` (a local kernel lookup, no packet) for global/resolv.conf
  servers.
- Mullvad via `mullvad status --json` / `mullvad dns get`.

Every external command runs with argv only, closed stdin, a timeout
(`timeouts.command_secs`, default 5 s), a 1 MiB output cap, and kill + reap on
timeout. A missing, failing or timed-out source yields an `unavailable`
finding, never a pass.

**Consistency:** after collecting, dnscheck re-reads resolv.conf, resolved and
NM device DNS. If they changed (e.g. a VPN connecting), it collects again (up
to 3 attempts) and otherwise reports `dns.snapshot.inconsistent` instead of
silently mixing two states.

**Split DNS / routing:** `route` and the VPN findings follow
systemd-resolved's documented rules: the longest matching routing/search
domain wins (ties share); unmatched names go to *all* default-route links and
global servers in parallel; fallback servers only when nothing else is
configured; `.local` → mDNS; single-label names → LLMNR/search.

**Resolver attribution:** each server records which sources list it and a
best-effort provenance (`static`, `dhcp`, `ra-or-dhcpv6`, `dhcpv6`, `vpn`)
inferred from the NM connection method and RA routes.

**Configured ≠ verified:** DoT is reported as the configured mode. DNSSEC is
reported as configured; validation is claimed only from resolved's counters
(`secure > 0`) or `dnssec-verify` (AD flag from the resolver).

## Active checks (opt-in)

All are explicit commands, announce what they send on stderr, and are skipped
by `--offline` / `--dry-run`. `--resolver ADDR[:PORT]` is accepted only for
loopback addresses or resolvers that are already configured.

| command | sends | to whom |
|---|---|---|
| `leaktest` | A `whoami.akamai.net`, TXT `o-o.myaddr.l.google.com` (configurable) via the system resolver | your resolver, then **Akamai's and Google's authoritative servers**, which learn your resolver's egress address |
| `latency` | `attempts` × A `example.com` (configurable) | each configured resolver directly (skipped for scopes with DoT configured, so no cleartext bypass; link-local IPv6 skipped) |
| `dnssec-verify` | A `example.com` with DO bit; optional `bogus_domain` | system resolver and upstream |

Results are stored in `verification.json` and shown by `status`.

## Configuration (`$XDG_CONFIG_HOME/dnscheck/config.json`)

```json
{
  "schema_version": 1,
  "known_isp_resolvers": [],
  "expected_resolvers": [],
  "timeouts": { "command_secs": 5, "query_ms": 2000 },
  "history": { "enabled": true, "max_entries": 200, "max_age_days": 30 },
  "leak_test": {
    "endpoints": [ { "name": "whoami.akamai.net", "qtype": "A" },
                   { "name": "o-o.myaddr.l.google.com", "qtype": "TXT" } ],
    "expected_egress": []
  },
  "latency": { "query_name": "example.com", "attempts": 3 },
  "dnssec_test": { "signed_domain": "example.com", "bogus_domain": null }
}
```

All keys are optional. 0.1.x configs still load (`probe_domains` becomes the
leak-test endpoint list when `leak_test.endpoints` is unset). A newer
`schema_version` is refused.

| key | meaning |
|---|---|
| `known_isp_resolvers` | addresses/prefixes classified `isp-known` |
| `expected_resolvers` | if non-empty, any other resolver appearing is an unexpected change |
| `timeouts.command_secs` (1–60), `timeouts.query_ms` (100–10000) | subprocess / DNS query timeouts |
| `history.*` | snapshot recording and retention (count and age; the newest entry is always kept) |
| `leak_test.endpoints` | names queried by `leaktest` (A, AAAA or TXT) |
| `leak_test.expected_egress` | egress addresses/prefixes you expect (e.g. your VPN's); others are flagged |
| `latency.*`, `dnssec_test.*` | names used by the active checks |

## Local state

`$XDG_STATE_HOME/dnscheck/` (0700): `history.json` (resolver snapshots,
recorded only when they change, **unredacted** — it never leaves the machine),
`verification.json`, `state.lock`. Files are 0600, written atomically (O_EXCL
temp + fsync + rename + directory fsync), never through symlinks, under an
exclusive flock, and carry `schema_version` (newer versions are refused).

## NixOS

On NixOS (`ID=nixos` in os-release), remediation hints name NixOS options such
as `services.resolved.fallbackDns`, `services.resolved.dnsovertls`,
`services.resolved.dnssec`, `services.resolved.llmnr` and
`networking.networkmanager.dns`. Option names differ between releases; check
`man configuration.nix`. Hints are never applied automatically.

## Limitations (not done / out of scope)

- Configuration cannot show where queries actually go; only `leaktest` observes
  that, and only for its own queries at that moment.
- DNS-over-HTTPS inside browsers and apps is not inspected (`encryption.doh` is
  always `not_inspected`). DoT is the configured mode, not per-query evidence.
- DNSSEC counters need privileges on recent systemd and are usually
  `unavailable` for unprivileged users; dnscheck never asks for a password.
- IPv6 RDNSS vs DHCPv6 attribution is inferred; systemd-networkd's per-server
  `ConfigSource` (`networkctl --json`) is not read yet. Kernel route lookups do
  not account for VPN fwmark policy routing.
- Captive portals: only NetworkManager's own verdict is read; dnscheck does not
  run its own HTTP portal probe.
- `latency` does not bind to an interface, so link-scoped servers may be reached
  via a different route than systemd-resolved would use. No TCP fallback for
  truncated answers.
- Unexpected-change detection is heuristic; desktop notifications are left to
  the widget.

## License

MIT © r3dg0d
