# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-22

### Fixed

- DNS-over-TLS is no longer called "mixed" when every other scope requires it
  and only the link of an active VPN uses plain DNS, which the tunnel encrypts.

## [0.2.0] - 2026-12-09

### Security

- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659) and serde to 1.0.230. Lockfile-only change.

### Breaking changes

- Version 0.2.0. `report --json` now emits `privsec.report/v1` (findings with
  stable `dns.*` IDs, `severity`/`status`/`confidence`, evidence, limitations).
  opsec-check's dnscheck importer is pinned to the 0.1.x shape and will report
  the import as unavailable until it reads v1; `report --legacy-json` prints the
  0.1.x shape (exit 0) as a transition aid.
- `status --json` is a new widget-facing document (`schema_version: 1`);
  `interfaces --json` adds `schema_version` and a per-link view.
- `status` and `report` exit 3 when a finding needs attention or evidence was
  unavailable (0.1.x always exited 0). Old exit codes 3/4/5 (config,
  permission, not-found) are gone: invalid config is now exit 2.
- `--probe` no longer runs `dig`/`nslookup` and only logs; it is deprecated and
  runs the new built-in `leaktest` instead.
- Public resolver addresses outside the well-known list are redacted in output
  unless `--show-addresses` is given.

### Added

- `route <domain>…`: per-domain routing diagnostics.
- `changes`: diff against the last recorded snapshot with unexpected-change
  classification; local history with retention (`history.*`).
- Opt-in active checks `leaktest`, `latency`, `dnssec-verify` (built-in DNS
  client, configurable endpoints, `--offline`/`--dry-run` plan only, results
  stored for `status`).
- IPv6 RA/RDNSS awareness, resolver attribution, NM captive-portal verdict,
  LLMNR and fallback-DNS findings, NixOS-specific remediation hints.
- `--offline`, `--show-addresses`, complete JSON error documents,
  `docs/json.md` for widget authors, hermetic CLI tests with fake
  resolvectl/nmcli/ip.

### Fixed

- Every subprocess is bounded (timeout, output cap, kill + reap, closed stdin);
  missing/failed/timed-out sources are reported as `unavailable`, never as a
  clean result.
- systemd CLIs always get `--no-ask-password`, so a missing privilege (e.g.
  `resolvectl statistics`) is reported as unavailable instead of opening a
  polkit password dialog.
- systemd-resolved: structured `resolvectl --json=short` parsing with a text
  fallback; DoT server names/ports, current server, routing (`~`) vs search
  domains, effective DefaultRoute and per-link DoT/DNSSEC are no longer lost.
- NetworkManager: runtime DNS for every active device (`device show`), runtime
  vs configured servers kept apart, `ignore-auto-dns`, `dns-priority`,
  `dns-over-tls`, NM `dns=`/`rc-manager=` from conf files.
- A comment mentioning systemd-resolved no longer marks resolv.conf as the stub.
- VPN detection uses the kernel link kind (wireguard/tun/…) in addition to names.
- Split-DNS findings follow resolved's routing rules (default-route links,
  `~.`) instead of comparing resolver classes.
- Configuration changes during inspection are detected and reported
  (`dns.snapshot.inconsistent`) instead of mixing snapshots.
- DNSSEC: configured mode and validation evidence are reported separately;
  validation is never claimed from configuration.

- Request labelled NetworkManager detail fields instead of parsing values-only output as keys.
- Parse escaped active-connection names and indexed IPv4/IPv6 DNS fields; query details by UUID.
- Preserve detail failures as inspection errors and add fixture-based query/parser regressions.

## [0.1.0] - 2026-09-21

### Added
- Initial release: `status`, `interfaces`, `mullvad`, `report`, `completions`
- Passive inspection of `/etc/resolv.conf`, systemd-resolved, NetworkManager
- Heuristic leak / split-DNS / fallback DNS findings
- Optional `--probe` for dig/nslookup style checks
- Global flags: `--json --verbose --quiet --config --dry-run`
- XDG config under `~/.config/dnscheck/`
- Nix flake and GitHub Actions CI
