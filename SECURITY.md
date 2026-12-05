# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes       |
| 0.1.x   | No        |

## Reporting a vulnerability

Email or open a private advisory for **r3dg0d/dnscheck**. Please include:

- Description and impact
- Reproduction steps
- Affected version / commit

Do **not** file public issues for undisclosed vulnerabilities.

## Scope notes

dnscheck reads local network configuration and never needs root. It passes
`--no-ask-password` to systemd CLIs so it never triggers an authentication
prompt. The passive commands send no network traffic. `leaktest`, `latency`
and `dnssec-verify` (and the deprecated `--probe`) send DNS queries — `leaktest`
reaches third-party servers (Akamai, Google by default); they are skipped with
`--offline`/`--dry-run`. Local history (`$XDG_STATE_HOME/dnscheck`, mode 0600)
contains unredacted resolver addresses. Never paste secrets into config files.
