//! clap CLI definition.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "dnscheck",
    author = "r3dg0d",
    version,
    about = "DNS privacy analyzer — inspect configured resolvers and, on request, verify DNS behaviour",
    long_about = "Inspects /etc/resolv.conf, systemd-resolved, NetworkManager, interfaces and Mullvad \
without sending any DNS query (status, report, interfaces, route, changes).\n\n\
Active checks are separate commands you must run explicitly: `leaktest` queries third-party \
'who is my resolver' names (default whoami.akamai.net via Akamai and o-o.myaddr.l.google.com via \
Google; configurable as leak_test.endpoints), `latency` queries your configured resolvers, and \
`dnssec-verify` queries a signed name (default example.com). All three are skipped under --offline \
and --dry-run.\n\nNothing dnscheck reports means DNS is leak-proof."
)]
pub struct Cli {
    /// Machine-readable JSON on stdout (logs go to stderr)
    #[arg(long, global = true)]
    pub json: bool,

    /// Increase logging verbosity (-v info, -vv debug)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Suppress non-essential output
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Path to JSON config file (default: $XDG_CONFIG_HOME/dnscheck/config.json)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Change nothing (no history writes) and send no DNS queries; describe active checks instead
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Never send DNS queries (active checks only print their plan)
    #[arg(long, global = true)]
    pub offline: bool,

    /// Show public resolver addresses that are redacted by default (e.g. ISP resolvers, router global IPv6)
    #[arg(long, global = true)]
    pub show_addresses: bool,

    /// Deprecated (0.1.x): with `status`/`report`, also run the opt-in leak test (contacts third parties)
    #[arg(long, global = true)]
    pub probe: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Summary of resolvers per interface, encryption/DNSSEC, VPN DNS, recent changes (passive)
    Status,
    /// Per-interface DNS configuration (passive)
    Interfaces,
    /// Mullvad CLI DNS state, if the mullvad CLI is present (passive)
    Mullvad,
    /// Full report in privsec.report/v1 with --json (passive)
    Report {
        /// Emit the 0.1.x report JSON shape instead of privsec.report/v1 (transition aid)
        #[arg(long)]
        legacy_json: bool,
    },
    /// Which link and resolvers a domain would be sent to under split DNS (passive)
    Route {
        /// Domain names to evaluate
        #[arg(required = true)]
        domains: Vec<String>,
    },
    /// Resolver configuration changes since the last recorded snapshot, and recent history (passive)
    Changes {
        /// How many recent history transitions to list
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// ACTIVE, opt-in: ask third-party 'who is my resolver' names which resolver reached them
    Leaktest {
        /// Query this resolver instead of the system resolver (loopback or configured addresses only)
        #[arg(long, value_name = "ADDR[:PORT]")]
        resolver: Option<String>,
    },
    /// ACTIVE, opt-in: measure query latency of the configured resolvers
    Latency {
        /// Measure only this resolver (loopback or configured addresses only)
        #[arg(long, value_name = "ADDR[:PORT]")]
        resolver: Option<String>,
    },
    /// ACTIVE, opt-in: check whether answers come back DNSSEC-authenticated
    DnssecVerify {
        /// Query this resolver instead of the system resolver (loopback or configured addresses only)
        #[arg(long, value_name = "ADDR[:PORT]")]
        resolver: Option<String>,
    },
    /// Generate shell completions
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Shell {
    Bash,
    Elvish,
    Fish,
    Powershell,
    Zsh,
}

impl From<Shell> for clap_complete::Shell {
    fn from(s: Shell) -> Self {
        match s {
            Shell::Bash => Self::Bash,
            Shell::Elvish => Self::Elvish,
            Shell::Fish => Self::Fish,
            Shell::Powershell => Self::PowerShell,
            Shell::Zsh => Self::Zsh,
        }
    }
}
