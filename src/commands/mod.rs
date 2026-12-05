pub mod active;
pub mod changes;
pub mod interfaces;
pub mod mullvad;
pub mod report;
pub mod route;
pub mod status;

use crate::cli::Cli;
use crate::config::Config;
use crate::detect::{self, classifiers::display_addr};
use crate::inspect::{self, DnsInspection, InspectOptions};
use crate::output::{warn_msg, OutputOpts};
use crate::report::{CheckRun, CheckState, Finding};
use crate::state::{self, Change, Store, Summary};
use crate::view::{self, DnsView};
use serde::Serialize;
use std::time::Instant;

pub struct Ctx<'a> {
    pub cli: &'a Cli,
    pub cfg: &'a Config,
    pub opts: OutputOpts,
}

impl Ctx<'_> {
    pub fn plan_only(&self) -> bool {
        self.cli.offline || self.cli.dry_run
    }
    pub fn detect_ctx(&self, insp: &DnsInspection) -> detect::Ctx {
        detect::Ctx {
            reveal: self.cli.show_addresses,
            nixos: insp.platform.nixos,
        }
    }
    pub fn show(&self) -> impl Fn(&str) -> String + '_ {
        move |a: &str| display_addr(a, self.cli.show_addresses)
    }
}

pub fn opts_from(cli: &Cli) -> OutputOpts {
    OutputOpts {
        json: cli.json,
        quiet: cli.quiet,
        verbose: cli.verbose > 0,
    }
}

/// Passive snapshot: inspection + unredacted view (with route lookups).
pub struct Snapshot {
    pub insp: DnsInspection,
    pub view: DnsView,
    pub check: CheckRun,
}

pub fn snapshot(ctx: &Ctx, include_mullvad: bool) -> Snapshot {
    let start = Instant::now();
    let timeout = ctx.cfg.timeouts.command();
    let insp = inspect::inspect(InspectOptions {
        timeout,
        include_mullvad,
        max_attempts: 3,
    });
    let mut view = view::build(&insp, &ctx.cfg.known_isp_resolvers);
    if view.sources.interfaces.is_ok() {
        view.resolve_routes(timeout);
    }
    let failed = !view.sources.resolv_conf.is_ok()
        && !view.sources.systemd_resolved.is_ok()
        && !view.sources.network_manager.is_ok();
    let check = CheckRun {
        name: "inspect".into(),
        state: if failed {
            CheckState::Failed
        } else {
            CheckState::Completed
        },
        duration_ms: start.elapsed().as_millis() as u64,
        findings: 0,
        error: failed.then(|| "no DNS configuration source could be read".into()),
    };
    Snapshot { insp, view, check }
}

/// Record the snapshot in history unless disabled or --dry-run. Returns the
/// previously recorded entry. Failures are warnings, not errors.
pub fn record_history(ctx: &Ctx, view: &DnsView) -> (Option<state::HistoryEntry>, bool) {
    if !ctx.cfg.history.enabled || ctx.cli.dry_run {
        let prev = Store::default_location()
            .and_then(|s| s.load_history().ok())
            .and_then(|h| h.entries.last().cloned());
        return (prev, false);
    }
    let Some(store) = Store::default_location() else {
        warn_msg(
            ctx.opts,
            "no XDG state directory (HOME unset); history not recorded",
        );
        return (None, false);
    };
    match store.record(
        &Summary::from_view(view),
        &crate::report::now_rfc3339(),
        &ctx.cfg.history,
    ) {
        Ok(prev) => (prev, true),
        Err(e) => {
            warn_msg(ctx.opts, &format!("history not recorded: {e:#}"));
            (None, false)
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Transition {
    pub at: String,
    pub changes: Vec<Change>,
}

/// Diffs between consecutive recorded snapshots, newest first.
pub fn recent_transitions(ctx: &Ctx, limit: usize) -> (Vec<Transition>, Option<String>) {
    let Some(h) = Store::default_location().and_then(|s| s.load_history().ok()) else {
        return (vec![], None);
    };
    let show = ctx.show();
    let mut out: Vec<Transition> = h
        .entries
        .windows(2)
        .map(|w| Transition {
            at: w[1].recorded_at.clone(),
            changes: state::diff(
                &w[0].summary,
                &w[1].summary,
                &ctx.cfg.expected_resolvers,
                &show,
            ),
        })
        .filter(|t| !t.changes.is_empty())
        .collect();
    out.reverse();
    out.truncate(limit);
    (out, h.last_checked_at)
}

pub fn needs_attention(findings: &[Finding]) -> bool {
    findings.iter().any(Finding::needs_attention)
}

pub fn parse_resolver_override(
    arg: Option<&str>,
    view: &DnsView,
) -> anyhow::Result<Option<std::net::SocketAddr>> {
    let Some(a) = arg else { return Ok(None) };
    let sa = crate::dns::parse_server(a).ok_or_else(|| {
        crate::UsageError(format!("--resolver {a:?} is not an IP address or IP:port"))
    })?;
    crate::active::check_override(sa, view).map_err(crate::UsageError)?;
    Ok(Some(sa))
}
