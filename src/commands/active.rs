//! Opt-in active commands: `leaktest`, `latency`, `dnssec-verify`.

use super::{needs_attention, parse_resolver_override, snapshot, Ctx};
use crate::active::{self, ActiveCtx, Outcome};
use crate::exit_codes;
use crate::output::{print_json, warn_msg};
use crate::report::{
    now_rfc3339, operation_id, overall_state, CheckState, Finding, Operation, OperationState,
    Report, REPORT_SCHEMA,
};
use crate::state::{Store, VerificationRecord};
use crate::view::DnsView;
use anyhow::Result;
use serde::Serialize;
use std::time::Instant;

#[derive(Clone, Copy)]
pub enum Kind {
    Leak,
    Latency,
    Dnssec,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Leak => "leaktest",
            Kind::Latency => "latency",
            Kind::Dnssec => "dnssec",
        }
    }
}

fn actx<'a>(
    ctx: &'a Ctx,
    view: &'a DnsView,
    resolver: Option<std::net::SocketAddr>,
) -> ActiveCtx<'a> {
    ActiveCtx {
        cfg: ctx.cfg,
        view,
        reveal: ctx.cli.show_addresses,
        plan_only: ctx.plan_only(),
        resolver_override: resolver,
    }
}

fn announce(ctx: &Ctx, kind: Kind) {
    if ctx.plan_only() {
        return;
    }
    let what = match kind {
        Kind::Leak => format!(
            "leaktest: sending DNS queries for {} — their operators' servers will see your resolver's address",
            ctx.cfg.leak_endpoints().iter().map(|e| e.name.clone()).collect::<Vec<_>>().join(", ")
        ),
        Kind::Latency => format!("latency: sending queries for {} to your configured resolvers", ctx.cfg.latency.query_name),
        Kind::Dnssec => format!("dnssec-verify: sending queries for {} via the system resolver", ctx.cfg.dnssec_test.signed_domain),
    };
    warn_msg(ctx.opts, &what);
}

/// `--probe` on status/report: leak test inline.
pub fn leak_outcome(ctx: &Ctx, view: &DnsView) -> Result<Outcome<active::LeakResult>> {
    warn_msg(ctx.opts, "--probe is deprecated; use `dnscheck leaktest`");
    announce(ctx, Kind::Leak);
    Ok(active::leaktest(&actx(ctx, view, None)))
}

pub fn run_leak_inline(ctx: &Ctx, view: &DnsView) -> Result<Vec<Finding>> {
    Ok(leak_outcome(ctx, view)?.findings)
}

fn finish<T: Serialize>(
    ctx: &Ctx,
    kind: Kind,
    started_at: String,
    start: Instant,
    mut checks: Vec<crate::report::CheckRun>,
    o: Outcome<T>,
) -> Result<i32> {
    checks.extend(o.checks);
    let mut state = overall_state(&checks);
    if checks
        .iter()
        .any(|c| c.name == kind.name() && c.state == CheckState::Skipped)
    {
        state = OperationState::Unverified;
    }
    let findings = o.findings;
    let attention = needs_attention(&findings)
        || matches!(state, OperationState::Failed | OperationState::Partial);
    let report = Report {
        schema: REPORT_SCHEMA,
        tool: "dnscheck",
        version: env!("CARGO_PKG_VERSION"),
        operation: Operation {
            id: operation_id(),
            kind: kind.name().into(),
            started_at,
            finished_at: now_rfc3339(),
            duration_ms: start.elapsed().as_millis() as u64,
        },
        state,
        checks,
        findings,
        limitations: vec![
            "Active checks observe the path of their own queries at that moment only.".into(),
            "Nothing dnscheck reports means DNS is leak-proof.".into(),
        ],
        errors: vec![],
        dns: &o.result,
    };
    if !ctx.plan_only() {
        if let Some(store) = Store::default_location() {
            let rec = VerificationRecord {
                at: report.operation.finished_at.clone(),
                state: serde_json::to_value(report.state)?
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string(),
                result: serde_json::to_value(&o.result)?,
            };
            if let Err(e) = store.save_verification(kind.name(), rec) {
                warn_msg(ctx.opts, &format!("verification result not saved: {e:#}"));
            }
        }
    }
    if ctx.opts.json {
        print_json(ctx.opts, &report)?;
    } else if !ctx.opts.quiet {
        println!("dnscheck {} — state: {:?}", kind.name(), report.state);
        println!("{}", serde_json::to_string_pretty(&o.result)?);
        for f in &report.findings {
            println!("[{}] ({:?}) {}", f.severity.label(), f.status, f.title);
            for e in &f.evidence {
                println!("    {}: {}", e.source, e.observation);
            }
            if let Some(l) = &f.limitation {
                println!("    limitation: {l}");
            }
        }
    }
    Ok(if attention {
        exit_codes::ATTENTION
    } else {
        exit_codes::SUCCESS
    })
}

pub fn run(ctx: &Ctx, kind: Kind, resolver: Option<&str>) -> Result<i32> {
    let started_at = now_rfc3339();
    let start = Instant::now();
    let snap = snapshot(ctx, false);
    let over = parse_resolver_override(resolver, &snap.view)?;
    announce(ctx, kind);
    let a = actx(ctx, &snap.view, over);
    let checks = vec![snap.check.clone()];
    match kind {
        Kind::Leak => finish(ctx, kind, started_at, start, checks, active::leaktest(&a)),
        Kind::Latency => finish(ctx, kind, started_at, start, checks, active::latency(&a)),
        Kind::Dnssec => finish(
            ctx,
            kind,
            started_at,
            start,
            checks,
            active::dnssec_verify(&a),
        ),
    }
}
