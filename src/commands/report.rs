//! `dnscheck report`: privsec.report/v1 (or the 0.1.x shape with --legacy-json).

use super::{needs_attention, record_history, snapshot, Ctx};
use crate::detect;
use crate::exit_codes;
use crate::output::print_json;
use crate::report::{
    now_rfc3339, operation_id, overall_state, CheckRun, CheckState, ErrorEntry, Operation,
    OperationState, Report, REPORT_SCHEMA,
};
use anyhow::Result;
use std::time::Instant;

pub fn run(ctx: &Ctx, legacy_json: bool) -> Result<i32> {
    let started_at = now_rfc3339();
    let start = Instant::now();
    let snap = snapshot(ctx, true);
    let a_start = Instant::now();
    let mut findings = detect::analyze(&snap.view, ctx.detect_ctx(&snap.insp));
    let mut checks = vec![
        snap.check.clone(),
        CheckRun {
            name: "analyze".into(),
            state: CheckState::Completed,
            duration_ms: a_start.elapsed().as_millis() as u64,
            findings: findings.len(),
            error: None,
        },
    ];
    if ctx.cli.probe {
        let o = super::active::leak_outcome(ctx, &snap.view)?;
        checks.extend(o.checks);
        findings.extend(o.findings);
    }
    record_history(ctx, &snap.view);

    if legacy_json {
        return legacy(ctx, &snap, &findings);
    }

    let mut errors = Vec::new();
    if let Some(e) = &snap.check.error {
        errors.push(ErrorEntry {
            code: "no_sources".into(),
            message: e.clone(),
        });
    }
    let mut state = overall_state(&checks);
    if state == OperationState::Succeeded && snap.view.consistency.state == "inconsistent" {
        state = OperationState::Unverified;
    }
    let mut dns = snap.view;
    dns.redact(ctx.cli.show_addresses);
    let attention = needs_attention(&findings) || state != OperationState::Succeeded;
    let report = Report {
        schema: REPORT_SCHEMA,
        tool: "dnscheck",
        version: env!("CARGO_PKG_VERSION"),
        operation: Operation {
            id: operation_id(),
            kind: "report".into(),
            started_at,
            finished_at: now_rfc3339(),
            duration_ms: start.elapsed().as_millis() as u64,
        },
        state,
        checks,
        findings,
        limitations: detect::LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        errors,
        dns,
    };
    if ctx.opts.json {
        print_json(ctx.opts, &report)?;
    } else if !ctx.opts.quiet {
        println!(
            "dnscheck report v{} — state: {:?}",
            report.version, report.state
        );
        println!();
        for f in &report.findings {
            println!(
                "[{}] ({:?}, {:?} confidence) {}",
                f.severity.label(),
                f.status,
                f.confidence,
                f.title
            );
            for e in &f.evidence {
                println!("    {}: {}", e.source, e.observation);
            }
            if let Some(l) = &f.limitation {
                println!("    limitation: {l}");
            }
            for h in &f.remediation_hints {
                println!("    hint: {h}");
            }
        }
        println!();
        println!("Limitations:");
        for l in &report.limitations {
            println!("  - {l}");
        }
    }
    Ok(if attention {
        exit_codes::ATTENTION
    } else {
        exit_codes::SUCCESS
    })
}

/// The 0.1.x shape (tool/version/generated_at/inspection/detection/honesty),
/// kept for consumers pinned to it. Exit status stays 0 as in 0.1.x.
fn legacy(ctx: &Ctx, snap: &super::Snapshot, findings: &[crate::report::Finding]) -> Result<i32> {
    let show = ctx.show();
    let mut seen: Vec<String> = Vec::new();
    let mut view = snap.view.clone();
    for s in view.servers_mut() {
        if !seen.contains(&s.address) {
            seen.push(s.address.clone());
        }
    }
    let resolver_summary: Vec<_> = seen
        .iter()
        .map(|a| {
            let c = detect::classifiers::classify_resolver(a);
            serde_json::json!({"address": show(a), "class": c.as_str(), "notes": c.notes()})
        })
        .collect();
    let doc = serde_json::json!({
        "tool": "dnscheck",
        "version": env!("CARGO_PKG_VERSION"),
        "generated_at": now_rfc3339(),
        "legacy_format": "0.1",
        "detection": {
            "findings": detect::legacy_findings(findings),
            "resolver_summary": resolver_summary,
            "can_detect": ["Configured resolvers per link (resolvectl, NetworkManager, resolv.conf)", "Routing domains and DNS default routes", "Configured DoT/DNSSEC modes and resolved's DNSSEC counters"],
            "cannot_detect": detect::LIMITATIONS,
        },
        "honesty": {
            "default_mode": "local configuration inspection only",
            "probe_enabled": ctx.cli.probe,
            "disclaimer": "Passive findings are heuristics. They cannot prove a leak without observing actual query egress.",
        },
    });
    print_json(ctx.opts, &doc)?;
    Ok(exit_codes::SUCCESS)
}
