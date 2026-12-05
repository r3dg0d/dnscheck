//! `dnscheck changes`: compare the live configuration with the last recorded
//! snapshot and list recent recorded transitions. Exit 3 when a change since
//! the last snapshot looks unexpected.

use super::{recent_transitions, record_history, snapshot, Ctx, Transition};
use crate::exit_codes;
use crate::output::print_json;
use crate::state::{self, Change, Summary};
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
struct ChangesDoc {
    schema_version: u32,
    /// When the snapshot we compared against was recorded (None = no history yet).
    compared_to: Option<String>,
    changes_since_last: Vec<Change>,
    unexpected: bool,
    /// Whether this run's snapshot was written to history.
    recorded: bool,
    consistency: String,
    recent: Vec<Transition>,
    addresses_redacted: bool,
}

pub fn run(ctx: &Ctx, limit: usize) -> Result<i32> {
    let snap = snapshot(ctx, false);
    let cur = Summary::from_view(&snap.view);
    let (prev, recorded) = record_history(ctx, &snap.view);
    let show = ctx.show();
    let changes = prev
        .as_ref()
        .map(|p| state::diff(&p.summary, &cur, &ctx.cfg.expected_resolvers, &show))
        .unwrap_or_default();
    let unexpected = changes.iter().any(|c| c.unexpected);
    let (recent, _) = recent_transitions(ctx, limit);
    let doc = ChangesDoc {
        schema_version: 1,
        compared_to: prev.map(|p| p.recorded_at),
        changes_since_last: changes,
        unexpected,
        recorded,
        consistency: snap.view.consistency.state.clone(),
        recent,
        addresses_redacted: !ctx.cli.show_addresses,
    };
    if ctx.opts.json {
        print_json(ctx.opts, &doc)?;
    } else if !ctx.opts.quiet {
        match &doc.compared_to {
            None => println!(
                "No earlier snapshot recorded; {}.",
                if doc.recorded {
                    "recorded the current configuration as the baseline"
                } else {
                    "nothing recorded (history disabled or --dry-run)"
                }
            ),
            Some(at) if doc.changes_since_last.is_empty() => {
                println!("No resolver configuration changes since {at}.")
            }
            Some(at) => {
                println!("Changes since {at}:");
                for c in &doc.changes_since_last {
                    print_change(c);
                }
            }
        }
        if !doc.recent.is_empty() {
            println!();
            println!("Recent recorded changes:");
            for t in &doc.recent {
                println!("  {}", t.at);
                for c in &t.changes {
                    print_change(c);
                }
            }
        }
    }
    Ok(if unexpected {
        exit_codes::ATTENTION
    } else {
        exit_codes::SUCCESS
    })
}

fn print_change(c: &Change) {
    println!(
        "    {}{} {}: {}{}",
        if c.unexpected { "! " } else { "  " },
        c.kind,
        c.ifname.as_deref().unwrap_or(""),
        c.detail,
        c.reason
            .as_ref()
            .map_or(String::new(), |r| format!(" — {r}"))
    );
}
