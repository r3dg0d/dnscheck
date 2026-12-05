use super::Ctx;
use crate::inspect::mullvad;
use crate::output::print_json;
use anyhow::Result;

pub fn run(ctx: &Ctx) -> Result<i32> {
    let mv = mullvad::query(ctx.cfg.timeouts.command());
    if ctx.opts.json {
        print_json(ctx.opts, &mv)?;
    } else if !ctx.opts.quiet {
        println!("mullvad CLI present: {}", mv.cli_present);
        println!("state: {}", mv.state.as_deref().unwrap_or("unknown"));
        if !mv.dns_servers.is_empty() {
            println!("custom dns servers: {}", mv.dns_servers.join(", "));
        }
        for n in &mv.notes {
            println!("  note: {n}");
        }
        if let Some(e) = &mv.source.error {
            println!("  error: {e}");
        }
    }
    Ok(0)
}
