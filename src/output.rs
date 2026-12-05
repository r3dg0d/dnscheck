//! Output helpers: JSON on stdout, human text on stdout, warnings on stderr.

use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub struct OutputOpts {
    pub json: bool,
    pub quiet: bool,
    pub verbose: bool,
}

/// Print a complete JSON document (pretty with -v).
pub fn print_json<T: Serialize>(opts: OutputOpts, value: &T) -> anyhow::Result<()> {
    let s = if opts.verbose {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };
    println!("{s}");
    Ok(())
}

pub fn warn_msg(opts: OutputOpts, msg: &str) {
    if !opts.quiet {
        eprintln!("warning: {msg}");
    }
}
