//! dnscheck — DNS privacy analyzer

mod active;
mod cli;
mod commands;
mod config;
mod detect;
mod dns;
mod exit_codes;
mod inspect;
mod output;
mod proc;
mod report;
mod state;
mod view;

use clap::{CommandFactory, Parser};
use cli::{Cli, Commands};
use tracing_subscriber::EnvFilter;

/// An error that maps to exit code 2 (usage).
#[derive(Debug)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn main() {
    let cli = Cli::parse();
    let code = match real_main(&cli) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.downcast_ref::<UsageError>().is_some() {
                exit_codes::USAGE_ERROR
            } else {
                exit_codes::GENERAL_ERROR
            };
            if cli.json {
                // Never partial JSON: a complete error document.
                println!(
                    "{}",
                    serde_json::json!({"schema_version": 1, "tool": "dnscheck", "error": format!("{e:#}"), "exit_code": code})
                );
            }
            eprintln!("error: {e:#}");
            code
        }
    };
    std::process::exit(code);
}

fn real_main(cli: &Cli) -> anyhow::Result<i32> {
    let filter = match (cli.quiet, cli.verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, _) => "debug",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    ctrlc::set_handler(|| {
        eprintln!("\ninterrupted");
        std::process::exit(exit_codes::INTERRUPTED);
    })?;

    if let Commands::Completions { shell } = &cli.command {
        let mut cmd = Cli::command();
        let name = cmd.get_name().to_string();
        clap_complete::generate(
            clap_complete::Shell::from(*shell),
            &mut cmd,
            name,
            &mut std::io::stdout(),
        );
        return Ok(exit_codes::SUCCESS);
    }

    let (cfg, cfg_path) =
        config::Config::load(cli.config.as_deref()).map_err(|e| UsageError(format!("{e:#}")))?;
    if let Some(p) = cfg_path {
        tracing::info!(path = %p.display(), "loaded config");
    }
    let ctx = commands::Ctx {
        cli,
        cfg: &cfg,
        opts: commands::opts_from(cli),
    };

    use commands::active::Kind;
    match &cli.command {
        Commands::Status => commands::status::run(&ctx),
        Commands::Interfaces => commands::interfaces::run(&ctx),
        Commands::Mullvad => commands::mullvad::run(&ctx),
        Commands::Report { legacy_json } => commands::report::run(&ctx, *legacy_json),
        Commands::Route { domains } => commands::route::run(&ctx, domains),
        Commands::Changes { limit } => commands::changes::run(&ctx, *limit),
        Commands::Leaktest { resolver } => {
            commands::active::run(&ctx, Kind::Leak, resolver.as_deref())
        }
        Commands::Latency { resolver } => {
            commands::active::run(&ctx, Kind::Latency, resolver.as_deref())
        }
        Commands::DnssecVerify { resolver } => {
            commands::active::run(&ctx, Kind::Dnssec, resolver.as_deref())
        }
        Commands::Completions { .. } => unreachable!("handled above"),
    }
}
