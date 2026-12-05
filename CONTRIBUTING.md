# Contributing

Thanks for helping improve dnscheck.

## Development

```bash
cargo build
cargo test
cargo run -- status
cargo run -- report --json
```

## Guidelines

- Prefer honest limitations over overstated claims
- Add unit tests for parsers and classifiers; CLI tests must use the fake
  `resolvectl`/`nmcli`/`ip` scripts in `tests/cli_smoke.rs`, never the live system
- Every systemd CLI call must pass `--no-ask-password` (enforced in `src/proc.rs`)
- Keep clap help text accurate
- Run `cargo fmt` and `cargo clippy` before sending a PR
- MIT license for all contributions

## Code of conduct

Be respectful. No harassment or malicious patches.
