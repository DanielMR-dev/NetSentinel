# NetSentinel

NetSentinel is a Rust and Iced desktop application for network inventory and security auditing. It helps analysts discover devices, review findings, compare network baselines, and keep a local history of their work.

- Discover hosts and services with guided scan profiles and live progress.
- Review device details, findings, and topology. Save host notes and triage decisions.
- Reopen scan history, compare baselines, and export results to CSV, JSON, HTML, or PDF.

NetSentinel 0.2.0 targets Windows 10 22H2 with ESU, Windows 11 25H2 and 26H2, Ubuntu Desktop 24.04 and 26.04, Linux Mint 22.3 Cinnamon, and Debian 13 GNOME, all on x86-64. Check the [validation matrix](docs/DEVELOPMENT.md#platform-validation) for acceptance status. The planned GitHub release includes a per-user Windows MSI and a Debian package.

## Get started

See the [development guide](docs/DEVELOPMENT.md#build-from-source) for source builds and platform requirements. See [AGENTS.md](AGENTS.md) for the current milestone and development workflow.

## License

[MIT](LICENSE)
