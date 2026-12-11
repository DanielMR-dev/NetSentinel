# NetSentinel development guide for contributors and agents

NetSentinel is a native Rust desktop application for defensive network inventory, auditing, and monitoring. Iced renders the interface, Tokio runs background work, and SQLite stores scan results on the user's machine. The release targets are native Windows and Linux desktops. Development currently takes place in Ubuntu on WSL2 under Windows 11.

Use this file for project direction, work sequencing, and contributor rules. Consult the [architecture reference](docs/ARCHITECTURE.md) for implementation details and the [development guide](docs/DEVELOPMENT.md) for build commands, platform evidence, and the release checklist.

## Current state

- Guided scan profiles, scan lifecycle controls, device and findings views, local history, analyst triage, baselines, topology, and exports are implemented. The feature status and platform dependencies are recorded in the [architecture reference](docs/ARCHITECTURE.md#capability-status).
- The locked suite passed 233 tests in WSL2 and 231 tests on Windows. Startup opened a graphical window and initialized SQLite in WSLg and on Windows under a standard user account. Native Ubuntu Desktop validation is pending. [Validation matrix](docs/DEVELOPMENT.md#platform-validation)
- Windows runs the essential build without the capture driver. Nexus starts on Unix, where its startup errors are reported separately from desktop initialization. Windows uses its ARP and gateway adapters and supports TCP Connect and basic UDP.
- The package declares Rust `1.88` after checks with Rust `1.88.0` on the Linux and Windows x64 targets. CI is configured to check the minimum and build, test, and package with Rust `1.100.1`. [Toolchain details](docs/DEVELOPMENT.md#toolchain-and-prerequisites)

## Native release roadmap

The 0.2.0 milestone targets Windows 10 22H2 with ESU, Windows 11 25H2 and 26H2, Ubuntu Desktop 24.04 and 26.04, Linux Mint 22.3 Cinnamon, and Debian 13 GNOME. Each target is x86-64. The release requires desktop parity for inventory, audit results, history, baselines, topology, and CSV, JSON, HTML, and PDF exports. Platform-dependent methods remain tied to available permissions and backends. WSL2 remains a development environment.

| Stage | Status | Exit criteria |
| --- | --- | --- |
| 0. Record the baseline | Complete | Retain the 0.1.0 package and platform evidence. |
| 1. Build portable candidates | In validation | Build the Debian package against Ubuntu 24.04 and verify dependency resolution in each Linux base. Check the MSI imports and per-user installation. |
| 2. Validate desktop parity | Pending native acceptance | Complete the standard-user workflow with the signed candidates on every desktop in the matrix. |
| 3. Validate installers and publish | Pending native acceptance | Verify install, upgrade, data retention, uninstall, and signatures. Publish the approved assets by checksum. |
| 4. Extend platform capabilities | Planned | Validate passive capture and permission detection per platform, surface traffic alerts in Iced, and extend Nexus to Windows. |

**Next task.** Run the [native acceptance checklist](docs/DEVELOPMENT.md#native-desktop-acceptance) with signed candidates from the same commit. Start on Ubuntu 24.04 to validate the Linux package floor, then complete the remaining desktops. Record acceptance before [publishing](docs/DEVELOPMENT.md#publish-a-release). Afterward, run the [two-visit inventory pilot](docs/PILOT.md).

### Review gate for each change

Review small changes by concern. Use `Result` and structured logging for fallible operations. Keep blocking OS calls and SQLite work in background tasks, scope locks before awaits, and preserve pure Iced views. Add targeted regression coverage for the behavior changed by each pull request. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked`, `cargo test --workspace --locked`, and `cargo build --bin netsentinel --locked`. Review Clippy's existing diagnostics and fix any introduced by the change.

## Code map

| Area | Where to start |
| --- | --- |
| Desktop entry point and Iced lifecycle | [`src/main.rs`](src/main.rs), [`src/ui/mod.rs`](src/ui/mod.rs), [views](src/ui/views/), [theme](src/ui/theme.rs) |
| Scan orchestration, limits, and events | [Scan commands](src/commands/scan.rs), [pipeline stages](src/commands/scan_pipeline/), [scan plan](src/scan_plan.rs), [shared state](src/state/), [events](src/events.rs) |
| Networking and platform capabilities | [Networking](src/network/), [platform adapters](src/network/platform/), [capabilities command](src/commands/platform.rs) |
| Storage, history, and baselines | [ScanStore](src/scan_store.rs), [history commands](src/commands/history.rs), [history adapter](src/history_adapter.rs), [baselines](src/baseline.rs), [settings](src/settings.rs) |
| Reports and risk scoring | [Export commands](src/commands/export.rs), [reporting](src/reporting/) |
| Nexus and build inputs | [IPC](src/ipc.rs), [protocol submodule](proto/), [build script](build.rs), [nmap parser](tools/nmap_parser/) |

## How to work on NetSentinel

- Load [Backend Standards](.agents/skills/backend-standards/SKILL.md) for Rust engine, storage, networking, or platform work. Keep blocking operations off the UI thread, handle fallible paths with `Result`, scope locks before awaits, and retain bounded pipeline channels and semaphore limits.
- Load [Frontend Standards](.agents/skills/frontend-standards/SKILL.md) for Iced work. Put state transitions and cached calculations in `update`, keep views pure, use `Task` and subscriptions for async work, and reuse the central theme. Tie async history replies to the selection that requested them.
- Use [NetSentinel Pipeline](.agents/skills/netsentinel-pipeline/SKILL.md) for feature or bug work assigned to the Planner → Developer → Reviewer workflow. Use [Antigravity Pipeline](.agents/skills/antigravity-pipeline/SKILL.md) when the task invokes the Antigravity workflow. The planner defines the contracts and acceptance criteria, the developer implements and checks them, and the reviewer audits concurrency, panic paths, Iced, privileges, and layout. Address critical and high findings and repeat review before closing the task.
- Preserve the transaction boundary between stored scan snapshots and UI events. Keep existing databases and legacy history readable. Exercise cancellation, finalization errors, and stale responses when changes touch those paths.
- For a platform claim, record the commit, OS and architecture, toolchain, command or manual scenario, and outcome in the [validation matrix](docs/DEVELOPMENT.md#platform-validation) or link to reproducible evidence there. Update the stage status and next task here when its exit criteria are met. Update the README when user-visible support changes.
