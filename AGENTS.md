# NetSentinel development guide for contributors and agents

NetSentinel is a native Rust desktop application for defensive network inventory, auditing, and monitoring. Iced renders the interface, Tokio runs background work, and SQLite stores scan results on the user's machine. The release targets are native Windows and Linux desktops. Development currently takes place in Ubuntu on WSL2 under Windows 11.

Use this file for project direction, work sequencing, and contributor rules. Consult the [architecture reference](docs/ARCHITECTURE.md) for implementation details and the [development guide](docs/DEVELOPMENT.md) for build commands, platform evidence, and the release checklist.

## Current state

- Guided scan profiles, scan lifecycle controls, device and findings views, local history, analyst triage, baselines, topology, and exports are implemented. The feature status and platform dependencies are recorded in the [architecture reference](docs/ARCHITECTURE.md#capability-status).
- The debug binary and locked workspace tests passed in WSL2 x86-64 at baseline commit `27a4117` with Rust `1.100.1`. The test run passed 229 tests and skipped one doctest. Native desktop launch and installation are pending on both platforms. [Validation matrix](docs/DEVELOPMENT.md#platform-validation)
- Windows has ARP and gateway adapters. The unconditional Unix socket server in `src/ipc.rs` is a confirmed source-level portability blocker. `src/lib.rs` exports the module and `src/ui/mod.rs` starts it on application initialization. Native Windows compilation may expose additional blockers.
- `Cargo.toml` declares Rust `1.77.2`. Dependencies in the locked Linux x86-64 graph declare a minimum of Rust `1.88.0`. Use stable Rust for development and align the declared minimum with a verified toolchain during Stage 1. [Toolchain details](docs/DEVELOPMENT.md#toolchain-and-prerequisites)

## Native release roadmap

The first release must install and run as a standard user on Windows 11 x64 and Ubuntu Desktop 26.04 x64. Its required workflow is network inventory, persistent history, and CSV and JSON exports. Windows uses an MSI and Ubuntu uses a `.deb` for this release. WSL2 is a development environment with its own validation record. The existing macOS adapters are outside the release matrix.

| Stage | Status | Work and exit criteria |
| --- | --- | --- |
| 0. Record the baseline | Complete | Record the WSL2 build and test results, toolchain, existing platform adapters, and known portability blocker. |
| 1. Build and launch on native desktops | Next | Isolate the Unix Nexus transport and its UI startup task. Preserve the Unix socket on Linux and let the Windows app launch with Nexus disabled. Resolve additional compilation or linkage blockers and verify the app opens as a standard user on both target desktops. |
| 2. Validate the essential workflow | Planned | On both desktops, confirm network selection, TCP Connect inventory in an authorized test network, history reopening after restart, and CSV and JSON export. Exercise the native save dialog, per-user data paths, and an existing SQLite scan database. |
| 3. Package and release | Planned | Run locked build and test jobs on native Windows and Linux runners. Produce an MSI and a `.deb`. On clean target desktops, verify installation, standard-user launch, upgrade with data retention, and uninstallation. Attach evidence for both artifacts before marking the release ready. |
| 4. Extend platform capabilities | Planned | Validate passive capture and permission detection per platform, surface traffic alerts in Iced, and extend Nexus to Windows. Track each capability separately and publish its support status after platform testing. |

**Next task.** Start Stage 1 with `src/ipc.rs`, the module declaration in `src/lib.rs`, and the startup task in `src/ui/mod.rs`. Keep the existing Linux Nexus contract and allow Windows startup without the Unix listener. Use the locked build and test commands on both targets. Record additional blockers separately from the known IPC dependency. [Development guide](docs/DEVELOPMENT.md#native-desktop-acceptance)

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
