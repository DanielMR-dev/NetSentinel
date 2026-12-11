# NetSentinel development guide for contributors and agents

NetSentinel is a native Rust desktop application for defensive network inventory, auditing, and monitoring. Iced renders the interface, Tokio runs background work, and SQLite stores scan results on the user's machine. The release targets are native Windows and Linux desktops. Development currently takes place in Ubuntu on WSL2 under Windows 11.

Use this file for project direction, work sequencing, and contributor rules. Consult the [architecture reference](docs/ARCHITECTURE.md) for implementation details and the [development guide](docs/DEVELOPMENT.md) for build commands, platform evidence, and the release checklist.

## Current state

- Guided scan profiles, scan lifecycle controls, device and findings views, local history, analyst triage, baselines, topology, and exports are implemented. The feature status and platform dependencies are recorded in the [architecture reference](docs/ARCHITECTURE.md#capability-status).
- The locked suite passed 233 tests in WSL2 and 231 tests on Windows. Startup opened a graphical window and initialized SQLite in WSLg and on Windows under a standard user account. Native Ubuntu Desktop validation is pending. [Validation matrix](docs/DEVELOPMENT.md#platform-validation)
- Windows runs the essential build without the capture driver. Nexus starts on Unix, where its startup errors are reported separately from desktop initialization. Windows uses its ARP and gateway adapters and supports TCP Connect and basic UDP.
- The package declares Rust `1.88` after checks with Rust `1.88.0` on the Linux and Windows x64 targets. CI is configured to check the minimum and build, test, and package with Rust `1.100.1`. [Toolchain details](docs/DEVELOPMENT.md#toolchain-and-prerequisites)

## Native release roadmap

The first release must install and run as a standard user on Windows 11 x64 and Ubuntu Desktop 26.04 x64. Its required workflow is network inventory, persistent history, and CSV and JSON exports. Windows uses an MSI and Ubuntu uses a `.deb` for this release. WSL2 is a development environment with its own validation record. The existing macOS adapters are outside the release matrix.

| Stage | Status | Work and exit criteria |
| --- | --- | --- |
| 0. Record the baseline | Complete | Record the WSL2 build and test results, toolchain, existing platform adapters, and known portability blocker. |
| 1. Build and launch on native desktops | In validation | The Unix Nexus boundary and Windows driver-free build are implemented. Windows and WSLg startup passed. Verify standard-user startup on native Ubuntu Desktop and record the CI run. |
| 2. Validate the essential workflow | In validation | Loopback inventory, SQLite reopen, cancellation, and export file checks pass in automated tests. Check the end-to-end GUI flow, including network selection and native save dialogs, on both desktops. |
| 3. Package and release | In validation | The MSI passed install, upgrade, launch, and uninstall checks on the Windows host with SQLite retention. The Debian package passed an isolated package lifecycle check. Close clean-desktop acceptance and record the CI artifacts before publishing. |
| 4. Extend platform capabilities | Planned | Validate passive capture and permission detection per platform, surface traffic alerts in Iced, and extend Nexus to Windows. Track each capability separately and publish its support status after platform testing. |

**Next task.** Complete the [native desktop acceptance checklist](docs/DEVELOPMENT.md#native-desktop-acceptance), starting with Ubuntu Desktop 26.04. Record the end-to-end GUI results and the CI artifacts before marking a release ready. Then run the [two-visit inventory pilot](docs/PILOT.md) with a small business and use its results to choose the next product change.

## Development plan for the first release

### 1. Port startup and establish continuous integration

1. **Isolate Nexus.** Gate the existing IPC module and the Iced channel, startup task, and subscription behind the same Unix target condition. Keep the Linux socket path and protobuf contract. Forward listener errors through the existing Iced result message and let Dashboard initialization finish. Keep the scan event subscription independent of Nexus. Check Linux event delivery with a temporary socket and verify that a listener error leaves the desktop usable. [IPC implementation](src/ipc.rs)
2. **Isolate capture dependencies.** Build the Windows x64 MSVC binary and check which modules bring in the `pnet` datalink library, whose Windows backend links against `Packet`. Use target-specific Cargo dependencies and conditional compilation at the network module boundary to exclude that backend from the essential Windows build. Mark driver-dependent paths unavailable and skip the capture thread on that build. Reuse the current platform network information and TCP Connect paths. Verify the executable starts on Windows 11 x64 with a standard account and without a packet capture driver. Preserve the Linux implementation. [pnet Windows requirements](https://docs.rs/crate/pnet_datalink/0.35.0/source/README.md), [Cargo target dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#platform-specific-dependencies)
3. **Add build and test jobs early.** Initialize the pinned `proto` submodule and run formatting, Clippy, locked workspace tests, and a locked binary build in GitHub Actions. Use `ubuntu-26.04` and `windows-2025` x64 for compilation and automated tests. Use Windows 11 and Ubuntu Desktop 26.04 for graphical and runtime acceptance. Verify the lowest intended Rust toolchain on both build targets before aligning `rust-version` and document the tested minimum. [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

### 2. Verify the inventory, history, and export workflow

- Test on a small authorized network with a known endpoint. Confirm the Dashboard shows usable network information, the user can enter the intended CIDR, and a TCP Connect inventory displays the expected device. Confirm that a cancelled scan settles before a new one starts and keeps results already committed. Keep networking, SQLite, and file dialogs outside Iced's render path and retain the existing timeouts, resource limits, and cancellation signals.
- Reopen the same session after restart. Use a copy of an existing scan database to verify that schema initialization preserves history and triage data. Test reopening with a selection change while results are loading. Keep asynchronous replies tied to their request and deliver result events only after the corresponding SQLite transaction commits.
- Export CSV and JSON from Scan through the native save dialog. Verify the saved files contain the expected device, and check cancellation and an unwritable destination. Report failures with actionable context while keeping the current results visible.

### 3. Build and validate the release packages

- Generate the Windows MSI with WiX and the Ubuntu `.deb` with the Debian packaging tools. Build from the same release commit with `Cargo.lock`, keep package identity stable across upgrades, and include a desktop launcher. Publish versioned artifacts with SHA-256 checksums after both platforms pass acceptance. [WiX command reference](https://docs.firegiant.com/wix/tools/wixexe/)
- On clean machines or VMs, install each package, launch it as a standard user, and repeat the essential workflow. Upgrade from an earlier test package containing saved sessions and confirm data survives. Verify uninstallation removes the application and leaves user-owned scan data available.
- Record the exact commit, toolchain, platform, package version, and outcomes. Keep a failed platform open in the matrix until its acceptance checks pass. After the first release, validate passive capture and Nexus on Windows as separate work items. [Validation matrix](docs/DEVELOPMENT.md#platform-validation)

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
