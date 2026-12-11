# NetSentinel development

NetSentinel is developed in Ubuntu on WSL2 under Windows 11. Use that environment for day-to-day Rust work and the native desktop targets for release validation.

## Build from source

### Toolchain and prerequisites

- Rust `1.88` is the declared minimum. Rust `1.88.0` passed compile checks for Linux and Windows x64. The regular build and test jobs use Rust `1.100.1`.
- On Ubuntu and WSL2, start with Git, a native compiler, `pkg-config`, and OpenSSL headers. Install the baseline dependencies with `sudo apt install git build-essential pkg-config libssl-dev`. Record any additional desktop dependencies found when building and running on a clean Ubuntu Desktop system.
- On native Windows, use the Rust MSVC x64 toolchain with the MSVC build tools and Windows SDK. The essential Windows target uses the static C runtime and omits the optional packet capture backend and Nexus listener. Reverse DNS enrichment currently uses a Unix backend.

### Checkout and run

Run the following from a terminal with Git and Cargo. On an existing clone, start with the submodule command.

```sh
git clone --recurse-submodules https://github.com/DanielMR-dev/NetSentinel.git
cd NetSentinel
git submodule update --init --recursive
cargo build --bin netsentinel --locked
cargo test --workspace --locked
cargo run --bin netsentinel --locked
```

`proto/` is required. `build.rs` compiles the Nexus protobuf definitions using vendored `protoc` and serializes the bundled service fingerprint data. The workspace contains the app and the `tools/nmap_parser` library.

Launch the UI from a graphical session. On WSL2, launching the app requires a working graphical environment such as WSLg. For a release binary, use `cargo build --bin netsentinel --release --locked`. Run the normal app as the current user. The existing `dev-elevated.sh` helper is for Linux development sessions that explicitly exercise privileged features.

## Platform validation

The original WSL2 baseline was commit `27a4117`. The portability implementation was checked on 2026-12-11 using Rust `1.100.1` for binaries and tests. Build, desktop launch, and package lifecycle checks record separate evidence.

| Environment | Build | Automated tests | Desktop launch | Install and upgrade |
| --- | --- | --- | --- | --- |
| Ubuntu 26.04.1 on WSL2 x86-64 | Locked release binary passed | 233 passed, one doctest skipped | WSLg window opened and initialized SQLite | `.deb` checksum, isolated install, upgrade, purge, and user data retention passed |
| Ubuntu Desktop 26.04 x64 | Ubuntu 26.04 CI build passed | 233 tests passed on Ubuntu 26.04 CI | Native desktop acceptance pending | Clean desktop install and upgrade pending |
| Windows 11 x64, build 26300 | MSVC cross-build and Windows CI build passed. Release binary has no packet driver or Visual C++ redistributable DLL imports. | 231 tests passed on the Windows host and Windows CI | Installed app opened as a standard user and initialized SQLite | Per-user MSI installation, upgrade, uninstall, and SQLite file retention passed on the Windows host |

The [desktop workflow](../.github/workflows/desktop.yml) configures Linux and Windows build runners and uploads versioned packages with checksums as workflow artifacts. Record graphical, network-adapter, and packaging checks from the target native desktop. Attach links to CI runs or manual test notes with the commit, OS version, architecture, Rust version, executed checks, and outcome.

Acceptance preparation for `42c68db1a3f3f6f8e1ff9e4a9f5e01ae9399c702` used Rust `1.100.1` on Ubuntu 26.04.1 x64 in WSL2. The formatting check, Clippy with existing warnings, locked workspace tests (233 passed, one doctest skipped), and locked binary build passed. The test suite covers loopback inventory with a known open port, reopening committed data, and writing CSV and JSON files.

SHA-256 verification passed for both local 0.1.0 packages. The executable extracted from the Debian package ran in WSLg and passed SQLite `quick_check` with temporary application data. The executable extracted from the MSI opened a NetSentinel window on Windows 11 x64 build 26300 under a standard account with an existing database. The inventory, history, and save-dialog workflow still needs an end-to-end check on both native desktops.

Both platforms passed [Desktop builds #1](https://github.com/DanielMR-dev/NetSentinel/actions/runs/48801401953). The run uploaded the versioned packages and their checksum files. [Linux x64 artifact](https://github.com/DanielMR-dev/NetSentinel/actions/runs/48801401953/artifacts/16529404861) · [Windows x64 artifact](https://github.com/DanielMR-dev/NetSentinel/actions/runs/48801401953/artifacts/16534875771)

## Build installers

From the repository root on Ubuntu, install `dpkg-dev` and build the release binary before generating the `.deb`.

```sh
cargo build --bin netsentinel --release --locked
packaging/linux/build-deb.sh
```

On Windows with the .NET 8 SDK and PowerShell, build the release binary with the MSVC x64 toolchain. The packaging script installs the pinned WiX version under `target/packaging-tools`. The MSI installs per user and adds a Start menu shortcut.

```powershell
cargo build --bin netsentinel --release --locked
./packaging/windows/build-msi.ps1
```

Both scripts write versioned packages and SHA-256 files to `dist/` by default.

## Native desktop acceptance

Use Windows 11 x64 and Ubuntu Desktop 26.04 x64. Use a standard user account for runtime checks and a controlled network with known endpoints for inventory.

1. **Build and launch.** Initialize the submodule and run the locked build and workspace tests on each target. Launch the binary and verify that the Dashboard and Scan pages load. Confirm that Windows starts with Nexus disabled and Linux still starts the existing Nexus listener after the portability change.
2. **Complete the inventory workflow.** On the Scan page, enter the approved CIDR and ports, select `Connect` and `Port scan only`, and run the inventory. Confirm the expected device and its known open port appear in Scan. Use `Export CSV` and `Export JSON` through the native save dialogs and check that both files contain the expected IP and port. Cancel one export and try an unwritable destination. Confirm the results remain visible and the dialog or app identifies the save problem. Restart the app and reopen the same session in History. Confirm the app stores data in the user's configuration directory and opens a copy of an existing `scan_results.db` with its sessions intact.
3. **Check distribution.** On clean desktop installations, verify the package checksum, install the MSI or `.deb`, launch from the desktop as a standard user, and repeat the essential workflow. Upgrade from an earlier test package with saved data and reopen a session created before the upgrade. Uninstall and confirm the application is removed and the user's scan database remains.

For each desktop, record the commit, exact OS version and architecture, Rust version, CI artifact and SHA-256, and the outcome of each checklist step. Use a known endpoint on a controlled network and keep any exported test evidence with the acceptance notes. Mark checks that have yet to run as pending in the validation matrix.

See the [roadmap](../AGENTS.md#native-release-roadmap) for stage status, the [persistence reference](ARCHITECTURE.md#persistence-and-compatibility) for the paths and formats to check, and the [inventory pilot](PILOT.md) for the customer workflow after acceptance.
