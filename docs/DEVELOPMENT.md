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
| Ubuntu Desktop 26.04 x64 | Native build runner configured | Native runner execution pending | Pending | Clean desktop install and upgrade pending |
| Windows 11 x64, build 26300 | MSVC cross-build passed. Release binary has no packet driver or Visual C++ redistributable DLL imports. | 231 tests passed on Windows | Installed app opened as a standard user and initialized SQLite | Per-user MSI installation, upgrade, uninstall, and SQLite file retention passed on the Windows host |

The [desktop workflow](../.github/workflows/desktop.yml) configures Linux and Windows build runners and uploads versioned packages with checksums as workflow artifacts. Record graphical, network-adapter, and packaging checks from the target native desktop. Attach links to CI runs or manual test notes with the commit, OS version, architecture, Rust version, executed checks, and outcome.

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
2. **Complete the inventory workflow.** Select the network and run an inventory using TCP Connect. Confirm the expected device appears in Scan. Export CSV and JSON from the Scan page using the native save dialog and verify the files contain the expected device. Restart the app and reopen the session in History. Confirm the app stores data in the user's configuration directory and opens a copy of an existing `scan_results.db` with its sessions intact.
3. **Check distribution.** On clean desktop installations, install the MSI or `.deb`, launch from the desktop as a standard user, and repeat the essential workflow. Upgrade from an earlier test package with saved data and confirm history survives. Verify that the package can be uninstalled. Record the artifact and the outcome per platform.

See the [roadmap](../AGENTS.md#native-release-roadmap) for stage status and the [persistence reference](ARCHITECTURE.md#persistence-and-compatibility) for the paths and formats to check.
