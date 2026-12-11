# NetSentinel development

NetSentinel is developed in Ubuntu on WSL2 under Windows 11. Use that environment for day-to-day Rust work and the native desktop targets for release validation.

## Build from source

### Toolchain and prerequisites

- Use stable Rust and Cargo. The recorded WSL2 build used Rust and Cargo `1.100.1`. The package declares `rust-version = "1.77.2"`, while the locked Linux x86-64 graph includes dependencies such as `time 0.3.47` that declare Rust `1.88.0`. Stage 1 will align the package declaration with verified support.
- On Ubuntu and WSL2, start with Git, a native compiler, `pkg-config`, and OpenSSL headers. Install the baseline dependencies with `sudo apt install git build-essential pkg-config libssl-dev`. Record any additional desktop dependencies found when building and running on a clean Ubuntu Desktop system.
- On native Windows, use the Rust MSVC x64 toolchain with the MSVC build tools and Windows SDK. The current application has an unconditional Unix-only IPC module, so a Windows source build remains pending. The locked `pnet` dependency also documents a Windows packet import library. Check linkage and startup on Windows and record any required build or runtime dependency separately from optional capture support.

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

The baseline is the source at commit `27a4117`, verified on 2026-12-11. Build and test entries report actual runs. Desktop launch and package entries require separate evidence.

| Environment | Build | Automated tests | Desktop launch | Install and upgrade |
| --- | --- | --- | --- | --- |
| Ubuntu 26.04.1 on WSL2 x86-64, Rust and Cargo 1.100.1 | Debug binary passed with `cargo build --bin netsentinel --locked --offline` | `cargo test --workspace --locked --offline` passed 229 tests. One doctest was skipped. | Pending | Development environment |
| Ubuntu Desktop 26.04 x64 | Pending on a native desktop | Pending on a native runner | Pending | `.deb` planned |
| Windows 11 x64 | Pending. Unix-only Nexus IPC is a known source-level blocker. | Pending on a native runner | Pending | MSI planned |

Linux CI and WSL2 results provide compiler and test coverage. Record graphical, network-adapter, and packaging checks from the target native desktop. Attach links to CI runs or manual test notes with the commit, OS version, architecture, Rust version, executed checks, and outcome.

## Native desktop acceptance

Use Windows 11 x64 and Ubuntu Desktop 26.04 x64. Use a standard user account for runtime checks and a controlled network with known endpoints for inventory.

1. **Build and launch.** Initialize the submodule and run the locked build and workspace tests on each target. Launch the binary and verify that the Dashboard and Scan pages load. Confirm that Windows starts with Nexus disabled and Linux still starts the existing Nexus listener after the portability change.
2. **Complete the inventory workflow.** Select the network and run an inventory using TCP Connect. Confirm the expected device appears in Scan. Export CSV and JSON from the Scan page using the native save dialog and verify the files contain the expected device. Restart the app and reopen the session in History. Confirm the app stores data in the user's configuration directory and opens a copy of an existing `scan_results.db` with its sessions intact.
3. **Check distribution.** On clean desktop installations, install the MSI or `.deb`, launch from the desktop as a standard user, and repeat the essential workflow. Upgrade from an earlier test package with saved data and confirm history survives. Verify that the package can be uninstalled. Record the artifact and the outcome per platform.

See the [roadmap](../AGENTS.md#native-release-roadmap) for stage status and the [persistence reference](ARCHITECTURE.md#persistence-and-compatibility) for the paths and formats to check.
