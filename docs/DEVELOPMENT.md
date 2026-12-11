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

The following rows are required for 0.2.0. Each row refers to a clean x86-64 desktop and the signed installer from the release candidate. Keep historical and candidate results separate.

| Target ID | Required desktop | Candidate status |
| --- | --- | --- |
| `windows-10-22h2-esu` | Windows 10 Pro 22H2 with current ESU updates | Pending |
| `windows-11-25h2` | Windows 11 Pro 25H2 | Pending |
| `windows-11-26h2` | Windows 11 Pro 26H2 | Pending |
| `ubuntu-24.04-gnome` | Ubuntu Desktop 24.04 LTS with GNOME | Pending |
| `ubuntu-26.04-gnome` | Ubuntu Desktop 26.04 LTS with GNOME | Pending |
| `mint-22.3-cinnamon` | Linux Mint 22.3 Cinnamon | Pending |
| `debian-13-gnome` | Debian 13 with GNOME | Pending |

### 0.2.0 development checks

On 2026-12-11, commit `2aef66adb24baf3503471c8c0833e5d5a22cf674` with protocol revision `ad79970a859ef95a6c4f3b99a0ae99eb84c90b2b` passed the following on Ubuntu 26.04.1 x86-64 in WSL2.

- Rust 1.100.1 passed formatting, locked workspace tests (244 passed, one doctest skipped), Clippy with existing warnings, and the locked development binary build. Rust 1.88.0 passed the locked all-targets workspace check for Linux.
- The WSLg development smoke run stayed active for 12 seconds and initialized an isolated SQLite database that passed `PRAGMA quick_check`. Mesa emitted warnings during startup.
- The package guard produced a checksummed amd64 Debian package from a small compatible test binary and rejected the application binary linked against glibc 2.43. The application package built on Ubuntu 24.04 still needs CI and native installation evidence.
- The Windows save dialog implementation passed a focused Rust type check for the MSVC x64 target. The full Windows build, runtime dialog and installer results still need a Windows build environment and the required native desktops.

The acceptance manifest verifier rejected missing matrix evidence and modified packages. Detached signature verification accepted a package signed with a temporary key and rejected the package after modification. Production signing and GitHub release promotion are pending.

### 0.1.0 evidence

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

Use the versioned artifacts from Desktop builds when preparing a candidate. Linux distribution binaries are built in the pinned Ubuntu 24.04 amd64 environment defined by the workflow. For a local Linux package, run the release build and packaging script in the same Ubuntu 24.04 environment, with the Rust toolchain, OpenSSL headers, compiler, and `dpkg-dev` installed.

```sh
cargo build --bin netsentinel --release --locked
packaging/linux/build-deb.sh
```

On Windows, build with MSVC x64 and the .NET 8 SDK. The packaging script uses pinned WiX under `target/packaging-tools`. The MSI installs per user and creates a Start menu shortcut.

```powershell
cargo build --bin netsentinel --release --locked
./packaging/windows/build-msi.ps1
```

Both commands produce versioned packages and checksum sidecars under `dist/` by default. Use unsigned packages for development builds. Build the signed candidate before starting native acceptance.

## Native desktop acceptance

Prepare a clean snapshot for each required desktop and a second snapshot with 0.1.0 and sample data. Include a completed session, a cancelled session with committed results, a device note and known-device marker, a triaged finding, a saved baseline, a settings profile, and a legacy JSON history entry. Restore the snapshot for clean reruns. If the original 0.1.0 Debian package cannot install on the target, rebuild 0.1.0 in the Ubuntu 24.04 environment for the upgrade exercise and record its provenance separately. Also open a copy of data saved by the original 0.1.0 build.

Use an isolated test network with a known device, an open TCP port, a closed TCP port, and controlled HTTP and HTTPS services. Record the expected devices, service metadata and change in port exposure. Keep test endpoints and notes synthetic in evidence shared with the release.

1. **Verify and install.** Confirm the candidate SHA-256 and signature. Verify Authenticode on both the MSI and the installed `netsentinel.exe` on Windows, with `signtool verify /pa /tw /v` and the expected publisher. Install the MSI per user. On Linux, install using `sudo apt install ./netsentinel_<version>_amd64.deb`, then run as the regular desktop user. Launch from the system menu and confirm both Dashboard and Scan load.
2. **Check the desktop and network.** Record session type, graphics adapter and renderer. Test a machine with hardware acceleration per OS family and a Linux VM with software rendering. Exercise default routes with Ethernet, Wi-Fi, and multiple adapters, an empty ARP cache, and an unavailable gateway. Verify that a manually entered CIDR remains editable and survives asynchronous dashboard refreshes. Check focus, common display scaling, scrolling, small-window layouts, and readability in the dark theme.
3. **Exercise scanning and triage.** Run Discovery only, Port scan only, Full audit and Rescan selected using supported settings. Verify the known open port, service and finding data, and the visible message for a method unavailable to the current user. Test pause, resume, and cancellation with results already displayed. Start another scan only after the first settles. Filter devices and findings, change a finding status, add a note, and save a settings profile.
4. **Exercise persistence and comparison.** Reopen the session after restart and check the saved profile, note, and status. Change the selected session and device during a history load. Save a baseline and verify the expected port change on the second run. Refresh Topology and check that missing data produces an understandable view.
5. **Exercise export.** Export CSV, JSON, HTML and PDF through native dialogs. Use a path with spaces and accented text, open each file independently, and check expected device, open port and the report's applicable details. Verify display of representative Spanish text. Cancel the dialog and try a destination without write permission. Check that scan results remain available.
6. **Exercise package lifecycle.** With NetSentinel closed, upgrade from the prepared 0.1.0 snapshot and verify that settings and all stored data remain readable. Run SQLite `PRAGMA quick_check` on a closed copy and expect `ok`. Check the MSI rejects a downgrade. Uninstall or purge, verify that the entry point disappears, and then reinstall and reopen the retained data.

For each test record, include date, commit and submodule revision, candidate SHA-256, CI run, toolchain, OS version and updates, desktop session, architecture, account type, and results. Record Windows 10 ESU status and native publish candidate signatures. A pending or failed item keeps that platform open. When any candidate asset changes, rerun acceptance for the affected platform before approving its new checksum.

## Publish a release

### Sign the packages

Use a Windows signing workstation or provider with a trusted code-signing certificate and protected private key. With the candidate MSVC executable from the `netsentinel-windows-binary-x64` build artifact, WiX prerequisites, and the SDK's SignTool on `PATH`, run the following from the source commit. Supply the certificate thumbprint and the provider's RFC 3161 endpoint.

```powershell
./scripts/release/sign-msi.ps1 -Binary ./target/release/netsentinel.exe `
  -OutputDirectory ./signed -CertificateThumbprint $thumbprint -TimestampUrl $timestampUrl
```

The script signs and verifies the executable before packaging it, then signs and verifies the MSI and computes its checksum. Use a separate output directory for each candidate. Verify the Linux build checksum before adding the detached signature with the release OpenPGP key. The signature and checksum sidecar must accompany the package.

```sh
cd signed
sha256sum -c "netsentinel_${version}_amd64.deb.sha256"
gpg --local-user "$release_fingerprint" --armor --detach-sign "netsentinel_${version}_amd64.deb"
gpg --verify "netsentinel_${version}_amd64.deb.asc" "netsentinel_${version}_amd64.deb"
```

### Approve the exact files

1. Finish the [acceptance matrix](#platform-validation) and prepare `acceptance.json` with the public, sanitized records. The top-level fields are `version`, `commit` (full SHA), and `matrix` (an object keyed by the seven target IDs in the matrix). Each target needs `result` set to `pass`, `sha256` of the tested signed package, `os_build`, `desktop`, and `test_record` pointing to the detailed evidence. Check the manifest locally with `python3 scripts/release/verify-candidate.py signed <commit>`.
2. Create a stable version tag at the accepted `main` commit and a draft release for that tag. Attach the two packages, their two checksum sidecars, the Debian signature and the acceptance manifest. Include the tested OS versions, known capability limits, installation instructions and the Linux public key fingerprint in the release notes. Publish the public key through the repository release documentation.
3. Configure the GitHub `desktop-release` environment with required reviewers and access restricted to `main`. Set the environment variables `LINUX_RELEASE_PUBLIC_KEY` (armored public key) and `LINUX_RELEASE_FINGERPRINT` (40 hex characters). Enable immutable releases in repository settings. Restrict release and tag editing during approval. Dispatch **Publish accepted desktop packages** on the accepted `main` commit with the existing tag and SHA-256 of the reviewed acceptance manifest. The reviewer checks Windows Authenticode evidence, desktop records, and the manifest hash submitted to the workflow. The job checks the tag, checksums, Linux signing key and acceptance matrix before promoting the draft.
4. Keep installer updates manual. Before an upgrade that changes storage, close NetSentinel and back up the user configuration and data directories listed in the [persistence reference](ARCHITECTURE.md#persistence-and-compatibility). If a published package regresses, publish a corrected higher version. Restore data from a verified compatible backup if needed.
5. Repeat native acceptance for each NetSentinel release. After desktop stack changes, spot-check startup, inventory, history and export. Update the Windows 10 line as ESU coverage changes. Run the [inventory pilot](PILOT.md) after release acceptance.

Windows 10 22H2 reached end of general support on October 14, 2025. NetSentinel's release matrix uses a Windows 10 installation enrolled in ESU. [Microsoft lifecycle notice](https://learn.microsoft.com/en-us/lifecycle/announcements/windows-10-end-of-support)
