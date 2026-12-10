# NetSentinel

NetSentinel is a desktop application for network discovery, security auditing, and infrastructure monitoring. It combines a Rust scanning engine and an Iced desktop interface for Blue Team, Purple Team, and SOC analysts. See [Platform Status](#platform-status) for build and validation coverage.


## Features

Features are grouped by maturity. Items in **Experimental** have initial implementations and may work in common scenarios but are not yet fully validated across all supported platforms or fully wired end-to-end. Items in **Planned** are on the roadmap or currently exist only as scaffolding.

### Implemented

- **Staged Scan Pipeline & Risk Planning** — Bounded 6-stage Tokio pipeline (`target` → `discovery` → `port_scan` → `enrich` → `finding` → `persist`) with backpressure, shared semaphores, retry backoff, and scan workload estimation with pre-scan confirmation modal
- **Quick Start & Guided Scan Profiles** — Dashboard quick-start workflow and one-click presets (`Fast discovery`, `Standard audit`, `Deep audit`, `Web services audit`, `Stealth/raw scan`)
- **TCP Connect Scan** — Full TCP handshake scanning (no privileges required)
- **ARP Table Discovery** — Passive discovery from the system ARP cache (no privileges needed)
- **Device & Network Information** — Local system and network interface summary
- **Settings Profiles** — Persistent scan configurations with CRUD management (`TimingTemplate`, `WebAuditProfile`, `ScanMode`, active checks, and discovery methods)
- **SQLite Scan Store & Paginated History** — Each device, its ports, and its findings are committed together in `scan_results.db`. A failed write rolls back the affected device and preserves earlier commits. History displays up to 100 sessions, includes legacy JSON entries, and loads device details on demand. Sessions without a recorded completion appear as incomplete.
- **Baseline Snapshots** — Save network state (from active scan or `ScanStore`) as SQLite-backed baselines and diff against future scans
- **Advanced Search, Filter & Sortable Tables** — Real-time filtering by query, device status, open ports, and findings, plus click-to-sort columns (`IP`, `MAC`, `Vendor`, `Hostname`, `Open Ports`, `Findings`, `Last Seen`)
- **Analytical Results & Findings Inspection** — Risk overview panel, filterable findings list (`severity`, `host`, `category`, exploitable/external-like toggles), tabbed device details (`Overview`, `Ports`, `Services`, `Findings`, `TLS`, `Web`, `History`), and searchable/exportable scan logs
- **Persistent Analyst Triage, Scan Modes & Host Actions** — SQLite-backed finding triage statuses (`New`, `Accepted Risk`, `False Positive`, `Fixed`, `Needs Review`), known-device markers, and debounced host notes (`scan_results.db`); active `DiscoveryOnly`, `PortScanOnly`, `FullAudit`, and `RescanSelected` single-host rescan modes; plus clipboard IP copy and validated HTTP/HTTPS browser launch actions
- **EPSS Integration & Risk Scoring** — CVSS + EPSS enrichment and deterministic 0–100 risk scoring for findings and devices
- **Dark Theme** — Built-in dark theme with a centralized color token system (`ui/theme.rs`)
- **Real-time Progress** — Live progress bar, host/target counters, pause/resume/cancel controls, and buffered scan logs
- **gRPC IPC Server** — Unix Domain Socket server (`/tmp/nexus_central.sock`) for the Nexus ecosystem protocol (`HostDiscovered` and `SecurityAlert` forwarding)

### Experimental

These modules are implemented and wired into the UI/scan pipeline but may be incomplete, platform-specific, partially wired, or awaiting comprehensive test coverage.

- **ARP Sweep** — Layer 2 discovery via raw Ethernet frames (requires elevated privileges)
- **ICMP Ping Sweep** — Raw socket ICMP Echo Request scanning with privilege-aware fallback
- **TCP SYN Stealth Scan** — Half-open scanning via raw packet injection (requires root/CAP_NET_RAW)
- **TCP FIN/XMAS/NULL Scans** — Advanced stealth scanning techniques for firewall evasion
- **UDP Scan** — ICMP Port Unreachable-based UDP port discovery on critical services (with unprivileged fallback)
- **SCTP INIT Scan** — Stream Control Transmission Protocol discovery
- **IPv6 Discovery** — Host discovery for IPv6 networks
- **mDNS/NetBIOS** — Name resolution via multicast DNS and NetBIOS protocols
- **Banner Grabbing** — Protocol-aware probes for SSH, HTTP, SMTP, FTP, MySQL, PostgreSQL, RDP, and more
- **Nmap Service Detection** — Fingerprint matching against the `nmap-service-probes` database
- **TLS/SSL Analysis** — Certificate inspection including version, issuer, expiry, self-signed detection, and SAN domain enumeration (uses `native-tls`; full cipher/chain access via `tokio-rustls` pending)
- **OS Fingerprinting** — TTL-based OS estimation from response packets
- **OUI Vendor Lookup** — MAC address manufacturer identified from an IEEE OUI database
- **CVE Matching** — Known CVE entries matched against discovered service banners using a local SQLite database
- **Active Vulnerability Checks** — Targeted probes for known critical vulnerabilities on discovered services
- **Web Security Auditing** — HTTP/HTTPS security header analysis and misconfiguration detection
- **Background Capture & Threat Detection** — Promiscuous packet capture (`netsentinel-traffic.db`) with flow summarization and ARP spoofing detection (`ArpMonitor`); not yet surfaced in UI or topology edges
- **HTML/PDF Reports** — Self-contained HTML reports with inline SVG charts and PDF audit report generation
- **CSV/JSON Export** — Raw scan data and per-host JSON export
- **CVSS Scoring & Compliance Checks** — Automated assessment against CIS, HIPAA, and PCI DSS benchmarks
- **Topology View** — Refreshable network topology summary page built from discovered hosts, gateway info, and ARP cache

### Planned

- **Live Traffic & Threat UI Integration** — Surface captured flows and ARP spoofing alerts from `netsentinel-traffic.db` in Dashboard/Topology
- **Scheduled Scans** — Persist and execute recurring scan schedules (currently scaffolding in `commands/scheduler.rs`)
- **Advanced Configurable Reporting** — Expose `ReportConfig` / `ComplianceFramework` templates and structured JSON/CSV report generation via `ReportGenerator` (`reporting/advanced.rs`)
- **IPC Command Dispatch & CVE DB Updater UI** — Execute incoming IPC `CommandTrigger` actions in the scan engine and expose `update_cve_database` in Settings
- **Light Theme** — Alternative light color palette in `ui/theme.rs` (currently header toggle updates icon/state only)
- **Keyboard Shortcuts** — Full keyboard navigation for efficient usage
- **SIEM Export** — Native export to common SIEM formats
- **Cloud Asset Discovery** — Discovery of cloud-managed endpoints and APIs
- **Multi-User Collaboration** — Shared baselines and scan results across teams
- **REST API Server** — HTTP API for external integrations

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| GUI | Iced 0.13 (features: `tokio`, `image`) | Native desktop UI with Elm Architecture |
| Backend Core | Rust + Tokio | Async network scanning engine |
| Raw Packets | pnet 0.35, pnet_packet 0.35 | ARP/ICMP/SYN scan packet crafting |
| Sockets | socket2 0.5 | Low-level socket operations |
| Database | rusqlite 0.31 (bundled) | Scan store, baseline snapshots, CVE DB, and traffic DB |
| Serialization | serde + serde_json | JSON for settings/history/exports, bincode for probes |
| gRPC IPC | tonic 0.12 + prost 0.13 | Inter-tool communication via Unix sockets |
| TLS Analysis | tokio-native-tls, native-tls, x509-parser | Certificate inspection |
| HTTP Auditing | reqwest 0.13 (rustls) | Web security checks and EPSS lookups |
| Reporting | genpdf, printpdf, html-escape | PDF/HTML report generation |
| Logging | tracing + tracing-subscriber | Structured logging with env-filter |
| Error Handling | thiserror 2.0 | Custom `ScanError` enum |
| System Info | sysinfo 0.32 | Device/OS information |
| File Dialogs | rfd 0.14 | Native file save/open dialogs |
| Nmap Probes | nmap_parser (workspace crate) | Service probe detection database |

## Architecture

The desktop interface calls the scanning engine within the same Rust binary. The gRPC server provides IPC for external Nexus tools.

### High-Level Components

```
┌─────────────────────────────────────────────────────────────────────┐
│                         NetSentinel Binary                          │
│                                                                     │
│  ┌──────────────┐     ┌──────────────────┐     ┌────────────────┐   │
│  │   Iced GUI   │────>│  Command Layer   │────>│ Scan Pipeline  │   │
│  │  (ui/mod.rs) │<────│ (commands/*.rs)  │<────│(scan_pipeline/)│   │
│  │              │     │                  │     │                │   │
│  │  Model       │     │  Async functions │     │  target        │   │
│  │  Message     │     │  operating on    │     │  discovery     │   │
│  │  update()    │     │  SharedScanState │     │  port_scan     │   │
│  │  view()      │     │  & ScanSemaphores│     │  enrich        │   │
│  │  subscription│     │                  │     │  finding       │   │
│  └──────┬───────┘     └────────┬─────────┘     │  persist       │   │
│         │                      │               └────────┬───────┘   │
│         │              ┌───────┴────────┐               │           │
│         │              │ Storage Layer  │               │           │
│         │              │ scan_store.rs  │               │           │
│         │              │ baseline.rs    │               │           │
│         │              │ history.rs     │               │           │
│         │              │ settings.rs    │               │           │
│         │              └────────────────┘               │           │
│         │                                               │           │
│  ┌──────┴───────────────────────────────────────────────┴────────┐  │
│  │              Event Bridge (channels)                          │  │
│  │  mpsc::UnboundedSender<AppEvent>  -->  Subscription stream    │  │
│  │  mpsc::Receiver<AppEvent> (IPC)   -->  Subscription stream    │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │              IPC Server (ipc.rs)                              │  │
│  │  gRPC over Unix Domain Socket (/tmp/nexus_central.sock)       │  │
│  │  Receives: HostDiscovered, SecurityAlert, CommandTrigger      │  │
│  └───────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Patterns

- **Elm Architecture (Model-View-Update)**: Strict separation of UI state (`NetSentinelApp`), message handlers (`update()`), and pure rendering (`view()`)
- **Staged Tokio Pipeline**: Bounded `mpsc` channels (`scan_plan.rs`) connect target expansion through persistence. The scan coordinator supervises the producer tasks and settles any in-flight database write before finalizing a cancelled session.
- **Event Bridge System**: Backend events flow to the UI through two channel-based subscriptions (scanner events + IPC events), batched at 200ms intervals
- **Shared State Management**: `SharedScanState` uses `AtomicBool`/`AtomicU32` for lock-free flags, `Arc<tokio::sync::Mutex<T>>` for complex data, and `ScanSemaphores` for shared concurrency limits
- **Async Command Pattern**: UI dispatches async work via `Task::perform`, backend operations return `Result<T, ScanError>`
- **Subscription Streaming**: Long-running tasks stream progress via `iced::stream::channel` with `tokio::select!` batching

### Storage Architecture

| Data | Format | Location |
|------|--------|----------|
| Settings profiles | JSON | `{config_dir}/profiles.json` |
| Current settings | JSON | `{config_dir}/current_settings.json` |
| Legacy scan history | JSON | `{config_dir}/scan_history.json` |
| Scan sessions, results, history visibility & triage | SQLite (`ScanStore`, schema v4) | `{config_dir}/scan_results.db` |
| Baselines | SQLite | `{config_dir}/baselines.db` |
| CVE database | SQLite (extracted from `assets/cve-database.db`) | `{local_data_dir}/com.netsentinel.app/cve-database.db` |
| Captured flows & alerts | SQLite (`capture.rs`) | `{local_data_dir}/com.netsentinel.app/netsentinel-traffic.db` |
| Nmap probes | Bincode (compiled) | `OUT_DIR/nmap_probes.bin` |

## Build from Source

### Prerequisites

| Dependency | Version | Purpose |
|------------|---------|---------|
| Rust | Stable | The locked dependency graph on Linux requires at least Rust 1.88. |
| GCC/Clang | Recent | C compiler for native crates |

**Ubuntu/Debian:**
```bash
sudo apt install build-essential pkg-config libx11-dev libasound2-dev libudev-dev
```

**Fedora/RHEL:**
```bash
sudo dnf install dbus-devel pkgconf-pkg-config libX11-devel alsa-lib-devel systemd-devel
```

### Installation

The `proto/` directory is a **required Git submodule** registered in `.gitmodules`. It contains the Nexus Protocol definitions used by the gRPC IPC server. Make sure to clone recursively, or initialize the submodule after cloning:

```bash
git clone --recursive https://github.com/DanielMR-dev/NetSentinel.git
cd NetSentinel

# If you already cloned without --recursive, initialize the submodule:
git submodule update --init --recursive

cargo build --release
```

### Development

```bash
# Standard development mode
cargo run --bin netsentinel

# With elevated privileges (for SYN scan, ICMP, ARP sweep)
./dev-elevated.sh
```

### Testing

```bash
cargo test --workspace --locked
```

## Privilege Levels

| Scan Type | Privilege Required | Fallback |
|-----------|-------------------|----------|
| TCP Connect | None | N/A |
| TCP SYN Stealth | root / CAP_NET_RAW | Downgrades to TCP Connect |
| TCP FIN/XMAS/NULL | root / CAP_NET_RAW | Downgrades to TCP Connect |
| ICMP Ping Sweep | root / CAP_NET_RAW | TCP Probe fallback |
| ARP Sweep (active) | root / CAP_NET_RAW | ARP Table (passive) |
| UDP Scan | root (raw socket) | Basic UDP connect |
| SCTP INIT Scan | root / CAP_NET_RAW | Graceful error (`ElevatedPrivilegesRequired`) |
| Banner Grabbing | None | N/A |
| TLS Analysis | None | N/A |
| Service Detection | None | N/A |

The application detects privileges at startup and displays a warning banner if elevated features are unavailable. Features requiring elevated privileges automatically fall back to unprivileged alternatives where possible.

## Requires Elevated Privileges

The following features require root/administrator access or `CAP_NET_RAW` on Linux:

- **ARP Sweep** — sends raw Ethernet frames
- **ICMP Ping Sweep** — opens raw sockets for ICMP
- **TCP SYN Stealth Scan** — crafts raw TCP packets
- **TCP FIN/XMAS/NULL Scans** — crafts raw TCP packets with custom flag combinations
- **UDP Scan** — uses raw sockets to read ICMP unreachable responses
- **SCTP INIT Scan** — crafts raw SCTP INIT packets
- **Background Packet Capture** — opens promiscuous datalink capture channel

## Platform Status

| Platform | Discovery | Gateway Detection | Notes |
|----------|-----------|-------------------|-------|
| Linux | `/proc/net/arp`, raw sockets via pnet | `/proc/net/route` | Build and tests verified on x86-64 |
| Windows | `arp -a` command | `route print` | Build blocked by the Unix-only IPC module |
| macOS | `arp -a` command | `route -n get default` | Build and runtime validation pending |

## Build System

The project uses a Cargo workspace with a custom build script (`build.rs`) that performs two operations:

1. **Protobuf compilation**: Uses `tonic-build` + `protoc-bin-vendored` to compile `proto/nexus_ipc.proto` into Rust gRPC code
2. **Nmap probe parsing**: Parses `assets/nmap-service-probes` using the `nmap_parser` workspace crate and serializes the probe database into `OUT_DIR/nmap_probes.bin` using bincode

### Workspace Structure

```toml
[workspace]
members = ["tools/nmap_parser"]
```

The `nmap_parser` crate is a standalone library that defines `Probe`, `Match`, and `ProbeDatabase` structs for parsing nmap service fingerprint files.

## Concurrency & Performance

| Resource | Limit | Mechanism |
|----------|-------|-----------|
| Concurrent hosts (pipeline cap) | 64 max (`MAX_SAFE_HOST_CONCURRENCY`) | `ScanSemaphores::host_semaphore` |
| Concurrent ports (pipeline cap) | 256 max (`MAX_SAFE_PORT_CONCURRENCY`) | `ScanSemaphores::port_semaphore` |
| Stage channels | 16–64 capacity (`scan_plan.rs`) | Bounded `tokio::sync::mpsc` backpressure |
| ARP packet rate | 50 packets/second | Rate limiter |
| History view | 100 newest entries | Display limit in `commands/history.rs`. SQLite session data is retained. |
| Scan log buffer (UI) | 200 entries | Ring buffer (remove oldest) |
| Event channel batch interval | 200ms | `tokio::time::interval` in subscriptions |
| IPC channel buffer | 1024 messages | `mpsc::channel(1024)` |

## Screenshots

Screenshots will be added to `docs/images/` as the UI stabilizes. See [`docs/images/README.md`](docs/images/README.md) for the screenshot manifest and placeholder list.

## Theme System

All colors are defined as module-level constants in `ui/theme.rs`. No hardcoded colors appear in view code.

| Token | Usage | RGB |
|-------|-------|-----|
| `BG` | Main window background | (17, 24, 39) |
| `SURFACE` | Cards, elevated panels | (31, 41, 55) |
| `PRIMARY` | Primary actions (blue) | (59, 130, 246) |
| `SUCCESS` | Online/active (green) | (16, 185, 129) |
| `DANGER` | Errors/CVE critical (red) | (239, 68, 68) |
| `WARNING` | Caution (amber) | (245, 158, 11) |
| `INFO` | Neutral accent (cyan) | (6, 182, 212) |
| `TEXT` | Primary text | (243, 244, 246) |
| `TEXT_MUTED` | Secondary text | (156, 163, 175) |
| `BORDER_COLOR` | Borders | (55, 65, 81) |
| `HEADER_BG` | Header/nav bar | (24, 32, 48) |

## License

This project is licensed under the MIT License — see the repository for the full license text.

---

**For developers and AI agents**: See `AGENTS.md` for comprehensive project intelligence including detailed architecture, data flow, coding conventions, and the multi-agent orchestration system.
