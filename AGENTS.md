# AGENTS.md — NetSentinel Project Intelligence

> This document is the canonical reference for any AI agent or human developer working on NetSentinel. It describes the project structure, architecture, data flow, conventions, current implementation gaps, and the multi-agent orchestration system.

---

## 1. Project Overview

**NetSentinel** is a desktop application for network discovery, security auditing, and infrastructure monitoring for Blue Team, Purple Team, and SOC analysts. See [Platform Status](#15-platform-status) for build and validation coverage.

- **Language**: 100% Rust (backend + frontend, single binary)
- **GUI Framework**: [Iced 0.13](https://github.com/iced-rs/iced) (Elm Architecture, GPU-accelerated)
- **Async Runtime**: Tokio (full features)
- **Networking**: pnet (raw packets), socket2, tokio networking
- **Storage**: SQLite via rusqlite (`scan_results.db`, `baselines.db`, `cve-database.db`, `netsentinel-traffic.db`), JSON files (settings and legacy history)
- **IPC**: gRPC via tonic + prost (Unix Domain Socket server for inter-tool communication)
- **Protocol**: Nexus Protocol (git submodule at `proto/`)
- **Build**: Cargo workspace with a build script (`build.rs`) for protobuf compilation and nmap probe parsing

---

## 2. Technology Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| GUI | Iced 0.13 (features: `tokio`, `image`) | Native desktop UI with Elm Architecture |
| Backend Core | Rust + Tokio | Async network scanning engine |
| Raw Packets | pnet 0.35, pnet_packet 0.35 | ARP/ICMP/SYN scan packet crafting |
| Sockets | socket2 0.5 | Low-level socket operations |
| Database | rusqlite 0.31 (bundled) | Scan store, baselines, CVE DB, and captured traffic DB |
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

---

## 3. Directory Structure

```
NetSentinel/
├── AGENTS.md                    # THIS FILE — Project intelligence document
├── README.md                    # User-facing documentation
├── Cargo.toml                   # Workspace root + main package manifest
├── Cargo.lock                   # Dependency lockfile
├── build.rs                     # Build script: protobuf compilation + nmap probe parsing
├── dev-elevated.sh              # Shell script to run with root privileges (raw sockets)
├── LICENSE                      # MIT License
├── .gitmodules                  # Git submodule: proto/ -> nexus-protocol
│
├── assets/                      # Static assets bundled at compile time
│   ├── netSentinel-logo.png     # Application logo (displayed in header)
│   ├── cve-database.db          # SQLite CVE database for vulnerability matching
│   └── nmap-service-probes      # Nmap service fingerprint database (parsed by build.rs)
│
├── docs/
│   └── images/                  # Screenshot manifest (README.md + *.png.placeholder)
│
├── proto/                       # Git submodule: Nexus Protocol definitions
│   ├── nexus_ipc.proto          # gRPC service + message definitions for IPC
│   ├── README.md
│   └── LICENSE
│
├── tools/                       # Workspace member crates
│   └── nmap_parser/             # Custom crate: parses nmap-service-probes file
│       ├── Cargo.toml
│       └── src/lib.rs
│
├── src/                         # Main application source
│   ├── main.rs                  # Entry point: spawns capture thread + launches Iced GUI
│   ├── lib.rs                   # Library root: re-exports public modules, commands & types
│   ├── error.rs                 # ScanError enum (project-wide error type)
│   ├── events.rs                # AppEvent + ScanEvent enums (backend -> UI event bridge)
│   ├── types.rs                 # Core data types: Device, Port, Finding, TopologyGraph, ScanType, etc.
│   ├── settings.rs              # Settings profiles (JSON persistence, async file I/O)
│   ├── history.rs               # Legacy JSON history and shared history entry type
│   ├── history_adapter.rs       # Adapts ScanStore paginated device data for History view
│   ├── scan_plan.rs             # ScanMode, ScanRisk, ScanEstimate, RetryPolicy & channel/concurrency caps
│   ├── scan_store.rs            # SQLite ScanStore v4 for sessions, results, history visibility, and triage
│   ├── baseline.rs              # Baseline snapshots + diff computation (SQLite-backed)
│   ├── ipc.rs                   # gRPC IPC server (tonic, Unix Domain Socket)
│   │
│   ├── bin/
│   │   └── json_to_sqlite.rs    # Utility binary: JSON to SQLite migration tool
│   │
│   ├── state/                   # Shared mutable state management
│   │   ├── mod.rs               # Re-exports SharedScanState & ScanSemaphores
│   │   ├── scan_state.rs        # SharedScanState with atomics, Tokio mutexes, and scan control watches
│   │   └── semaphores.rs        # ScanSemaphores: global host/port/raw/enrichment semaphores
│   │
│   ├── commands/                # Backend command functions (async, called by UI)
│   │   ├── mod.rs               # Re-exports + DeviceInfo/NetworkInfo structs
│   │   ├── scan.rs              # start_scan, stop_scan, pause_scan, resume_scan, get_scan_results
│   │   ├── scan_pipeline/       # Bounded 6-stage Tokio scan execution pipeline
│   │   │   ├── mod.rs
│   │   │   ├── context.rs       # PipelineContext, pause helper & lifecycle events
│   │   │   ├── stage_target.rs  # Stage 1: CIDR target expansion stream
│   │   │   ├── stage_discovery.rs # Stage 2: Host discovery
│   │   │   ├── stage_port_scan.rs # Stage 3: Port scanning (Connect/SYN/FIN/XMAS/NULL/UDP/SCTP)
│   │   │   ├── stage_enrich.rs  # Stage 4: Service detection, banners, TLS, web audit, active checks
│   │   │   ├── stage_finding.rs # Stage 5: CVE/Web/Active/TLS/Compliance findings + EPSS enrichment
│   │   │   └── stage_persist.rs # Stage 6 commits snapshots and prepares terminal events
│   │   ├── scan_store.rs        # CRUD, paginated query & triage commands over ScanStore
│   │   ├── scheduler.rs         # Scan scheduler scaffolding (ScanSchedule, SchedulerRuntime placeholder)
│   │   ├── topology.rs          # build_current_topology (from cached devices, gateway & ARP cache)
│   │   ├── device.rs            # get_device_info (system info)
│   │   ├── network.rs           # get_network_info (IP, MAC, gateway)
│   │   ├── platform.rs          # get_platform_capabilities (OS-specific features)
│   │   ├── privilege.rs         # check_privilege_status (root/capability detection)
│   │   ├── settings.rs          # CRUD for settings profiles
│   │   ├── history.rs           # CRUD for scan history index + ScanStore session adapters
│   │   ├── baseline.rs          # CRUD for baselines + comparison (incl. ScanStore-backed)
│   │   └── export.rs            # CSV/JSON/HTML/PDF export of scan results
│   │
│   ├── network/                 # Core scanning engine modules
│   │   ├── mod.rs               # Module declarations (24 submodules)
│   │   ├── host_discovery.rs    # Orchestrates discovery methods
│   │   ├── cidr.rs              # CIDR notation parsing
│   │   ├── icmp.rs              # ICMP Echo Request implementation
│   │   ├── tcp_raw_scan.rs      # TCP SYN/FIN/XMAS/NULL raw socket scanner
│   │   ├── udp_scan.rs          # UDP port scan (basic/ICMP unreachable)
│   │   ├── udp_raw_scan.rs      # Raw UDP scan implementation
│   │   ├── sctp_scan.rs         # SCTP INIT scan
│   │   ├── banner.rs            # Service banner grabbing (SSH, HTTP, SMTP, etc.)
│   │   ├── service_detection.rs # Nmap service probe matching
│   │   ├── tls.rs               # TLS/SSL certificate analysis
│   │   ├── cve.rs               # Local SQLite CVE database matching + update_cve_database
│   │   ├── oui.rs               # MAC address OUI vendor lookup
│   │   ├── privileges.rs        # OS privilege/capability detection
│   │   ├── sanitize.rs          # Input sanitization utilities
│   │   ├── timing.rs            # Scan timing templates (T0-T5)
│   │   ├── active_checks.rs     # Active vulnerability checks
│   │   ├── web_audit.rs         # HTTP/HTTPS security auditing
│   │   ├── threats.rs           # Threat detection logic (ArpMonitor, ThreatAlert)
│   │   ├── topology.rs          # Topology graph builder (nodes, edges, gateway/ARP links)
│   │   ├── ipv6_discovery.rs    # IPv6 host discovery
│   │   ├── mdns_netbios.rs      # mDNS/NetBIOS name resolution
│   │   ├── capture.rs           # Background packet capture thread (netsentinel-traffic.db)
│   │   ├── discovery/           # Host discovery methods
│   │   │   ├── mod.rs
│   │   │   ├── arp_sweep.rs     # Active ARP sweep (raw Ethernet, requires root)
│   │   │   ├── arp_table.rs     # Passive ARP table reading (no privileges)
│   │   │   └── tcp_probe.rs     # TCP connect probe discovery
│   │   └── platform/            # OS-specific network operations
│   │       ├── mod.rs
│   │       ├── linux.rs         # Linux: /proc/net/arp, /proc/net/route
│   │       ├── windows.rs       # Windows: arp -a, route print
│   │       └── macos.rs         # macOS: arp -a, route -n get default
│   │
│   ├── reporting/               # Report generation & compliance
│   │   ├── mod.rs
│   │   ├── advanced.rs          # ReportGenerator scaffolding (ComplianceFramework, ReportConfig)
│   │   ├── export.rs            # Self-contained HTML (inline SVG charts) + PDF report generation
│   │   ├── risk.rs              # Normalized 0-100 risk scoring (severity + CVSS + EPSS)
│   │   ├── scoring.rs           # CVSS scoring + EPSS API integration
│   │   └── compliance.rs        # CIS, HIPAA, PCI DSS compliance checks
│   │
│   └── ui/                      # Iced GUI frontend
│       ├── mod.rs               # Model, Message (~120 variants), update(), view(), subscription(), run()
│       ├── theme.rs             # Color palette + widget style functions (dark theme)
│       ├── views/               # Page-specific view rendering
│       │   ├── mod.rs
│       │   ├── dashboard.rs     # Dashboard: quick start, guided profiles, system/network/privilege info, CVE banner
│       │   ├── scan.rs          # Scan: controls, risk overview, device table, findings panel, tabbed details, logs
│       │   ├── topology.rs      # Topology: refreshable summary, legend, node & edge lists
│       │   ├── history.rs       # History combines SQLite sessions and legacy entries
│       │   ├── baseline.rs      # Baseline: save/compare/delete network snapshots
│       │   └── settings.rs      # Settings: profile management, scan config, timing/audit, UI preferences
│       └── widgets/             # Reusable UI components
│           └── mod.rs           # Shared widgets (card, info_row, privilege_banner, loading_spinner, etc.)
│
├── .agents/                     # AI agent skill definitions
│   └── skills/
│       ├── antigravity-pipeline/SKILL.md # Antigravity Plan -> Developer -> Reviewer pipeline
│       ├── netsentinel-pipeline/SKILL.md # Compact pipeline instructions
│       ├── backend-standards/SKILL.md    # Backend coding standards skill
│       └── frontend-standards/SKILL.md   # Frontend coding standards skill
│
├── .codex/                      # Codex agent definitions
│   └── agents/
│       ├── netsentinel-general.toml
│       ├── planner.toml
│       ├── developer.toml
│       └── reviewer.toml
│
├── .opencode/                   # OpenCode agent configuration
│   └── agents/
│       ├── netsentinel-general.md  # Chief Orchestrator agent definition
│       ├── developer.md            # Developer sub-agent (implementation)
│       └── reviewer.md             # Reviewer sub-agent (read-only, audit)
│
└── target/                      # Cargo build output (gitignored)
```

---

## 4. Architecture Overview

### 4.1 High-Level Data Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                         NetSentinel Binary                          │
│                                                                     │
│  ┌──────────────┐     ┌──────────────────┐     ┌────────────────┐   │
│  │   Iced GUI   │────>│  Command Layer   │────>│ Scan Pipeline  │   │
│  │  (ui/mod.rs) │<────│ (commands/*.rs)  │<────│(scan_pipeline/)│   │
│  │              │     │                  │     │                │   │
│  │  Model       │     │  Async functions │     │  1. target     │   │
│  │  Message     │     │  operating on    │     │  2. discovery  │   │
│  │  update()    │     │  SharedScanState │     │  3. port_scan  │   │
│  │  view()      │     │  & ScanSemaphores│     │  4. enrich     │   │
│  │  subscription│     │                  │     │  5. finding    │   │
│  └──────┬───────┘     └────────┬─────────┘     │  6. persist    │   │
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

### 4.2 The Elm Architecture (Iced)

The UI follows the **Model-View-Update** pattern strictly:

| Component | Location | Responsibility |
|-----------|----------|----------------|
| **Model** | `ui/mod.rs` → `NetSentinelApp` struct | All application state |
| **Message** | `ui/mod.rs` → `Message` enum | All possible events (~120 variants) |
| **update()** | `ui/mod.rs` → `NetSentinelApp::update()` | State mutation, cached filtering/sorting + async `Task` dispatch |
| **view()** | `ui/mod.rs` → `NetSentinelApp::view()` | Pure rendering, delegates to `views/*.rs` |
| **subscription()** | `ui/mod.rs` → `NetSentinelApp::subscription()` | Streams backend events into Messages |

### 4.3 Page Navigation

The app has 6 pages controlled by the `Page` enum (tab order in `Page::all()`):

| Page | View Module | Description |
|------|-------------|-------------|
| `Dashboard` | `views/dashboard.rs` | Quick Start, guided scan profiles, system/network/privilege info, CVE alerts |
| `Scan` | `views/scan.rs` | Scan controls, risk overview, device table, findings panel, tabbed device details, logs |
| `Topology` | `views/topology.rs` | Refreshable network topology graph summary, legend, nodes, and edges |
| `History` | `views/history.rs` | SQLite sessions and legacy JSON entries with paginated device details |
| `Baseline` | `views/baseline.rs` | Save/compare/delete network state snapshots |
| `Settings` | `views/settings.rs` | Profile CRUD, scan config, timing/web-audit templates, UI preferences |

### 4.4 Event Bridge System

Backend events flow to the UI through two channel-based subscriptions:

1. **Scanner Subscription** (`scan-events`): Active only during scans. Receives `AppEvent` variants from `mpsc::UnboundedReceiver<AppEvent>`. Batches `DeviceFound` and `FindingFound`/`FindingsDiscovered` at 200ms intervals.
2. **IPC Subscription** (`ipc-events`): Always running. Receives external tool events from `mpsc::Receiver<AppEvent>` via the gRPC server. Batched at 200ms intervals.

Both subscriptions use `tokio::select!` with a periodic tick to batch discovery and finding events for UI efficiency.

### 4.5 Shared State & Pipeline Concurrency

`SharedScanState` (in `state/scan_state.rs`) is the central mutable state for scan operations:

- **AtomicBool** (lock-free): `is_running`, `is_paused`, `cancel_requested`
- **AtomicU32** (lock-free): `scanned_count`, `total_hosts`, `persisted_device_count`
- **Tokio mutexes** protect devices, the current target and scan ID, semaphores, and per-session cancellation and completion watches.

The coordinator in `commands/scan.rs` owns the producers' `JoinSet` and waits for persistence to settle before finalizing the session. The persistence stage publishes devices and findings after their SQLite transaction commits.

`ScanSemaphores` (`state/semaphores.rs`) provides shared `host_semaphore`, `port_semaphore`, `raw_socket_semaphore`, and `enrichment_semaphore` across all pipeline stages, configured at scan start from the profile and `scan_plan::safe_concurrency_defaults()`.

---

## 5. Key Data Types

### 5.1 Core Types (`types.rs`)

```rust
ScanType         — Connect | Syn | Fin | Xmas | Null | Udp | Sctp
DeviceStatus     — Online | Offline | Unknown
PortState        — Open | Closed | Filtered
Port             — { number: u16, protocol, service, state }
FindingCategory  — Cve | Web | ActiveCheck | Tls | Compliance | Traffic | Exposure
FindingSeverity  — Critical | High | Medium | Low | Info
FindingStatus    — New | AcceptedRisk | FalsePositive | Fixed | NeedsReview
TriageSnapshot   — { finding_statuses, known_devices, host_notes }
Finding          — { id, scan_id, source, severity, confidence, title, description,
                     ip, port, service, evidence, cve, timestamp, category,
                     cvss_score, epss_probability, remediation }
Device           — { ip, mac, hostname, vendor, os, status, ports, last_seen,
                     banner_results, active_checks, web_audits, findings }
TopologyGraph    — { nodes: Vec<TopologyNode>, edges: Vec<TopologyEdge>, ... }
```

### 5.2 Error Type (`error.rs`)

```rust
ScanError — InvalidCidr | InvalidInput | InvalidPort | InvalidId | InvalidTimeout |
            NetworkError | DnsResolution | SocketBind | RawSocketError | PacketError |
            DatalinkError | NoInterfaceForIp | GatewayMacResolution | ConnectionTimeout |
            Timeout | PermissionDenied | ElevatedPrivilegesRequired | Cancelled |
            NotRunning | AlreadyRunning | InvalidScanState | SettingsError |
            ProfileNotFound | IoError | HistoryError | BaselineError | ScanStoreError |
            BaselineNotFound | SerializationError | DeserializationError | CveError |
            EventError | Internal
```

### 5.3 Event Types (`events.rs`)

```rust
AppEvent  — DeviceFound | ScanProgress | ScanComplete | ScanLog | HostLifecycle |
            BannerFound | CveAlert | FindingFound | FindingsDiscovered |
            PrivilegeStatus | IpcCommand | SecurityAlert

ScanEvent — DeviceFound | Progress(f32) | Log | BannerFound | CveAlert |
            FindingFound | Finished
```

### 5.4 Settings & Scan Plan (`settings.rs`, `scan_plan.rs`)

```rust
SettingsProfile — { id, name, is_default, scan_config, ui_preferences, created_at, updated_at }
ScanConfig      — { default_cidr, timeout_ms, max_concurrent_hosts, max_concurrent_ports,
                    scan_ports_enabled, selected_ports, discovery_methods, retry_count,
                    timing_template, web_audit_profile, run_active_checks, scan_mode }
UiPreferences   — { refresh_rate_ms, auto_refresh, show_advanced_options, confirm_before_scan }
ScanMode        — DiscoveryOnly | PortScanOnly | FullAudit | RescanSelected
```

### 5.5 Persistence Types (`history.rs`, `scan_store.rs`, `baseline.rs`)

```rust
ScanHistoryEntry — { id, scan_id, scan_store_id, cidr, device_count, duration_ms, status, timestamp }
ScanSession      — { id, cidr, total_hosts, config: StoredScanConfig, started_at }
ScanSessionStatus — Running | Completed | Cancelled | Error
Baseline         — { id, name, description, devices, scan_cidr, created_at }
BaselineDiff     — { baseline_id, baseline_name, new_hosts, removed_hosts,
                     changed_ports, new_services, scan_timestamp }
```

---

## 6. Storage Architecture

| Data | Format | Location | Module |
|------|--------|----------|--------|
| Settings profiles | JSON | `{config_dir}/profiles.json` | `settings.rs` |
| Current settings | JSON | `{config_dir}/current_settings.json` | `settings.rs` |
| Legacy scan history | JSON | `{config_dir}/scan_history.json` | `history.rs` |
| Scan sessions, results, history visibility & triage | SQLite (`ScanStore`, schema v4) | `{config_dir}/scan_results.db` | `scan_store.rs` |
| Baselines | SQLite | `{config_dir}/baselines.db` | `baseline.rs` |
| CVE database | SQLite (extracted from `assets/cve-database.db`) | `{local_data_dir}/com.netsentinel.app/cve-database.db` | `network/cve.rs` |
| Captured flows & alerts | SQLite | `{local_data_dir}/com.netsentinel.app/netsentinel-traffic.db` | `network/capture.rs` |
| Nmap probes | Bincode (compiled) | `OUT_DIR/nmap_probes.bin` | `build.rs` |

`config_dir` is the `netsentinel` subdirectory of `dirs::config_dir()`. `local_data_dir` is `dirs::data_local_dir()`.

SQLite commits each device snapshot, its ports, findings, and progress together. Finalization records the outcome, progress, duration, and any reported error in one transaction. History combines SQLite summaries with legacy JSON entries and displays the newest 100. Removing a SQLite entry from History hides it and retains its stored results.

---

## 7. IPC System (Nexus Protocol)

NetSentinel includes a gRPC server for inter-tool communication within the Nexus ecosystem:

- **Transport**: Unix Domain Socket at `/tmp/nexus_central.sock`
- **Protocol**: Defined in `proto/nexus_ipc.proto` (git submodule from `nexus-protocol` repo)
- **Service**: `NexusIntercom` with bidirectional streaming (`StreamEvents`) and unary (`TriggerAction`)
- **Messages**: `NetworkHost`, `SecurityAlert`, `CommandTrigger` wrapped in `IPCMessage` oneof
- **Tools**: NET_SENTINEL, SHADOW_DECOY, VENOM_WEAVER, AEGIS_FUZZ, SLEUTH_HOUND
- **Integration**: Events are forwarded into the UI via `mpsc::Sender<AppEvent>` (`CommandTrigger` currently only surfaces a status message in UI without dispatching scan actions).

---

## 8. Build System

### 8.1 Build Script (`build.rs`)

The build script performs two operations:

1. **Protobuf compilation**: Uses `tonic-build` + `protoc-bin-vendored` to compile `proto/nexus_ipc.proto` into Rust gRPC code.
2. **Nmap probe parsing**: Parses `assets/nmap-service-probes` using the `nmap_parser` workspace crate and serializes the probe database into `OUT_DIR/nmap_probes.bin` using bincode.

### 8.2 Workspace

```toml
[workspace]
members = ["tools/nmap_parser"]
```

The `nmap_parser` crate is a standalone library that defines `Probe`, `Match`, and `ProbeDatabase` structs for parsing nmap service fingerprint files.

### 8.3 Build & Run Commands

```bash
cargo build                     # Standard debug build
cargo build --release           # Optimized release build
cargo run --bin netsentinel     # Run the GUI in debug mode
cargo test --workspace --locked # Run tests using Cargo.lock
./dev-elevated.sh               # Build and run with root privileges
```

---

## 9. Privilege Model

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

The application detects privileges at startup via `commands/privilege.rs` and `network/privileges.rs`, displaying a warning banner if elevated features are unavailable.

---

## 10. Concurrency & Performance Constraints

| Resource | Limit | Mechanism |
|----------|-------|-----------|
| Concurrent hosts (pipeline cap) | 64 max (`MAX_SAFE_HOST_CONCURRENCY`) | `ScanSemaphores::host_semaphore` |
| Concurrent ports (pipeline cap) | 256 max (`MAX_SAFE_PORT_CONCURRENCY`) | `ScanSemaphores::port_semaphore` |
| Pipeline stage channels | 16–64 (`scan_plan.rs`) | Bounded `tokio::sync::mpsc` backpressure |
| ARP packet rate | 50 packets/second | Rate limiter |
| History view | 100 newest entries | Display limit in `commands/history.rs` |
| Scan log buffer (UI) | 200 entries | Ring buffer (remove oldest) |
| Event channel batch interval | 200ms | `tokio::time::interval` in subscriptions |
| IPC channel buffer | 1024 messages | `mpsc::channel(1024)` |

---

## 11. Theme System (`ui/theme.rs`)

All colors are defined as module-level constants. No hardcoded colors should appear in view code.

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
| `HOVER` | Hover state | (75, 85, 99) |
| `DISABLED` | Disabled elements | (107, 114, 128) |

Style functions: `card_style`, `header_style`, `app_background`, `primary_button`, `danger_button`, `secondary_button`, `success_button`, `tab_button`, `active_tab_button`, `toolbar_style`, `table_container_style`, `cve_banner_style`, `terminal_style`, `empty_state_style`, `modal_card_style`, `modal_overlay_style`.

> Note: `Message::ToggleTheme` toggles `NetSentinelApp::theme_dark`, but light-theme color variants are not yet implemented in `ui/theme.rs`.

---

## 12. Known Scaffolding & Pending Integrations

- `commands/scheduler.rs`: `SchedulerRuntime` is a no-op placeholder not yet wired to persistent storage, scan execution, or UI.
- `reporting/advanced.rs`: `ReportGenerator` is scaffolding; JSON/CSV advanced report paths return `ScanError::Internal`, and `ComplianceFramework` / `ReportConfig` are not yet exposed in the UI.
- `network/capture.rs` + `main.rs`: `spawn_capture_thread` is invoked with `default_gateway = None`; captured flows and ARP alerts in `netsentinel-traffic.db` are not yet surfaced in UI or `network/topology.rs`.
- `network/tls.rs`: uses `native-tls`; migration to `tokio-rustls` for full certificate chain/cipher visibility is pending.

---

## 13. Multi-Agent Orchestration System

### 13.1 Agent Hierarchy

```
NetSentinel General (Chief Orchestrator)
├── Planner    — Senior Rust & GUI Architect (read-only, no edit permission)
├── Developer  — Senior Systems & Iced Developer (full edit permission)
└── Reviewer   — Expert Security & GUI Code Auditor (read-only, no edit permission)
```

### 13.2 Agent Definitions & Skills

- **OpenCode agents** (`.opencode/agents/`): `netsentinel-general.md`, `developer.md`, `reviewer.md`
- **Codex agents** (`.codex/agents/`): `netsentinel-general.toml`, `planner.toml`, `developer.toml`, `reviewer.toml`
- **Skills** (`.agents/skills/`):

| Skill | File | Scope |
|-------|------|-------|
| Antigravity Pipeline | `antigravity-pipeline/SKILL.md` | Orchestrates Plan → Developer → Reviewer with dynamic subagents |
| NetSentinel Pipeline | `netsentinel-pipeline/SKILL.md` | Compact Plan → Developer → Reviewer workflow rules |
| Backend Standards | `backend-standards/SKILL.md` | Rust safety, Tokio async, concurrency, SQLite, error handling, network scanning patterns |
| Frontend Standards | `frontend-standards/SKILL.md` | Elm Architecture, Iced layout, async GUI, themes, performance checklist |

### 13.3 Orchestration Pipeline

```
Request → [General: Decompose] → [Planner: Blueprint] → [Developer: Implement] → [Reviewer: Audit]
                                                                              ↑              │
                                                                              └── Fix loop ──┘
                                                                              (if CRITICAL/HIGH)
```

1. **General** receives the request, decomposes into backend/frontend tasks, formulates a feature brief.
2. **Planner** produces a complete architecture blueprint (structs, enums, async signatures, message variants, view hierarchy, styling guidelines). Never writes implementation code.
3. **Developer** implements the blueprint. Produces complete, compiling `.rs` files.
4. **Reviewer** audits in 5 passes: (1) Concurrency & Main-Thread Safety, (2) Panic Prevention, (3) Elm Architecture & View Purity, (4) Network Concurrency & Permissions, (5) Layout & Styling.
5. If CRITICAL or HIGH issues are found, code returns to Developer for fixes.

---

## 14. Coding Conventions

### 14.1 Non-Negotiable Rules

1. **No panics in production**: Never use `.unwrap()`, `.expect()`, or `panic!()`. Use `?` operator and `Result<T, ScanError>`.
2. **No blocking I/O on GUI thread**: All network, file, and database operations must be async (Tokio) or wrapped in `tokio::task::spawn_blocking`.
3. **No lock poisoning across awaits**: Never hold `std::sync::MutexGuard` or `std::sync::RwLockGuard` across `.await` points. Use `tokio::sync::Mutex/RwLock` for async contexts.
4. **Pure view functions**: The `view()` function must not mutate state, clone large vectors, or perform sorting/filtering. All computation happens in `update()`.
5. **Theme consistency**: Never hardcode color values in view code. Use constants from `ui/theme.rs`.
6. **Resource control**: Use semaphores (`ScanSemaphores`) and bounded channels (`scan_plan.rs`) for all network operations.

### 14.2 Error Handling Pattern

```rust
// All fallible functions return Result<T, ScanError>
async fn some_operation() -> Result<SomeType, ScanError> {
    let result = fallible_call()
        .await
        .map_err(|e| ScanError::NetworkError(format!("Context: {}", e)))?;
    Ok(result)
}
```

### 14.3 Async Command Pattern (UI -> Backend)

```rust
// In update(), dispatch async work via Task::perform
Message::SomeAction => {
    let state = self.shared_state.clone();
    Task::perform(
        async move {
            crate::commands::some_command(state).await
                .map_err(|e| e.to_string())
        },
        Message::SomeActionCompleted,  // wraps Result<T, String>
    )
}
```

### 14.4 Subscription Pattern (Backend -> UI)

```rust
// In subscription(), stream events via iced::stream::channel
Subscription::run_with_id(
    "unique-id",
    iced::stream::channel(100, move |mut output| async move {
        // Receive from channel, batch, send as Messages
    }),
)
```

---

## 15. Platform Status

| Platform | Discovery | Gateway Detection | Notes |
|----------|-----------|-------------------|-------|
| Linux | `/proc/net/arp`, raw sockets via pnet | `/proc/net/route` | Build and tests verified on x86-64 |
| Windows | `arp -a` command | `route print` | Build blocked by the Unix-only IPC module |
| macOS | `arp -a` command | `route -n get default` | Build and runtime validation pending |

---

## 16. Testing

Tests are embedded in-module using `#[cfg(test)]` blocks. Key test coverage includes:

- `types.rs` — Finding constructors, TTL estimation, service name mapping, serialization
- `settings.rs` — Profile creation, serialization roundtrips, defaults
- `history.rs` & `history_adapter.rs` — CRUD operations, 100-entry cap, legacy deserialization, paginated device summaries
- `scan_store.rs` — SQLite v4 migration, atomic device snapshots, session finalization, paginated results, and triage persistence
- `commands/scan.rs`, `commands/history.rs`, and `ui/mod.rs` — Concurrent cancellation, failed finalization, history reopening, and stale Iced responses
- `scan_plan.rs` — Risk estimation, safe concurrency defaults, retry backoff, bounded channels
- `baseline.rs` — Diff computation (new/removed hosts, port changes), SQLite roundtrip
- `network/topology.rs` & `commands/topology.rs` — Graph construction, placeholder filtering
- `reporting/` (`risk.rs`, `scoring.rs`, `export.rs`, `advanced.rs`) — Risk scoring, CVSS/EPSS, HTML/PDF generation, report config

Run tests with:
```bash
cargo test --workspace --locked
```

---

## 17. Key File Quick Reference

| Need to modify... | Start here |
|-------------------|-----------|
| Add a new UI page | `ui/mod.rs` (Page enum + view match) → `ui/views/new_page.rs` |
| Add a new Message variant | `ui/mod.rs` (Message enum + update match arm) |
| Add a new scan type | `types.rs` (ScanType enum) → `commands/scan.rs` → `commands/scan_pipeline/stage_port_scan.rs` → `network/` |
| Modify pipeline stages / concurrency | `scan_plan.rs` → `state/semaphores.rs` → `commands/scan_pipeline/` |
| Persist scan results / findings | `scan_store.rs` → `commands/scan_store.rs` → `commands/scan_pipeline/stage_persist.rs` |
| Add a new network scanner | `network/mod.rs` → `network/new_scanner.rs` → `commands/scan_pipeline/` |
| Modify theme/colors | `ui/theme.rs` |
| Add a new settings field | `settings.rs` (struct) → `ui/views/settings.rs` (UI) → `ui/mod.rs` (messages) |
| Add a new IPC message | `proto/nexus_ipc.proto` → `build.rs` → `ipc.rs` |
| Modify error types | `error.rs` (ScanError enum) |
| Add a new event type | `events.rs` (AppEvent/ScanEvent) → `ui/mod.rs` (subscription + message) |
| Modify baseline logic | `baseline.rs` (store + diff) → `commands/baseline.rs` |
| Add a new export / report format | `reporting/export.rs` / `reporting/advanced.rs` → `ui/mod.rs` (export messages) |

---

*Last updated: 2026-12-10 — NetSentinel v0.1.0*
