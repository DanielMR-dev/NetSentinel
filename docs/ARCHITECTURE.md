# NetSentinel architecture

NetSentinel is a single desktop application written in Rust. Iced owns the UI and calls the command layer in-process. Tokio drives background work. The Nexus gRPC server handles local integration with external tools.

## Application boundaries

| Area | Responsibilities |
| --- | --- |
| `src/main.rs`, `src/lib.rs` | Start background capture, launch Iced, and expose Rust modules and commands. |
| `src/ui/` | Keep application state in `NetSentinelApp`. Handle `Message` values in `update`, render via pure views, and receive background events through subscriptions. |
| `src/commands/` | Coordinate scans, expose platform and network information, and handle settings, history, baselines, topology, and exports. |
| `src/network/` | Discover hosts and services, inspect TLS and HTTP metadata, match local CVE records, resolve platform network information, and collect passive traffic data. |
| `src/reporting/` | Compute risk using severity, CVSS, and EPSS, run compliance checks, and generate HTML and PDF reports. |
| `src/types.rs`, `src/error.rs`, `src/events.rs` | Define shared devices, ports, findings, topology, `ScanError`, and application events. |

The desktop pages are Dashboard, Scan, Topology, History, Baseline, and Settings. One-off work uses Iced `Task` values and scan events arrive through a subscription. The scan and IPC subscriptions batch device and finding events at 200 ms intervals. The scan subscription ends after delivering the terminal event. `src/ui/theme.rs` owns reusable styles and the dark palette. For the planned UI captures, see the [screenshot manifest](images/README.md).

The [workspace manifest](../Cargo.toml) is the dependency reference. The main components are Iced 0.13, Tokio, pnet and socket2 for networking, bundled rusqlite for storage, and serde for JSON. The app uses rfd for native file dialogs and tracing for structured logs.

Scan presents a risk overview, sortable device and finding lists, tabbed device details, and searchable logs. Host actions include IP copying, opening validated HTTP or HTTPS URLs, and exporting host data. Settings manages saved profiles, including discovery methods, timing templates, and web audit profiles.

## Scan lifecycle and resource limits

1. The UI validates inputs, presents the scan estimate when confirmation is required, and dispatches the scan command. The supported modes are `DiscoveryOnly`, `PortScanOnly`, `FullAudit`, and the single-host `RescanSelected` action.
2. The command creates a session and starts the bounded Tokio pipeline. Its stages expand targets, discover hosts, inspect ports, enrich results, build findings, and persist snapshots.
3. The persistence stage commits the device, ports, findings, and progress in one transaction before publishing the corresponding events. The coordinator waits for persistence to settle before recording the terminal status, progress, duration, and error when present. Cancelled or failed sessions can retain previously committed results.

`SharedScanState` keeps flags and counters in atomics and protects compound state with Tokio mutexes. Per-session watches coordinate cancellation and completion. `ScanSemaphores` bounds host, port, raw socket, and enrichment work. `src/scan_plan.rs` defines workload estimates, retries, stage-channel capacities of 16–64, and pipeline caps of 64 concurrent hosts and 256 concurrent ports. The UI keeps 200 log entries and the IPC ingress channel holds up to 1,024 events.

## Persistence and compatibility

The configuration directory is the `netsentinel` child of `dirs::config_dir()`. The local data directory below is relative to `dirs::data_local_dir()`.

| Location | Contents |
| --- | --- |
| Config directory / `profiles.json`, `current_settings.json` | Saved profiles and current settings. |
| Config directory / `scan_results.db` | ScanStore schema v4. Sessions, atomic device snapshots, ports, findings, history visibility, and analyst triage. |
| Config directory / `scan_history.json` | Legacy history retained for compatibility. |
| Config directory / `baselines.db` | Network snapshots for baseline comparison. |
| Local data directory / `com.netsentinel.app/cve-database.db` | Local CVE database initialized from the embedded snapshot. |
| Local data directory / `com.netsentinel.app/netsentinel-traffic.db` | Passive traffic flows and ARP alerts. |
| Cargo build output / `nmap_probes.bin` | Compiled service fingerprint data embedded in the binary. |

History merges SQLite session summaries with legacy JSON entries and shows the newest 100. Sessions left running without a terminal record appear as incomplete. Device details for SQLite sessions load through paginated queries. Hiding a SQLite session in History preserves its stored results. The scan store also persists known-device markers, host notes, and finding statuses such as New, Accepted Risk, False Positive, Fixed, and Needs Review. Keep migrations compatible with existing user data.

## Platforms and Nexus

The `ArpProvider` and `GatewayProvider` interfaces select platform adapters at compile time. Linux reads `/proc/net/arp` and `/proc/net/route`. Windows uses `arp -a` and `route print`. The existing macOS adapters use `arp -a` and `route -n get default`. See the [validation matrix](DEVELOPMENT.md#platform-validation) for which environments have been exercised.

TCP Connect uses ordinary sockets and ARP table discovery reads the system cache. Quick Start uses the selected adapter's IPv4 address and prefix. Guided IPv4 scans constrain supplemental discovery results to the selected CIDR and use its directed broadcast where applicable. Features that use raw sockets or datalink capture depend on OS permissions and available backends. Linux privilege detection checks root and `CAP_NET_RAW`. The UI reports capabilities and the scan pipeline uses fallbacks where supported. Treat these capabilities as platform-specific until verified. Background capture starts at application launch, selects an eligible interface, and currently receives no configured default gateway.

Nexus uses tonic and prost with the protobuf definitions in the `proto` submodule. `NexusIntercom` offers `StreamEvents` and `TriggerAction` over the Unix socket at `/tmp/nexus_central.sock`. Host-discovery and security-alert events are forwarded to Iced. Command triggers currently surface as UI status messages. The Nexus listener and its subscription compile on Unix. The essential Windows build runs without the Nexus listener or a packet capture driver. Windows transport work is tracked in the [roadmap](../AGENTS.md#native-release-roadmap).

## Capability status

| Status | Capabilities |
| --- | --- |
| Implemented | Guided profiles, input validation, scan estimates and confirmation, live progress, pause/resume/cancel, device and finding filters, analyst triage and host notes, baseline comparison, SQLite-backed history, and CSV/JSON exports. |
| Implemented with platform or coverage limits | Privilege-dependent scan methods, mDNS and NetBIOS resolution, service and OS fingerprinting, OUI vendor lookup, TLS metadata inspection, CVE matching, active checks, HTTP auditing, risk and compliance results, topology, and HTML/PDF reports. The topology page shows a refreshable summary and lists based on devices, gateway information, and the ARP cache. |
| Partial integrations | The IPv6 and ICMP discovery components remain outside the guided IPv4 scan workflow. Passive capture writes flows and alerts to SQLite. The desktop does not surface them yet. Nexus receives events over Unix sockets. TLS inspection uses `native-tls` with limited chain and cipher visibility. |
| Scaffolding and backlog | The scheduler runtime is a placeholder. Advanced reporting partially delegates to existing formats. Configurable report templates, a UI for CVE database updates, additional keyboard navigation, and SIEM export are candidates for later work. Cloud inventory, shared team data, and a REST API are longer-term ideas outside the initial release. |

The [native release roadmap](../AGENTS.md#native-release-roadmap) defines the current delivery order.
