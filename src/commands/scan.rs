//! Scan control commands.
//!
//! Provides `start_scan`, `stop_scan`, `pause_scan`, `resume_scan`, and
//! `get_scan_results` as plain async functions. The `start_scan` function
//! accepts an `UnboundedSender<AppEvent>` channel for streaming results
//! to the Iced UI, replacing Tauri's `app_handle.emit(...)` pattern.
//!
//! The scan engine is implemented as a bounded, multi-stage pipeline. All
//! producer tasks are owned by a coordinator that lets the storage stage
//! settle its writes before publishing completion. Concurrency is governed by
//! shared semaphores held in `SharedScanState`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::commands::scan_pipeline::{stage_persist, PipelineContext};
use crate::error::ScanError;
use crate::events::AppEvent;
use crate::network::timing::TimingTemplate;
use crate::network::{cidr, icmp, sanitize};
use crate::scan_plan::{
    safe_concurrency_defaults, ScanMode, DISCOVERY_CHANNEL_CAPACITY, ENRICH_CHANNEL_CAPACITY,
    FINDING_CHANNEL_CAPACITY, PORT_CHANNEL_CAPACITY, TARGET_CHANNEL_CAPACITY,
};
use crate::scan_store::{ScanSession, ScanStore, StoredScanConfig};
use crate::state::SharedScanState;
use crate::types::{Device, ScanResponse, ScanResultsResponse, ScanType};

/// Start a network scan.
///
/// Results are streamed to the UI via `event_tx`. The caller (Iced subscription)
/// receives `AppEvent` variants as the scan progresses.
#[allow(clippy::too_many_arguments)]
pub async fn start_scan(
    state: Arc<SharedScanState>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
    cidr: String,
    timeout_ms: u64,
    scan_ports: bool,
    ports: Vec<u16>,
    max_concurrent_hosts: Option<u32>,
    max_concurrent_ports: Option<u32>,
    discovery_methods: Option<Vec<String>>,
    retry_count: Option<u8>,
    scan_type: Option<ScanType>,
    timing_template: Option<TimingTemplate>,
    web_audit_profile: Option<crate::network::web_audit::WebAuditProfile>,
    run_active_checks: Option<bool>,
    scan_mode: Option<ScanMode>,
) -> Result<ScanResponse, ScanError> {
    // --- Input Validation ---
    let _validated_cidr = sanitize::validate_cidr(&cidr)?;
    let _validated_timeout = sanitize::validate_timeout_ms(timeout_ms)?;

    let mut effective_scan_type = scan_type.unwrap_or_default();
    let effective_timing = timing_template.unwrap_or_default();
    let effective_scan_mode = scan_mode.unwrap_or_default();
    if !effective_scan_mode.is_supported() {
        return Err(ScanError::InvalidInput(format!(
            "Unsupported scan mode: {}",
            effective_scan_mode
        )));
    }

    let skip_liveness_probe = matches!(
        effective_scan_mode,
        ScanMode::PortScanOnly | ScanMode::RescanSelected
    );
    let enable_port_scan = match effective_scan_mode {
        ScanMode::DiscoveryOnly => false,
        ScanMode::PortScanOnly | ScanMode::RescanSelected => true,
        ScanMode::FullAudit => scan_ports,
    };
    if !ports.is_empty() && enable_port_scan {
        sanitize::validate_ports(&ports)?;
    }
    let effective_ports = if enable_port_scan {
        if ports.is_empty() {
            crate::network::host_discovery::DEFAULT_PORTS.to_vec()
        } else {
            ports
        }
    } else {
        Vec::new()
    };
    let enable_enrichment = matches!(
        effective_scan_mode,
        ScanMode::FullAudit | ScanMode::RescanSelected
    );
    let enable_findings = matches!(
        effective_scan_mode,
        ScanMode::FullAudit | ScanMode::RescanSelected
    );

    // Helper closure to send log events
    let log_tx = event_tx.clone();
    let send_log = move |level: &str, message: &str, target: Option<&str>| {
        let _ = log_tx.send(AppEvent::ScanLog {
            level: level.to_string(),
            message: message.to_string(),
            target: target.map(|s| s.to_string()),
            timestamp: chrono::Utc::now().timestamp(),
        });
    };

    send_log("info", &format!("Validating CIDR: {}", cidr), None);

    // Validate CIDR
    let network = cidr::validate_cidr(&cidr)?;
    let total_hosts = network.size();

    send_log(
        "info",
        &format!("Scan target contains {} hosts", total_hosts),
        None,
    );

    // Reserve scan ownership before any await that could let another caller start.
    let (cancel_rx, completion_tx) = state.begin_scan().await?;
    let (started_tx, started_rx) = oneshot::channel();
    tokio::spawn(async move {
        let started_at = Instant::now();
        // Resolve settings parameters
        let (safe_hosts, safe_ports) =
            safe_concurrency_defaults(total_hosts as usize, effective_ports.len());
        let effective_max_concurrent = max_concurrent_hosts
            .map(|value| value as usize)
            .unwrap_or(safe_hosts)
            .min(safe_hosts);
        let effective_max_concurrent_ports = max_concurrent_ports
            .map(|value| value as usize)
            .unwrap_or(safe_ports)
            .min(safe_ports);
        let methods = discovery_methods
            .unwrap_or_else(|| vec!["arp".into(), "tcp_probe".into(), "icmp".into()]);
        let effective_retry_count = retry_count.unwrap_or(0);
        let scan_id = uuid::Uuid::new_v4().to_string();
        let setup_result = async {
            if *cancel_rx.borrow() || started_tx.is_closed() {
                return Err(ScanError::Cancelled);
            }

            // Verify privileges for raw scan types before starting.
            let requires_raw_socket = matches!(
                effective_scan_type,
                ScanType::Syn
                    | ScanType::Fin
                    | ScanType::Xmas
                    | ScanType::Null
                    | ScanType::Udp
                    | ScanType::Sctp
            );

            if requires_raw_socket {
                let priv_status =
                    tokio::task::spawn_blocking(crate::network::privileges::check_system_privileges)
                        .await
                        .map_err(|e| ScanError::Internal(format!("Privilege check task failed: {}", e)))?;

                match effective_scan_type {
                    ScanType::Syn | ScanType::Fin | ScanType::Xmas | ScanType::Null => {
                        if !priv_status.syn_scan_available && !priv_status.fin_xmas_null_available {
                            send_log(
                                "warn",
                                &format!(
                                    "{} scan is unavailable. Falling back to TCP Connect.",
                                    effective_scan_type
                                ),
                                None,
                            );
                            effective_scan_type = ScanType::Connect;
                        }
                    }
                    ScanType::Udp => {
                        if !priv_status.udp_scan_available {
                            send_log(
                                "warn",
                                "Raw UDP scanning is unavailable. Falling back to basic UDP for all hosts.",
                                None,
                            );
                        }
                    }
                    ScanType::Sctp => {
                        #[cfg(windows)]
                        return Err(ScanError::InvalidInput(
                            "SCTP INIT scanning is unavailable in this Windows build.".to_string(),
                        ));

                        #[cfg(unix)]
                        if !priv_status.sctp_scan_available {
                            send_log(
                                "error",
                                "SCTP INIT scan requires root/Administrator/CAP_NET_RAW privileges.",
                                None,
                            );
                            return Err(ScanError::ElevatedPrivilegesRequired(
                                "SCTP INIT scan requires elevated privileges".to_string(),
                            ));
                        }
                    }
                    ScanType::Connect => {}
                }
            }

            if *cancel_rx.borrow() || started_tx.is_closed() {
                return Err(ScanError::Cancelled);
            }

            let config_dir = crate::commands::settings::get_config_dir()?;
            let scan_store = ScanStore::new(config_dir);
            state.reset_for_new_scan().await;
            state.set_total_hosts(total_hosts);
            state.set_current_scan_id(Some(scan_id.clone())).await;
            state
                .configure_semaphores(effective_max_concurrent, effective_max_concurrent_ports)
                .await;

            scan_store
                .create_history_session(ScanSession {
                    id: scan_id.clone(),
                    cidr: cidr.clone(),
                    total_hosts,
                    started_at: chrono::Utc::now().timestamp(),
                    config: StoredScanConfig {
                        timeout_ms,
                        scan_ports: enable_port_scan,
                        ports: effective_ports.clone(),
                        max_concurrent_hosts,
                        max_concurrent_ports,
                        discovery_methods: Some(methods.clone()),
                        retry_count,
                        scan_type: scan_type_label(&effective_scan_type).to_string(),
                        timing_template: Some(format!("{:?}", effective_timing)),
                        web_audit_enabled: web_audit_profile.is_some(),
                        active_checks_enabled: run_active_checks.unwrap_or(false),
                    },
                })
                .await?;

            Ok(scan_store)
        }
        .await;
        let scan_store = match setup_result {
            Ok(store) => store,
            Err(error) => {
                state.finish_scan().await;
                let completion = if matches!(error, ScanError::Cancelled) {
                    Ok(())
                } else {
                    Err(error.clone())
                };
                completion_tx.send_replace(Some(completion));
                let _ = started_tx.send(Err(error));
                return;
            }
        };

        let (pause_tx, pause_rx) = watch::channel(state.is_paused());
        send_log(
        "info",
        &format!(
            "Scan started (mode: {}, methods: {:?}, max_hosts: {}, max_ports: {}, retries: {}, type: {:?}, timing: {:?})",
            effective_scan_mode, methods, effective_max_concurrent, effective_max_concurrent_ports, effective_retry_count, effective_scan_type, effective_timing
        ),
        None,
    );

        // Clone the shared semaphores into the pipeline context.
        let (host_sem, port_sem, raw_sem, enrich_sem) = {
            let semaphores = state.semaphores.lock().await;
            (
                semaphores.host_semaphore.clone(),
                semaphores.port_semaphore.clone(),
                semaphores.raw_socket_semaphore.clone(),
                semaphores.enrichment_semaphore.clone(),
            )
        };

        // Create PipelineContext
        let ctx = Arc::new(PipelineContext {
            state,
            scan_store,
            scan_id: scan_id.clone(),
            event_tx,
            timeout_ms,
            host_semaphore: host_sem,
            port_semaphore: port_sem,
            raw_socket_semaphore: raw_sem,
            enrichment_semaphore: enrich_sem,
            pause_rx,
            cancel_rx,
        });

        // Connect stages via bounded channels
        let (target_tx, target_rx) = mpsc::channel(TARGET_CHANNEL_CAPACITY);
        let (discovery_tx, discovery_rx) = mpsc::channel(DISCOVERY_CHANNEL_CAPACITY);
        let (port_tx, port_rx) = mpsc::channel(PORT_CHANNEL_CAPACITY);
        let (enrich_tx, enrich_rx) = mpsc::channel(ENRICH_CHANNEL_CAPACITY);
        let (finding_tx, finding_rx) = mpsc::channel(FINDING_CHANNEL_CAPACITY);

        let started = started_tx.send(Ok(ScanResponse {
            scan_id,
            status: "started".to_string(),
            scan_type: effective_scan_type.clone(),
        }));
        if started.is_err() {
            let _ = ctx.state.request_stop().await;
        }

        let mut producers = JoinSet::new();
        let pause_bridge = tokio::spawn(bridge_pause_state(ctx.state.clone(), pause_tx));

        if !*ctx.cancel_rx.borrow() {
            producers.spawn(crate::commands::scan_pipeline::stage_target_stream(
                ctx.clone(),
                cidr.clone(),
                target_tx,
            ));
            producers.spawn(crate::commands::scan_pipeline::stage_host_discovery(
                ctx.clone(),
                cidr,
                methods,
                effective_retry_count,
                skip_liveness_probe,
                target_rx,
                discovery_tx,
            ));
            producers.spawn(crate::commands::scan_pipeline::stage_port_scan(
                ctx.clone(),
                effective_ports,
                effective_scan_type,
                effective_timing,
                discovery_rx,
                port_tx,
            ));
            producers.spawn(crate::commands::scan_pipeline::stage_enrichment(
                ctx.clone(),
                enable_enrichment,
                web_audit_profile.filter(|_| enable_enrichment),
                enable_enrichment && run_active_checks.unwrap_or(false),
                port_rx,
                enrich_tx,
            ));
            producers.spawn(crate::commands::scan_pipeline::stage_finding_gen(
                ctx.clone(),
                enable_findings,
                enrich_rx,
                finding_tx,
            ));
        }

        let result = persist_pipeline(ctx.clone(), total_hosts, finding_rx, producers).await;
        pause_bridge.abort();
        let duration_ms = started_at.elapsed().as_millis() as u64;
        let (event, completion) =
            stage_persist::complete_persistence(&ctx, total_hosts, duration_ms, result).await;
        ctx.state.finish_scan().await;
        let _ = ctx.event_tx.send(event);
        completion_tx.send_replace(Some(completion));
    });

    started_rx
        .await
        .map_err(|_| ScanError::Internal("Scan ended during startup".to_string()))?
}

async fn bridge_pause_state(state: Arc<SharedScanState>, pause_tx: watch::Sender<bool>) {
    let mut last_paused = *pause_tx.borrow();
    loop {
        let paused = state.is_paused();
        if paused != last_paused {
            pause_tx.send_replace(paused);
            last_paused = paused;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn persist_pipeline(
    ctx: Arc<PipelineContext>,
    total_hosts: u32,
    finding_rx: mpsc::Receiver<(Device, Vec<crate::network::cve::CveMatch>)>,
    mut producers: JoinSet<Result<(), ScanError>>,
) -> Result<(), ScanError> {
    let persistence = stage_persist::stage_persistence_ui(ctx.clone(), total_hosts, finding_rx);
    tokio::pin!(persistence);
    let mut cancel_rx = ctx.cancel_rx.clone();
    let mut persistence_done = false;

    let result = loop {
        if persistence_done && producers.is_empty() {
            break Ok(());
        }

        tokio::select! {
            () = async { let _ = cancel_rx.wait_for(|cancelled| *cancelled).await; } => {
                producers.abort_all();
                break if persistence_done {
                    Err(ScanError::Cancelled)
                } else {
                    persistence.await.and(Err(ScanError::Cancelled))
                };
            },
            result = &mut persistence, if !persistence_done => match result {
                Ok(()) => persistence_done = true,
                Err(error) => break Err(error),
            },
            joined = producers.join_next(), if !producers.is_empty() => {
                let error = match joined {
                    Some(Ok(Err(error))) => error,
                    Some(Err(error)) => ScanError::Internal(format!("Scan stage failed: {}", error)),
                    _ => continue,
                };
                // Wake the persistence stage if paused. Always let an active SQLite
                // transaction settle before closing the session.
                let _ = ctx.state.request_stop().await;
                producers.abort_all();
                if !persistence_done {
                    if let Err(persistence_error) = persistence.await {
                        if persistence_error != ScanError::Cancelled {
                            break Err(persistence_error);
                        }
                    }
                }
                break Err(error);
            },
        }
    };

    producers.abort_all();
    while producers.join_next().await.is_some() {}
    result
}

/// Request cancellation and wait for the scan coordinator to settle persistence.
pub async fn stop_scan(
    state: Arc<SharedScanState>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
) -> Result<(), ScanError> {
    let mut completion = state.request_stop().await?;
    let _ = event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: "Stop scan requested".to_string(),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });

    let result = completion
        .wait_for(Option::is_some)
        .await
        .map_err(|_| ScanError::Internal("Scan ended before reporting completion".to_string()))?
        .clone();
    result.unwrap_or_else(|| Err(ScanError::Internal("Missing scan completion".to_string())))
}

/// Pause an ongoing scan.
pub async fn pause_scan(
    state: Arc<SharedScanState>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
) -> Result<(), ScanError> {
    let _ = event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: "Pause scan requested".to_string(),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });

    if !state.is_running() {
        let _ = event_tx.send(AppEvent::ScanLog {
            level: "warn".to_string(),
            message: "No scan running to pause".to_string(),
            target: None,
            timestamp: chrono::Utc::now().timestamp(),
        });
        return Err(ScanError::NotRunning);
    }

    state.set_paused(true);

    let _ = event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: "Scan paused".to_string(),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });

    Ok(())
}

/// Resume a paused scan.
pub async fn resume_scan(
    state: Arc<SharedScanState>,
    event_tx: mpsc::UnboundedSender<AppEvent>,
) -> Result<(), ScanError> {
    let _ = event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: "Resume scan requested".to_string(),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });

    if !state.is_running() {
        let _ = event_tx.send(AppEvent::ScanLog {
            level: "warn".to_string(),
            message: "No scan running to resume".to_string(),
            target: None,
            timestamp: chrono::Utc::now().timestamp(),
        });
        return Err(ScanError::NotRunning);
    }

    state.set_paused(false);

    let _ = event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: "Scan resumed".to_string(),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });

    Ok(())
}

/// Get current scan results.
pub async fn get_scan_results(
    state: Arc<SharedScanState>,
) -> Result<ScanResultsResponse, ScanError> {
    let devices = state.get_devices().await;
    let scanned = state.get_scanned_count();
    let total = state.get_total_hosts();

    Ok(ScanResultsResponse {
        devices,
        scanned_count: scanned,
        total_hosts: total,
    })
}

#[allow(dead_code)]
/// Attempt ICMP ping sweep discovery.
///
/// Checks privileges first, then runs an ICMP sweep. Returns the list of
/// devices that responded to ICMP Echo Requests.
///
/// # Errors
/// - `ScanError::PermissionDenied` if the process lacks raw socket privileges
/// - `ScanError::NetworkError` if the ICMP sweep encounters a fatal error
async fn try_icmp_discovery(
    ips: &[IpAddr],
    timeout_ms: u64,
    max_concurrent: usize,
    event_tx: mpsc::UnboundedSender<AppEvent>,
) -> Result<Vec<Device>, ScanError> {
    // Check privileges before attempting ICMP
    icmp::check_icmp_privileges()?;

    // Run ICMP ping sweep
    let devices = icmp::icmp_ping_sweep(ips.to_vec(), timeout_ms, max_concurrent, event_tx).await?;

    Ok(devices)
}

fn scan_type_label(scan_type: &ScanType) -> &'static str {
    match scan_type {
        ScanType::Connect => "connect",
        ScanType::Syn => "syn",
        ScanType::Fin => "fin",
        ScanType::Xmas => "xmas",
        ScanType::Null => "null",
        ScanType::Udp => "udp",
        ScanType::Sctp => "sctp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::cve::CveMatch;
    use crate::scan_store::ScanSessionStatus;
    use crate::state::scan_state::ScanCompletion;

    async fn persistence_fixture(
        path: &std::path::Path,
        cidr: &str,
        total_hosts: u32,
    ) -> (
        Arc<PipelineContext>,
        mpsc::UnboundedReceiver<AppEvent>,
        watch::Sender<bool>,
        watch::Sender<ScanCompletion>,
    ) {
        let state = Arc::new(SharedScanState::new());
        let (cancel_rx, completion_tx) = state.begin_scan().await.expect("reserve session");
        let (pause_tx, pause_rx) = watch::channel(true);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let scan_store = ScanStore::new(path.to_path_buf());
        let scan_id = "persistence-test".to_string();
        scan_store
            .create_history_session(ScanSession {
                id: scan_id.clone(),
                cidr: cidr.to_string(),
                total_hosts,
                config: StoredScanConfig::default(),
                started_at: 1,
            })
            .await
            .expect("create session");
        let (host_semaphore, port_semaphore, raw_socket_semaphore, enrichment_semaphore) = {
            let semaphores = state.semaphores.lock().await;
            (
                semaphores.host_semaphore.clone(),
                semaphores.port_semaphore.clone(),
                semaphores.raw_socket_semaphore.clone(),
                semaphores.enrichment_semaphore.clone(),
            )
        };
        let ctx = Arc::new(PipelineContext {
            state,
            scan_store,
            scan_id,
            event_tx,
            timeout_ms: 100,
            host_semaphore,
            port_semaphore,
            raw_socket_semaphore,
            enrichment_semaphore,
            pause_rx,
            cancel_rx,
        });
        (ctx, event_rx, pause_tx, completion_tx)
    }

    #[tokio::test]
    async fn tcp_inventory_reopens_with_the_committed_open_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local test endpoint");
        let port = listener.local_addr().expect("test endpoint address").port();
        let directory = tempfile::tempdir().expect("temporary scan store");
        let (ctx, _events, pause_tx, _completion) =
            persistence_fixture(directory.path(), "127.0.0.1/32", 1).await;
        pause_tx.send_replace(false);

        let (device_tx, device_rx) = mpsc::channel(1);
        let (port_tx, mut port_rx) = mpsc::channel(1);
        device_tx
            .send(Device::new("127.0.0.1".to_string()))
            .await
            .expect("queue test target");
        drop(device_tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            crate::commands::scan_pipeline::stage_port_scan(
                ctx.clone(),
                vec![port],
                ScanType::Connect,
                TimingTemplate::default(),
                device_rx,
                port_tx,
            ),
        )
        .await
        .expect("scan completes within timeout")
        .expect("scan test endpoint");
        let device = port_rx.recv().await.expect("scanned device");
        assert!(device.ports.iter().any(|result| {
            result.number == port && result.state == crate::types::PortState::Open
        }));

        let (result_tx, result_rx) = mpsc::channel(1);
        ctx.state.increment_scanned();
        result_tx
            .send((device, Vec::new()))
            .await
            .expect("queue snapshot");
        drop(result_tx);
        stage_persist::stage_persistence_ui(ctx.clone(), 1, result_rx)
            .await
            .expect("persist snapshot");
        let (_, result) = stage_persist::complete_persistence(&ctx, 1, 10, Ok(())).await;
        result.expect("finalize inventory");

        let reopened = ScanStore::new(directory.path().to_owned());
        let sessions = reopened
            .list_history_sessions(1)
            .await
            .expect("reopen history");
        assert_eq!(sessions[0].status, ScanSessionStatus::Completed);
        let stored = reopened
            .get_device(ctx.scan_id.clone(), "127.0.0.1".to_string())
            .await
            .expect("load stored endpoint")
            .expect("endpoint exists");
        assert_eq!(stored.ports[0].number, port);
        assert_eq!(stored.ports[0].state, crate::types::PortState::Open);
    }

    #[tokio::test]
    async fn concurrent_stop_requests_wait_for_paused_session_to_be_saved() {
        let directory = tempfile::tempdir().expect("temporary scan store");
        let (ctx, mut events, pause_tx, completion_tx) =
            persistence_fixture(directory.path(), "192.0.2.0/30", 4).await;
        let (device_tx, device_rx) = mpsc::channel::<(Device, Vec<CveMatch>)>(2);
        pause_tx.send_replace(false);
        ctx.state.increment_scanned();
        device_tx
            .send((Device::new("192.0.2.1".to_string()), Vec::new()))
            .await
            .expect("send first device");

        let coordinator = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let result = persist_pipeline(ctx.clone(), 4, device_rx, JoinSet::new()).await;
                let (event, completion) =
                    stage_persist::complete_persistence(&ctx, 4, 20, result).await;
                ctx.state.finish_scan().await;
                let _ = ctx.event_tx.send(event);
                completion_tx.send_replace(Some(completion));
            }
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(event) = events.recv().await {
                if matches!(event, AppEvent::DeviceFound(_)) {
                    return;
                }
            }
        })
        .await
        .expect("first device committed");

        pause_tx.send_replace(true);
        device_tx
            .send((Device::new("192.0.2.2".to_string()), Vec::new()))
            .await
            .expect("send paused device");
        let (first, second) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                stop_scan(ctx.state.clone(), ctx.event_tx.clone()),
                stop_scan(ctx.state.clone(), ctx.event_tx.clone()),
            )
        })
        .await
        .expect("stop completes while paused");
        first.expect("first stop");
        second.expect("second stop");
        coordinator.await.expect("coordinator");

        let sessions = ScanStore::new(directory.path().to_path_buf())
            .list_history_sessions(10)
            .await
            .expect("reopen history");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].status, ScanSessionStatus::Cancelled);
        assert_eq!(sessions[0].scanned_hosts, 1);
        assert_eq!(sessions[0].device_count, 1);

        let mut completions = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let AppEvent::ScanComplete {
                status,
                device_count,
                ..
            } = event
            {
                completions.push((status, device_count));
            }
        }
        assert_eq!(completions, vec![("cancelled".to_string(), 1)]);
        assert!(!ctx.state.is_running());
    }

    #[tokio::test]
    async fn incomplete_target_count_is_saved_as_an_error() {
        let directory = tempfile::tempdir().expect("temporary scan store");
        let (ctx, _, _, _) = persistence_fixture(directory.path(), "192.0.2.0/30", 4).await;
        ctx.state.increment_scanned();

        let (event, finalized) = stage_persist::complete_persistence(&ctx, 4, 10, Ok(())).await;
        finalized.expect("save terminal status");
        assert!(matches!(
            event,
            AppEvent::ScanComplete { status, error_message: Some(message), .. }
                if status == "error" && message.contains("1 of 4")
        ));
        let sessions = ctx
            .scan_store
            .list_history_sessions(10)
            .await
            .expect("read session");
        assert_eq!(sessions[0].status, ScanSessionStatus::Error);
        assert_eq!(sessions[0].scanned_hosts, 1);
    }

    #[tokio::test]
    async fn finalization_failure_is_visible_without_claiming_completion() {
        let directory = tempfile::tempdir().expect("temporary scan store");
        let (ctx, _, _, _) = persistence_fixture(directory.path(), "192.0.2.0/30", 4).await;
        {
            let connection = rusqlite::Connection::open(directory.path().join("scan_results.db"))
                .expect("open scan store for fault injection");
            connection
                .execute_batch(
                    "CREATE TRIGGER reject_completion BEFORE UPDATE OF status ON scan_sessions
                     BEGIN SELECT RAISE(ABORT, 'test finalization failure'); END;",
                )
                .expect("force terminal write failure");
        }

        let (event, finalized) = stage_persist::complete_persistence(&ctx, 4, 10, Ok(())).await;
        assert!(finalized.is_err());
        assert!(matches!(
            event,
            AppEvent::ScanComplete { status, device_count: 0, error_message: Some(message), .. }
                if status == "error" && message.contains("test finalization failure")
        ));
        let sessions = ctx
            .scan_store
            .list_history_sessions(10)
            .await
            .expect("read session");
        assert_eq!(sessions[0].status, ScanSessionStatus::Running);
        assert_eq!(sessions[0].completed_at, None);
    }
}
