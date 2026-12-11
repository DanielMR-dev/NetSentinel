use super::context::{emit_stage_lifecycle, wait_if_paused, PipelineContext};
use crate::error::ScanError;
use crate::events::AppEvent;
use crate::network::cidr;
use crate::network::host_discovery::{check_host_alive_with_retry, reverse_dns_lookup};
use crate::network::oui;
use crate::types::{Device, DeviceStatus};
use ipnetwork::Ipv4Network;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const PROGRESS_INTERVAL: u32 = 10;

enum DiscoveryTaskResult {
    Passive(Vec<Device>),
    Active(Option<Device>, IpAddr),
}

fn directed_broadcast(network: Ipv4Network) -> Option<Ipv4Addr> {
    (network.prefix() < 31).then(|| network.broadcast())
}

fn retains_scoped_device(network: Ipv4Network, device: &Device) -> bool {
    device
        .ip
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| network.contains(ip))
}

async fn emit_discovery_result(
    task_res: DiscoveryTaskResult,
    ctx: &PipelineContext,
    emitted_ips: &mut HashSet<IpAddr>,
    out_tx: &mpsc::Sender<Device>,
    total_hosts: u32,
) -> Result<(), ()> {
    match task_res {
        DiscoveryTaskResult::Passive(devices) => {
            for device in devices {
                if let Ok(ip) = device.ip.parse::<IpAddr>() {
                    if emitted_ips.insert(ip) && out_tx.send(device).await.is_err() {
                        return Err(());
                    }
                }
            }
        }
        DiscoveryTaskResult::Active(maybe_device, ip) => {
            let current = ctx.state.scanned_count.fetch_add(1, Ordering::SeqCst) + 1;

            if current % PROGRESS_INTERVAL == 0 || current == 1 {
                let _ = ctx.event_tx.send(AppEvent::ScanLog {
                    level: "debug".to_string(),
                    message: format!("Scanning {} ({}/{})", ip, current, total_hosts),
                    target: Some(ip.to_string()),
                    timestamp: chrono::Utc::now().timestamp(),
                });
            }

            if current % PROGRESS_INTERVAL == 0 || current == total_hosts {
                let _ = ctx.event_tx.send(AppEvent::ScanProgress {
                    scanned: current,
                    total: total_hosts,
                    current_target: ip.to_string(),
                });
            }

            if let Some(device) = maybe_device {
                if emitted_ips.insert(ip) {
                    let _ = ctx.event_tx.send(AppEvent::ScanLog {
                        level: "info".to_string(),
                        message: format!("Host found: {}", ip),
                        target: Some(ip.to_string()),
                        timestamp: chrono::Utc::now().timestamp(),
                    });
                    if out_tx.send(device).await.is_err() {
                        return Err(());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Stage 2: Host Discovery
/// Discovers live hosts using configured methods. Runs supplemental IPv4 resolution (NetBIOS, mDNS)
/// in parallel, and processes targets from the input channel via active TCP pings (or direct
/// pass-through when `skip_liveness_probe` is set).
pub async fn stage_host_discovery(
    ctx: Arc<PipelineContext>,
    cidr_str: String,
    discovery_methods: Vec<String>,
    retry_count: u8,
    skip_liveness_probe: bool,
    mut in_rx: mpsc::Receiver<IpAddr>,
    out_tx: mpsc::Sender<Device>,
) -> Result<(), ScanError> {
    let mut join_set = JoinSet::new();
    let mut pause_rx = ctx.pause_rx.clone();
    let mut cancel_rx = ctx.cancel_rx.clone();
    let mut emitted_ips = HashSet::new();

    let use_arp = discovery_methods.iter().any(|m| m == "arp");
    let total_hosts = ctx.state.get_total_hosts();

    let mode_desc = if skip_liveness_probe {
        "direct target pass-through (liveness probe skipped)"
    } else {
        "active + passive host discovery"
    };

    let _ = ctx.event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: format!(
            "Starting host discovery stage: {} (max {} concurrent, {} retries)",
            mode_desc,
            ctx.host_semaphore.available_permits(),
            retry_count
        ),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });
    emit_stage_lifecycle(ctx.as_ref(), "discovery", "started");

    // Spawn passive/supplementary discovery task only during full discovery sweeps
    if use_arp && !skip_liveness_probe {
        let network = cidr::validate_cidr(&cidr_str)?;
        join_set.spawn(async move {
            let mut passive_devices = Vec::new();

            // 1. NetBIOS discovery
            if let Some(bcast) = directed_broadcast(network) {
                if let Ok(nbns_devs) = crate::network::mdns_netbios::discover_netbios(bcast).await {
                    passive_devices.extend(nbns_devs);
                }
            }

            // 2. mDNS discovery
            if let Ok(mdns_devs) = crate::network::mdns_netbios::discover_mdns().await {
                passive_devices.extend(mdns_devs);
            }

            passive_devices.retain(|device| retains_scoped_device(network, device));
            Ok::<DiscoveryTaskResult, ScanError>(DiscoveryTaskResult::Passive(passive_devices))
        });
    }

    loop {
        tokio::select! {
            // Immediate cancellation check
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    join_set.abort_all();
                    return Err(ScanError::Cancelled);
                }
            }

            // Process finished sub-tasks
            Some(res) = join_set.join_next(), if !join_set.is_empty() => {
                if let Ok(Ok(task_res)) = res {
                    if emit_discovery_result(
                        task_res,
                        ctx.as_ref(),
                        &mut emitted_ips,
                        &out_tx,
                        total_hosts,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            }

            // Read next IP from Target Stream Stage
            maybe_ip = in_rx.recv() => {
                let ip = match maybe_ip {
                    Some(ip) => ip,
                    None => {
                        while let Some(res) = join_set.join_next().await {
                            if let Ok(Ok(task_res)) = res {
                                let _ = emit_discovery_result(
                                    task_res,
                                    ctx.as_ref(),
                                    &mut emitted_ips,
                                    &out_tx,
                                    total_hosts,
                                )
                                .await;
                            }
                        }
                        if *cancel_rx.borrow() {
                            join_set.abort_all();
                            return Err(ScanError::Cancelled);
                        }
                        break;
                    }
                };

                wait_if_paused(&mut pause_rx).await;

                if *cancel_rx.borrow() {
                    join_set.abort_all();
                    return Err(ScanError::Cancelled);
                }

                // Acquire host semaphore permit before spawning
                let sem_permit = ctx.host_semaphore.clone().acquire_owned().await;

                join_set.spawn(async move {
                    let _permit = sem_permit; // Hold permit during check

                    let is_alive = if skip_liveness_probe {
                        true
                    } else {
                        check_host_alive_with_retry(ip, retry_count as u32).await
                    };
                    if is_alive {
                        let mut device = Device::new(ip.to_string());
                        device.status = if skip_liveness_probe {
                            DeviceStatus::Unknown
                        } else {
                            DeviceStatus::Online
                        };

                        // Try to get MAC address from ARP cache
                        let provider = crate::network::platform::create_arp_provider();
                        if let Some(mac) = provider.get_mac_for_ip(&ip.to_string()).await {
                            let vendor = oui::lookup_vendor(&mac);
                            device = device.with_mac(mac).with_vendor(vendor);
                        }

                        // Attempt reverse DNS
                        if let Some(hostname) = reverse_dns_lookup(&ip.to_string()).await {
                            device = device.with_hostname(Some(hostname));
                        }

                        Ok::<DiscoveryTaskResult, ScanError>(DiscoveryTaskResult::Active(Some(device), ip))
                    } else {
                        Ok::<DiscoveryTaskResult, ScanError>(DiscoveryTaskResult::Active(None, ip))
                    }
                });
            }

        }
    }

    let _ = ctx.event_tx.send(AppEvent::ScanLog {
        level: "info".to_string(),
        message: format!(
            "Host discovery stage complete. Found {} devices.",
            emitted_ips.len()
        ),
        target: None,
        timestamp: chrono::Utc::now().timestamp(),
    });
    emit_stage_lifecycle(
        ctx.as_ref(),
        "discovery",
        &format!("complete_found_{}", emitted_ips.len()),
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplemental_discovery_stays_within_the_selected_ipv4_subnet() {
        let network = "192.0.2.0/25".parse().expect("test network");
        assert_eq!(
            directed_broadcast(network),
            Some(Ipv4Addr::new(192, 0, 2, 127))
        );
        assert!(retains_scoped_device(
            network,
            &Device::new("192.0.2.25".into())
        ));
        assert!(!retains_scoped_device(
            network,
            &Device::new("192.0.2.225".into())
        ));
        assert!(!retains_scoped_device(
            network,
            &Device::new("2001:db8::1".into())
        ));
        assert_eq!(
            directed_broadcast("192.0.2.0/31".parse().expect("test network")),
            None
        );
    }
}
