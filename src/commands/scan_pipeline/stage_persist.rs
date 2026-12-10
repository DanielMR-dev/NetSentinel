use std::sync::Arc;
use tokio::sync::mpsc;

use super::context::{emit_stage_lifecycle, wait_if_paused, PipelineContext};
use crate::error::ScanError;
use crate::events::AppEvent;
use crate::network::cve::CveMatch;
use crate::scan_store::ScanSessionStatus;
use crate::types::Device;

/// Commit finalized results before publishing them to the scan state or UI.
pub async fn stage_persistence_ui(
    ctx: Arc<PipelineContext>,
    total_hosts: u32,
    mut in_rx: mpsc::Receiver<(Device, Vec<CveMatch>)>,
) -> Result<(), ScanError> {
    let mut pause_rx = ctx.pause_rx.clone();
    let mut cancel_rx = ctx.cancel_rx.clone();
    emit_stage_lifecycle(ctx.as_ref(), "persist", "started");

    loop {
        if *cancel_rx.borrow() {
            return Err(ScanError::Cancelled);
        }

        let (device, cve_matches) = tokio::select! {
            biased;
            _ = cancel_rx.changed() => return Err(ScanError::Cancelled),
            item = in_rx.recv() => match item {
                Some(item) => item,
                None => return Ok(()),
            },
        };

        tokio::select! {
            biased;
            _ = cancel_rx.changed() => return Err(ScanError::Cancelled),
            () = wait_if_paused(&mut pause_rx) => {}
        }
        if *cancel_rx.borrow() {
            return Err(ScanError::Cancelled);
        }

        // Once started, let the write settle even if a cancellation is requested.
        let scanned_hosts = ctx.state.get_scanned_count().min(total_hosts);
        let count = ctx
            .scan_store
            .persist_device_snapshot(ctx.scan_id.clone(), device.clone(), scanned_hosts)
            .await
            .map_err(|error| {
                ScanError::ScanStoreError(format!("Could not save device {}: {}", device.ip, error))
            })?;
        ctx.state.add_device(device.clone()).await;
        ctx.state.set_persisted_device_count(count);

        if !device.findings.is_empty() {
            let _ = ctx
                .event_tx
                .send(AppEvent::FindingsDiscovered(device.findings.clone()));
        }
        for cve in cve_matches {
            let _ = ctx.event_tx.send(AppEvent::CveAlert(cve));
        }
        let _ = ctx.event_tx.send(AppEvent::DeviceFound(device));
    }
}

pub(in crate::commands) async fn complete_persistence(
    ctx: &PipelineContext,
    total_hosts: u32,
    duration_ms: u64,
    result: Result<(), ScanError>,
) -> (AppEvent, Result<(), ScanError>) {
    let cancelled = ctx.state.begin_finalization().await;
    let scanned_hosts = ctx.state.get_scanned_count().min(total_hosts);
    let (mut status, mut error_message) = match &result {
        Err(ScanError::Cancelled) => (ScanSessionStatus::Cancelled, None),
        Err(error) => (ScanSessionStatus::Error, Some(error.to_string())),
        Ok(()) if cancelled => (ScanSessionStatus::Cancelled, None),
        Ok(()) if scanned_hosts < total_hosts => (
            ScanSessionStatus::Error,
            Some(format!(
                "Scan ended after processing {scanned_hosts} of {total_hosts} targets."
            )),
        ),
        Ok(()) => (ScanSessionStatus::Completed, None),
    };

    let finalized = ctx
        .scan_store
        .finalize_history_session(
            ctx.scan_id.clone(),
            status,
            scanned_hosts,
            duration_ms,
            error_message.clone(),
        )
        .await;

    match &finalized {
        Ok(count) => ctx.state.set_persisted_device_count(*count),
        Err(error) => {
            status = ScanSessionStatus::Error;
            let message = format!("Could not finalize scan in storage: {}", error);
            error_message = Some(match error_message {
                Some(original) => format!("{}. {}", original, message),
                None => message,
            });
        }
    }
    if let Some(message) = &error_message {
        tracing::error!(scan_id = %ctx.scan_id, %message, "Scan ended with an error");
        let _ = ctx.event_tx.send(AppEvent::ScanLog {
            level: "error".to_string(),
            message: message.clone(),
            target: None,
            timestamp: chrono::Utc::now().timestamp(),
        });
    }
    emit_stage_lifecycle(ctx, "persist", status.as_str());
    let _ = ctx.event_tx.send(AppEvent::ScanProgress {
        scanned: scanned_hosts,
        total: total_hosts,
        current_target: String::new(),
    });

    let completion = AppEvent::ScanComplete {
        scan_id: ctx.scan_id.clone(),
        device_count: ctx.state.get_persisted_device_count(),
        duration_ms,
        status: status.as_str().to_string(),
        error_message,
        devices: ctx.state.get_devices().await,
    };
    (completion, finalized.map(|_| ()))
}
