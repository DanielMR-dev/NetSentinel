//! Command wrappers for SQLite-backed scan result persistence.

use crate::commands::settings::get_config_dir;
use crate::error::ScanError;
use crate::network::sanitize;
use crate::scan_store::{
    clamp_limit, FindingSummary, Page, ScanSession, ScanSessionStatus, ScanSessionSummary,
    ScanStore, StoredDeviceSummary,
};
use crate::types::{Device, Finding, FindingSeverity, FindingStatus, Port, TriageSnapshot};

const MAX_HOST_NOTE_LEN: usize = 10_000;

fn create_scan_store() -> Result<ScanStore, ScanError> {
    Ok(ScanStore::new(get_config_dir()?))
}

pub async fn initialize_scan_store() -> Result<(), ScanError> {
    create_scan_store()?.initialize().await
}

pub async fn create_scan_session(session: ScanSession) -> Result<String, ScanError> {
    let _id = sanitize::validate_id(&session.id)?;
    let _cidr = sanitize::validate_cidr(&session.cidr)?;
    if session.total_hosts == 0 {
        return Err(ScanError::InvalidInput(
            "Scan session total_hosts must be greater than zero".to_string(),
        ));
    }
    create_scan_store()?.create_scan_session(session).await
}

pub async fn upsert_scan_device(scan_id: String, device: Device) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    if device.ip.trim().is_empty() {
        return Err(ScanError::InvalidInput(
            "Cannot persist device without an IP address".to_string(),
        ));
    }
    create_scan_store()?.upsert_device(scan_id, device).await
}

pub async fn upsert_scan_port(
    scan_id: String,
    device_ip: String,
    port: Port,
) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    if device_ip.trim().is_empty() {
        return Err(ScanError::InvalidInput(
            "Cannot persist port without a device IP address".to_string(),
        ));
    }
    create_scan_store()?
        .upsert_port(scan_id, device_ip, port)
        .await
}

pub async fn insert_scan_finding(scan_id: String, finding: Finding) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    if finding.id.trim().is_empty() || finding.ip.trim().is_empty() {
        return Err(ScanError::InvalidInput(
            "Cannot persist finding without an ID and IP address".to_string(),
        ));
    }
    create_scan_store()?.insert_finding(scan_id, finding).await
}

pub async fn update_scan_progress(
    scan_id: String,
    scanned_hosts: u32,
    total_hosts: u32,
) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    if total_hosts == 0 {
        return Err(ScanError::InvalidInput(
            "Scan progress total_hosts must be greater than zero".to_string(),
        ));
    }
    create_scan_store()?
        .update_progress(scan_id, scanned_hosts.min(total_hosts), total_hosts)
        .await
}

pub async fn complete_scan_session(
    scan_id: String,
    status: ScanSessionStatus,
    duration_ms: Option<u64>,
    error_message: Option<String>,
) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    create_scan_store()?
        .complete_scan_session(scan_id, status, duration_ms, error_message)
        .await
}

pub async fn list_scan_sessions(
    limit: u32,
    offset: u32,
) -> Result<Page<ScanSessionSummary>, ScanError> {
    create_scan_store()?
        .list_sessions(clamp_limit(limit), offset)
        .await
}

pub async fn list_scan_devices(
    scan_id: String,
    limit: u32,
    offset: u32,
) -> Result<Page<StoredDeviceSummary>, ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    create_scan_store()?
        .list_devices_page(scan_id, clamp_limit(limit), offset)
        .await
}

pub async fn get_stored_scan_device(
    scan_id: String,
    ip: String,
) -> Result<Option<Device>, ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    if ip.trim().is_empty() {
        return Err(ScanError::InvalidInput(
            "Device IP must not be empty".to_string(),
        ));
    }
    create_scan_store()?.get_device(scan_id, ip).await
}

pub async fn list_scan_findings_page(
    scan_id: String,
    severity_filter: Option<FindingSeverity>,
    limit: u32,
    offset: u32,
) -> Result<Page<FindingSummary>, ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    create_scan_store()?
        .list_findings_page(scan_id, severity_filter, clamp_limit(limit), offset)
        .await
}

pub async fn delete_scan_session(scan_id: String) -> Result<(), ScanError> {
    let _id = sanitize::validate_id(&scan_id)?;
    create_scan_store()?.delete_session(scan_id).await
}

pub async fn load_triage_snapshot() -> Result<TriageSnapshot, ScanError> {
    create_scan_store()?.load_triage_snapshot().await
}

pub async fn set_finding_triage_status(
    finding_id: String,
    status: FindingStatus,
) -> Result<(), ScanError> {
    let trimmed = finding_id.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ScanError::InvalidInput(
            "Finding ID must be between 1 and 512 characters".to_string(),
        ));
    }
    create_scan_store()?
        .set_finding_status(trimmed.to_string(), status)
        .await
}

pub async fn set_host_known_flag(ip: String, is_known: bool) -> Result<(), ScanError> {
    let validated_ip = sanitize::validate_ip(&ip)?;
    create_scan_store()?
        .set_host_known(validated_ip.to_string(), is_known)
        .await
}

pub async fn set_host_note(ip: String, note: String) -> Result<(), ScanError> {
    let validated_ip = sanitize::validate_ip(&ip)?;
    if note.len() > MAX_HOST_NOTE_LEN {
        return Err(ScanError::InvalidInput(format!(
            "Host note exceeds maximum length of {} bytes",
            MAX_HOST_NOTE_LEN
        )));
    }
    create_scan_store()?
        .set_host_note(validated_ip.to_string(), note)
        .await
}
