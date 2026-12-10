//! Scan history commands for SQLite sessions and legacy JSON entries.

use std::collections::HashSet;

use crate::commands::settings::get_config_dir;
use crate::error::ScanError;
use crate::history::{HistoryStore, ScanHistoryEntry, MAX_HISTORY_ENTRIES};
use crate::history_adapter;
use crate::network::sanitize;
use crate::scan_store::{ScanSessionStatus, ScanSessionSummary, ScanStore, StoredDeviceSummary};
use crate::types::Device;

/// Save a completed scan to history.
pub async fn save_scan_history(entry: ScanHistoryEntry) -> Result<(), ScanError> {
    // Validate inputs
    let _validated_id = sanitize::validate_id(&entry.id)?;
    let _validated_cidr = sanitize::validate_cidr(&entry.cidr)?;

    let config_dir = get_config_dir()?;
    let store = HistoryStore::new(config_dir);
    store.add_entry(entry).await
}

/// Save a completed scan session summary to history, creating a lightweight entry
/// that links back to the `ScanStore` session for paginated device details.
pub async fn save_scan_history_from_session(
    summary: ScanSessionSummary,
) -> Result<ScanHistoryEntry, ScanError> {
    history_adapter::save_history_from_session(&summary).await
}

/// Get all saved scan history entries, sorted by timestamp descending
/// (newest first).
pub async fn get_scan_history() -> Result<Vec<ScanHistoryEntry>, ScanError> {
    let config_dir = get_config_dir()?;
    let scan_store = ScanStore::new(config_dir.clone());
    let legacy_store = HistoryStore::new(config_dir);
    load_scan_history(&scan_store, &legacy_store).await
}

async fn load_scan_history(
    scan_store: &ScanStore,
    legacy_store: &HistoryStore,
) -> Result<Vec<ScanHistoryEntry>, ScanError> {
    let (sessions, legacy) = tokio::join!(
        scan_store.list_history_sessions(MAX_HISTORY_ENTRIES as u32),
        legacy_store.load(),
    );
    let sessions = sessions?;
    let legacy = match legacy {
        Ok(entries) => entries,
        Err(error) if !sessions.is_empty() => {
            tracing::warn!(%error, "Could not load legacy scan history");
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let legacy_scan_ids = legacy
        .iter()
        .flat_map(|entry| [Some(entry.scan_id.as_str()), entry.scan_store_id.as_deref()])
        .flatten()
        .map(str::to_owned)
        .collect();
    let managed_ids = scan_store.managed_history_ids(legacy_scan_ids).await?;
    Ok(merge_scan_history(sessions, legacy, &managed_ids))
}

fn merge_scan_history(
    sessions: Vec<ScanSessionSummary>,
    mut legacy: Vec<ScanHistoryEntry>,
    managed_ids: &HashSet<String>,
) -> Vec<ScanHistoryEntry> {
    let mut entries = sessions
        .iter()
        .map(|session| {
            let mut entry = history_adapter::history_entry_with_id(session, session.id.clone());
            if session.status == ScanSessionStatus::Running {
                entry.status = "incomplete".to_string();
            }
            entry
        })
        .collect::<Vec<_>>();
    legacy.retain(|entry| {
        !managed_ids.contains(&entry.scan_id)
            && !entry
                .scan_store_id
                .as_deref()
                .is_some_and(|id| managed_ids.contains(id))
    });
    entries.extend(legacy);
    entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| a.id.cmp(&b.id)));
    entries.truncate(MAX_HISTORY_ENTRIES);
    entries
}

/// Load a paginated page of device summaries for a history entry.
pub async fn get_history_devices_page(
    scan_store_id: String,
    limit: u32,
    offset: u32,
) -> Result<crate::scan_store::Page<StoredDeviceSummary>, ScanError> {
    let _id = sanitize::validate_id(&scan_store_id)?;
    history_adapter::load_history_devices_page(&scan_store_id, limit.max(1), offset).await
}

/// Load full device detail for a single IP from a history entry's scan store session.
pub async fn get_history_device_detail(
    scan_store_id: String,
    ip: String,
) -> Result<Option<Device>, ScanError> {
    let _id = sanitize::validate_id(&scan_store_id)?;
    if ip.trim().is_empty() {
        return Err(ScanError::InvalidInput(
            "Device IP must not be empty".to_string(),
        ));
    }
    history_adapter::get_history_device_detail(&scan_store_id, &ip).await
}

/// Delete a single history entry by ID.
pub async fn delete_scan_history_entry(id: String) -> Result<(), ScanError> {
    let validated_id = sanitize::validate_id(&id)?;

    let config_dir = get_config_dir()?;
    if ScanStore::new(config_dir.clone())
        .hide_history_session(validated_id.clone())
        .await?
    {
        return Ok(());
    }
    HistoryStore::new(config_dir)
        .delete_entry(&validated_id)
        .await
}

/// Delete all history entries.
pub async fn clear_scan_history() -> Result<(), ScanError> {
    let config_dir = get_config_dir()?;
    HistoryStore::new(config_dir.clone()).clear().await?;
    ScanStore::new(config_dir)
        .clear_history_sessions()
        .await
        .map_err(|error| {
            ScanError::HistoryError(format!(
                "Legacy history was cleared. Could not clear SQLite history: {error}"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_store::{ScanSession, StoredScanConfig};

    #[tokio::test]
    async fn history_reopens_saved_sessions_and_preserves_legacy_entries() {
        let directory = tempfile::tempdir().expect("temporary history directory");
        let config = directory.path().to_path_buf();
        let store = ScanStore::new(config.clone());
        let legacy = HistoryStore::new(config.clone());
        let scan_id = "scan-saved".to_string();
        let ip = "192.0.2.1".to_string();
        let session = ScanSession {
            id: scan_id.clone(),
            cidr: "192.0.2.0/30".to_string(),
            total_hosts: 4,
            config: StoredScanConfig::default(),
            started_at: 15,
        };
        store
            .create_history_session(session)
            .await
            .expect("session");
        store
            .persist_device_snapshot(scan_id.clone(), Device::new(ip.clone()), 1)
            .await
            .expect("save first device");

        let original = ScanHistoryEntry {
            id: "legacy-entry".to_string(),
            scan_id: "scan-legacy".to_string(),
            scan_store_id: None,
            cidr: "192.0.2.0/30".to_string(),
            device_count: 8,
            duration_ms: 20,
            status: "completed".to_string(),
            timestamp: 10,
        };
        let duplicate = ScanHistoryEntry {
            id: "duplicate-entry".to_string(),
            scan_id: scan_id.clone(),
            scan_store_id: Some(scan_id.clone()),
            ..original.clone()
        };
        legacy
            .save(&[original, duplicate])
            .await
            .expect("legacy history");

        let reopened = ScanStore::new(config.clone());
        let history = load_scan_history(&reopened, &legacy)
            .await
            .expect("load history");
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].id, scan_id);
        assert_eq!(history[0].status, "incomplete");
        assert_eq!(history[0].device_count, 1);
        assert_eq!(history[1].id, "legacy-entry");

        reopened
            .finalize_history_session(scan_id.clone(), ScanSessionStatus::Cancelled, 1, 33, None)
            .await
            .expect("finalize cancellation");
        let reopened = ScanStore::new(config);
        let history = load_scan_history(&reopened, &legacy)
            .await
            .expect("reload history");
        assert_eq!(history[0].status, "cancelled");
        assert_eq!(history[0].duration_ms, 33);
        let stored_id = history[0].scan_store_id.clone().expect("linked session");
        let page = reopened
            .list_devices_page(stored_id.clone(), 10, 0)
            .await
            .expect("device page");
        assert_eq!(page.items[0].ip, ip);

        assert!(reopened
            .hide_history_session(stored_id.clone())
            .await
            .expect("hide session"));
        let history = load_scan_history(&reopened, &legacy)
            .await
            .expect("history after hiding");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, "legacy-entry");
        assert!(reopened
            .get_device(stored_id, ip)
            .await
            .expect("saved device")
            .is_some());
    }

    #[test]
    fn history_uses_committed_summary_and_keeps_unlinked_legacy_entries() {
        let session = ScanSessionSummary {
            id: "scan-current".to_string(),
            cidr: "192.0.2.0/24".to_string(),
            status: ScanSessionStatus::Running,
            total_hosts: 254,
            scanned_hosts: 5,
            device_count: 2,
            finding_count: 1,
            started_at: 20,
            updated_at: 25,
            completed_at: None,
            duration_ms: None,
            error_message: None,
        };
        let mut duplicate = history_adapter::history_entry_from_session(&session);
        duplicate.device_count = 50;
        duplicate.status = "completed".to_string();
        let mut legacy = duplicate.clone();
        legacy.id = "legacy-history-id".to_string();
        legacy.scan_id = "scan-legacy".to_string();
        legacy.scan_store_id = None;
        legacy.timestamp = 10;

        let mut hidden = duplicate.clone();
        hidden.scan_id = "scan-hidden".to_string();
        hidden.scan_store_id = Some(hidden.scan_id.clone());
        let managed_ids = [session.id.clone(), hidden.scan_id.clone()].into();
        let entries =
            merge_scan_history(vec![session], vec![duplicate, legacy, hidden], &managed_ids);

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "scan-current");
        assert_eq!(entries[0].device_count, 2);
        assert_eq!(entries[0].status, "incomplete");
        assert_eq!(entries[1].id, "legacy-history-id");
    }
}
