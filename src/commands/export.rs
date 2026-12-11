//! Export audit reports through the desktop save dialog.

use std::path::{Path, PathBuf};

use crate::error::ScanError;
use crate::reporting::export::{generate_html_report, generate_pdf_report};
use crate::types::{Device, FindingSeverity};

#[derive(Clone, Copy, Debug)]
pub enum ReportFormat {
    Csv,
    Json,
    Html,
    Pdf,
}

impl ReportFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Csv => "CSV file",
            Self::Json => "JSON file",
            Self::Html => "HTML document",
            Self::Pdf => "PDF document",
        }
    }
}

/// Helper function to convert Vec<Device> to a CSV string.
fn devices_to_csv(devices: &[Device]) -> String {
    let mut csv = String::new();
    // Header
    csv.push_str("IP,MAC,Hostname,Vendor,OS,Status,Open Ports,Findings,Critical Findings,High Findings,Medium Findings,Low Findings,Info Findings,Finding Titles\n");
    for dev in devices {
        // Escape helper for CSV values to ensure commas don't break columns
        let escape = |s: &str| -> String {
            if s.contains(',') || s.contains('"') || s.contains('\n') {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };

        let ip = escape(&dev.ip);
        let mac = escape(&dev.mac);
        let hostname = escape(dev.hostname.as_deref().unwrap_or(""));
        let vendor = escape(dev.vendor.as_deref().unwrap_or(""));
        let os = escape(dev.os.as_deref().unwrap_or(""));
        let status = format!("{:?}", dev.status);

        // Format open ports, e.g. "80/tcp(http); 443/tcp(https)"
        let mut port_strings = Vec::new();
        for port in &dev.ports {
            if port.state == crate::types::PortState::Open {
                let service = port.service.as_deref().unwrap_or("unknown");
                port_strings.push(format!("{}/{}({})", port.number, port.protocol, service));
            }
        }
        let ports_str = escape(&port_strings.join("; "));

        let mut critical = 0usize;
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut low = 0usize;
        let mut info = 0usize;
        let mut finding_titles = Vec::new();

        for finding in &dev.findings {
            match &finding.severity {
                FindingSeverity::Critical => critical += 1,
                FindingSeverity::High => high += 1,
                FindingSeverity::Medium => medium += 1,
                FindingSeverity::Low => low += 1,
                FindingSeverity::Info => info += 1,
            }
            finding_titles.push(format!("{} ({:?})", finding.title, finding.severity));
        }
        let findings_str = escape(&finding_titles.join("; "));

        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            ip,
            mac,
            hostname,
            vendor,
            os,
            status,
            ports_str,
            dev.findings.len(),
            critical,
            high,
            medium,
            low,
            info,
            findings_str
        ));
    }
    csv
}

/// Export a CSV or JSON report. A cancelled save dialog returns `Ok(false)`.
pub async fn export_audit_report(format: String, devices: Vec<Device>) -> Result<bool, ScanError> {
    let format = match format.to_ascii_lowercase().as_str() {
        "csv" => ReportFormat::Csv,
        "json" => ReportFormat::Json,
        _ => {
            return Err(ScanError::InvalidInput(
                "Format must be 'csv' or 'json'".to_string(),
            ))
        }
    };
    export_desktop_report(format, devices).await
}

pub(crate) async fn export_desktop_report(
    format: ReportFormat,
    devices: Vec<Device>,
) -> Result<bool, ScanError> {
    let name = format!("netsentinel-report.{}", format.extension());
    let directory = dirs::download_dir().or_else(dirs::document_dir);
    let Some(path) = choose_report_destination(format, name, directory).await? else {
        return Ok(false);
    };

    tokio::task::spawn_blocking(move || write_export(format, &devices, &path))
        .await
        .map_err(|error| ScanError::Internal(format!("Report export task failed: {error}")))??;
    Ok(true)
}

#[cfg(target_os = "linux")]
async fn choose_report_destination(
    format: ReportFormat,
    name: String,
    directory: Option<PathBuf>,
) -> Result<Option<PathBuf>, ScanError> {
    use ashpd::desktop::file_chooser::{FileFilter, SaveFileRequest};
    use ashpd::desktop::ResponseError;
    use ashpd::{Error, PortalError};

    let request = SaveFileRequest::default()
        .title("Export Audit Report")
        .current_name(name.as_str())
        .filter(FileFilter::new(format.label()).glob(&format!("*.{}", format.extension())))
        .current_folder::<PathBuf>(directory)
        .map_err(|error| {
            ScanError::IoError(format!("Could not prepare the save dialog: {error}"))
        })?;

    match request.send().await.and_then(|request| request.response()) {
        Ok(selection) => selection
            .uris()
            .first()
            .and_then(|uri| uri.to_file_path().ok())
            .map(Some)
            .ok_or_else(|| ScanError::IoError("The save dialog returned no local file path".into())),
        Err(Error::Response(ResponseError::Cancelled) | Error::Portal(PortalError::Cancelled(_))) => {
            Ok(None)
        }
        Err(error) => Err(ScanError::IoError(format!(
            "The desktop save dialog failed. Check that a file chooser portal is available ({error})."
        ))),
    }
}

#[cfg(windows)]
async fn choose_report_destination(
    format: ReportFormat,
    name: String,
    directory: Option<PathBuf>,
) -> Result<Option<PathBuf>, ScanError> {
    tokio::task::spawn_blocking(move || windows_save_dialog(format, &name, directory.as_deref()))
        .await
        .map_err(|error| ScanError::Internal(format!("Save dialog task failed: {error}")))?
        .map_err(|error| ScanError::IoError(format!("The Windows save dialog failed: {error}")))
}

#[cfg(windows)]
fn windows_save_dialog(
    format: ReportFormat,
    name: &str,
    directory: Option<&Path>,
) -> windows::core::Result<Option<PathBuf>> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows::core::{HRESULT, HSTRING, PCWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        Common::COMDLG_FILTERSPEC, FileSaveDialog, IFileSaveDialog, IShellItem,
        SHCreateItemFromParsingName, FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM,
        FOS_NOTESTFILECREATE, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, SIGDN_FILESYSPATH,
    };

    struct ComApartment;

    impl Drop for ComApartment {
        fn drop(&mut self) {
            // SAFETY: The guard is created on this thread only after successful COM initialization.
            unsafe { CoUninitialize() };
        }
    }

    // SAFETY: All COM operations and releases run in a single blocking thread with initialized
    // COM. The shell owns the objects and returns a valid NUL-terminated path on success.
    // HSTRING supplies valid UTF-16 strings for the duration of each call.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _apartment = ComApartment;
        let dialog: IFileSaveDialog =
            CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
        dialog.SetTitle(&HSTRING::from("Export Audit Report"))?;
        dialog.SetFileName(&HSTRING::from(name))?;
        dialog.SetDefaultExtension(&HSTRING::from(format.extension()))?;

        let filter_name = HSTRING::from(format.label());
        let filter_pattern = HSTRING::from(format!("*.{}", format.extension()));
        dialog.SetFileTypes(&[COMDLG_FILTERSPEC {
            pszName: PCWSTR(filter_name.as_ptr()),
            pszSpec: PCWSTR(filter_pattern.as_ptr()),
        }])?;
        dialog.SetOptions(
            dialog.GetOptions()?
                | FOS_FORCEFILESYSTEM
                | FOS_OVERWRITEPROMPT
                | FOS_PATHMUSTEXIST
                | FOS_NOTESTFILECREATE
                | FOS_DONTADDTORECENT,
        )?;

        if let Some(directory) = directory {
            let folder: windows::core::Result<IShellItem> =
                SHCreateItemFromParsingName(&HSTRING::from(directory.as_os_str()), None);
            if let Err(error) = folder.and_then(|folder| dialog.SetDefaultFolder(&folder)) {
                tracing::debug!(%error, "Could not set the initial save directory");
            }
        }
        match dialog.Show(HWND::default()) {
            Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => {
                return Ok(None)
            }
            result => result?,
        }

        let result = dialog.GetResult()?;
        let path = result.GetDisplayName(SIGDN_FILESYSPATH)?;
        let selected = PathBuf::from(OsString::from_wide(path.as_wide()));
        CoTaskMemFree(Some(path.0.cast()));
        Ok(Some(selected))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn choose_report_destination(
    format: ReportFormat,
    name: String,
    directory: Option<PathBuf>,
) -> Result<Option<PathBuf>, ScanError> {
    let mut dialog = rfd::AsyncFileDialog::new()
        .set_title("Export Audit Report")
        .set_file_name(name)
        .add_filter(format.label(), &[format.extension()]);
    if let Some(directory) = directory {
        dialog = dialog.set_directory(directory);
    }
    Ok(dialog.save_file().await.map(|file| file.path().to_owned()))
}

fn write_export(format: ReportFormat, devices: &[Device], path: &Path) -> Result<(), ScanError> {
    use std::io::Write;

    let write_error = |error: &dyn std::fmt::Display| {
        ScanError::IoError(format!("Could not write {}: {error}", path.display()))
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|error| write_error(&error))?;
    match format {
        ReportFormat::Csv => file
            .write_all(devices_to_csv(devices).as_bytes())
            .map_err(|error| write_error(&error))?,
        ReportFormat::Json => {
            let data = serde_json::to_vec_pretty(devices)
                .map_err(|error| ScanError::SerializationError(error.to_string()))?;
            file.write_all(&data).map_err(|error| write_error(&error))?;
        }
        ReportFormat::Html => {
            generate_html_report(devices, file.path()).map_err(|error| write_error(&error))?
        }
        ReportFormat::Pdf => {
            generate_pdf_report(devices, file.path()).map_err(|error| write_error(&error))?
        }
    }
    file.persist(path).map_err(|error| write_error(&error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        Device, DeviceStatus, Finding, FindingCategory, FindingConfidence, FindingSource, Port,
        PortState,
    };

    #[test]
    fn writes_reports_and_reports_unwritable_destination() {
        let directory = tempfile::tempdir().expect("temporary export directory");
        let mut device = Device::new("127.0.0.1".to_string());
        device.hostname = Some("Estación de revisión".into());
        device.findings.push(Finding {
            id: "finding-report".into(),
            scan_id: String::new(),
            source: FindingSource::WebAudit,
            severity: FindingSeverity::Info,
            confidence: FindingConfidence::High,
            category: FindingCategory::Web,
            title: "Revisión de gestión en español".into(),
            description: "Comprobación de conectividad".into(),
            ip: device.ip.clone(),
            port: Some(80),
            service: Some("http".into()),
            evidence: None,
            cve: None,
            timestamp: 0,
            cvss_score: None,
            epss_probability: None,
            remediation: None,
        });
        let devices = [device];
        let csv_path = directory.path().join("Revisión de red.csv");
        let json_path = directory.path().join("Revisión de red.json");
        let html_path = directory.path().join("Revisión de red.html");
        let pdf_path = directory.path().join("Revisión de red.pdf");

        std::fs::write(&csv_path, "old report").expect("existing report");
        for (format, path) in [
            (ReportFormat::Csv, &csv_path),
            (ReportFormat::Json, &json_path),
            (ReportFormat::Html, &html_path),
            (ReportFormat::Pdf, &pdf_path),
        ] {
            write_export(format, &devices, path).expect("write report");
            let error = write_export(format, &devices, directory.path())
                .expect_err("cannot export over an existing directory");
            assert!(error
                .to_string()
                .contains(&directory.path().display().to_string()));
        }

        let csv = std::fs::read_to_string(csv_path).expect("read CSV");
        assert!(csv.contains("127.0.0.1,,Estación de revisión,"));
        let json = std::fs::read_to_string(json_path).expect("read JSON");
        let exported: Vec<Device> = serde_json::from_str(&json).expect("decode JSON");
        assert_eq!(exported[0].ip, devices[0].ip);
        assert_eq!(exported[0].hostname, devices[0].hostname);
        let html = std::fs::read_to_string(html_path).expect("read HTML");
        assert!(html.contains("127.0.0.1"));
        assert!(html.contains("Revisión de gestión en español"));
        let mut pdf = lopdf::Document::load(pdf_path).expect("parse exported PDF");
        let pages = pdf.get_pages();
        // lopdf 0.26 text extraction skips the shared indirect Font dictionary.
        // Resolve it explicitly so extraction uses the PDF's declared encoding.
        for page in pages.values() {
            let resources_id = pdf
                .get_dictionary(*page)
                .and_then(|page| page.get(b"Resources"))
                .and_then(lopdf::Object::as_reference)
                .expect("page resource reference");
            let fonts = pdf
                .get_dictionary(resources_id)
                .and_then(|resources| resources.get_deref(b"Font", &pdf))
                .expect("resolve page fonts")
                .clone();
            pdf.get_object_mut(resources_id)
                .and_then(lopdf::Object::as_dict_mut)
                .expect("page resources")
                .set("Font", fonts);
        }
        let page_numbers: Vec<_> = pages.into_keys().collect();
        let extracted = pdf.extract_text(&page_numbers).expect("read PDF text");
        assert!(extracted.contains("127.0.0.1"));
        assert!(
            extracted.contains("Revisión de gestión en español"),
            "{extracted:?}"
        );
    }

    #[test]
    fn test_devices_to_csv_formatting() {
        let mut dev1 = Device::new("192.168.1.5".to_string());
        dev1.mac = "AA:BB:CC:DD:EE:FF".to_string();
        dev1.hostname = Some("TestHost,Inc.".to_string()); // contains a comma to test escaping
        dev1.vendor = Some("Apple".to_string());
        dev1.os = Some("Linux/Android".to_string());
        dev1.status = DeviceStatus::Online;
        dev1.ports = vec![Port {
            number: 80,
            protocol: "tcp".to_string(),
            service: Some("http".to_string()),
            state: PortState::Open,
        }];

        let csv = devices_to_csv(&[dev1]);
        println!("{}", csv);

        // Assert header is present
        assert!(csv.contains("IP,MAC,Hostname,Vendor,OS,Status,Open Ports,Findings"));
        // Assert escaped hostname is quoted
        assert!(csv.contains("\"TestHost,Inc.\""));
        // Assert IP and MAC are correct
        assert!(csv.contains("192.168.1.5"));
        assert!(csv.contains("AA:BB:CC:DD:EE:FF"));
        // Assert port is formatted correctly
        assert!(csv.contains("80/tcp(http)"));
    }

    #[test]
    fn test_devices_to_csv_includes_finding_counts() {
        let mut dev = Device::new("192.168.1.7".to_string());
        dev.findings.push(crate::types::Finding {
            id: "finding-1".to_string(),
            scan_id: String::new(),
            source: crate::types::FindingSource::WebAudit,
            severity: FindingSeverity::High,
            confidence: crate::types::FindingConfidence::High,
            title: "Exposed path".to_string(),
            description: "A sensitive path was exposed".to_string(),
            ip: dev.ip.clone(),
            port: Some(80),
            service: Some("http".to_string()),
            evidence: Some("/.env".to_string()),
            cve: None,
            timestamp: 0,
            category: crate::types::FindingCategory::Web,
            cvss_score: None,
            epss_probability: None,
            remediation: None,
        });

        let csv = devices_to_csv(&[dev]);

        assert!(csv.contains(",1,0,1,0,0,0,"));
        assert!(csv.contains("Exposed path (High)"));
    }
}
