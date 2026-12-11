//! Windows-specific ARP and gateway implementations.
//!
//! - ARP: Executes `arp -a` via `tokio::process::Command` and parses the output.
//! - Gateway: Executes `route print 0.0.0.0` via `tokio::process::Command` and
//!   parses the active routes for the default gateway.

use std::net::Ipv4Addr;

use async_trait::async_trait;
use tokio::process::Command;

use crate::error::ScanError;
use crate::types::{Device, DeviceStatus};

use super::{ArpProvider, DefaultRoute, GatewayProvider, RouteInterface};

pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ---------------------------------------------------------------------------
// ARP Provider
// ---------------------------------------------------------------------------

/// Windows ARP provider that executes `arp -a` and parses the output.
pub struct WindowsArpProvider;

#[async_trait]
impl ArpProvider for WindowsArpProvider {
    async fn read_arp_table(&self) -> Result<Vec<Device>, ScanError> {
        let output = run_arp_command().await?;
        let mut devices = Vec::new();

        for line in output.lines() {
            if let Some(device) = parse_windows_arp_line(line) {
                devices.push(device);
            }
        }

        Ok(devices)
    }

    async fn get_mac_for_ip(&self, ip: &str) -> Option<String> {
        let output = run_arp_command().await.ok()?;

        for line in output.lines() {
            if let Some((entry_ip, mac)) = parse_windows_arp_entry(line) {
                if entry_ip == ip {
                    return Some(mac);
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Gateway Provider
// ---------------------------------------------------------------------------

/// Windows gateway provider that executes `route print 0.0.0.0` and parses
/// the active routes.
pub struct WindowsGatewayProvider;

#[async_trait]
impl GatewayProvider for WindowsGatewayProvider {
    async fn get_default_gateway(&self) -> Option<String> {
        Some(self.get_default_route().await?.gateway?.to_string())
    }

    async fn get_default_route(&self) -> Option<DefaultRoute> {
        let output = Command::new("route")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["print", "0.0.0.0"])
            .output()
            .await
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_windows_route_output(&stdout)
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Execute `arp -a` and return its stdout as a `String`.
async fn run_arp_command() -> Result<String, ScanError> {
    let output = Command::new("arp")
        .creation_flags(CREATE_NO_WINDOW)
        .arg("-a")
        .output()
        .await
        .map_err(|e| ScanError::NetworkError(format!("Failed to execute 'arp -a': {}", e)))?;

    if !output.status.success() {
        return Err(ScanError::NetworkError(format!(
            "'arp -a' exited with status {}",
            output.status
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Parse a single line from Windows `arp -a` output.
///
/// Windows `arp -a` format:
/// ```text
///   192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
///   192.168.1.255         ff-ff-ff-ff-ff-ff     static
/// ```
///
/// Returns `None` for headers, blank lines, broadcast and multicast entries,
/// and entries with zero MACs.
fn parse_windows_arp_line(line: &str) -> Option<Device> {
    let (ip, mac) = parse_windows_arp_entry(line)?;

    let mut device = Device::new(ip);
    device.mac = mac;
    device.status = DeviceStatus::Online;

    Some(device)
}

/// Extract (IP, normalized-MAC) from a Windows ARP line.
///
/// Returns `None` if the line is not a valid ARP entry.
fn parse_windows_arp_entry(line: &str) -> Option<(String, String)> {
    let mut fields = line.split_whitespace();
    let ip: Ipv4Addr = fields.next()?.parse().ok()?;
    let mac = normalize_windows_mac(fields.next()?)?;
    // The remaining type column is localized.
    fields.next()?;
    if ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || mac.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
        || mac == "00:00:00:00:00:00"
    {
        return None;
    }

    Some((ip.to_string(), mac))
}

/// Normalize a Windows MAC address from dash format to colon format.
///
/// `aa-bb-cc-dd-ee-ff` → `aa:bb:cc:dd:ee:ff`
///
/// Returns `None` if the format is invalid.
fn normalize_windows_mac(mac: &str) -> Option<String> {
    let parts: Vec<&str> = mac.split('-').collect();
    if parts.len() != 6 {
        return None;
    }

    // Validate each octet is a 2-character hex string
    for part in &parts {
        if part.len() != 2 {
            return None;
        }
        if u8::from_str_radix(part, 16).is_err() {
            return None;
        }
    }

    Some(parts.join(":"))
}

/// Select the default route with the lowest metric from the active table.
///
/// Expected format (within Active Routes section):
/// ```text
/// Network Destination        Netmask          Gateway       Interface  Metric
///           0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25
/// ```
fn parse_windows_route_output(output: &str) -> Option<DefaultRoute> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "0.0.0.0" || fields.next()? != "0.0.0.0" {
                return None;
            }
            // The interface and metric are always the last two fields. The
            // on-link gateway label can contain spaces in localized output.
            let metric: u32 = fields.next_back()?.parse().ok()?;
            let interface: Ipv4Addr = fields.next_back()?.parse().ok()?;
            let gateway_field = fields.next()?;
            let gateway = match gateway_field.parse::<Ipv4Addr>() {
                Ok(ip) if fields.next().is_none() => (!ip.is_unspecified()).then_some(ip),
                Err(_) if gateway_field.chars().next()?.is_alphabetic() => None,
                _ => return None,
            };
            Some((
                metric,
                DefaultRoute {
                    gateway,
                    interface: Some(RouteInterface::Address(interface)),
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, route)| route)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    // -- parse_windows_arp_line tests --

    #[test]
    fn test_parse_windows_arp_line_valid_dynamic() {
        let line = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic";
        let device = parse_windows_arp_line(line);
        assert!(device.is_some());
        let device = device.unwrap();
        assert_eq!(device.ip, "192.168.1.1");
        assert_eq!(device.mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(device.status, DeviceStatus::Online);
    }

    #[test]
    fn test_parse_windows_arp_line_static_broadcast() {
        let line = "  192.168.1.255         ff-ff-ff-ff-ff-ff     static";
        assert!(parse_windows_arp_line(line).is_none());
    }

    #[test]
    fn test_parse_windows_arp_line_header() {
        let line = "  Internet Address      Physical Address      Type";
        assert!(parse_windows_arp_line(line).is_none());
    }

    #[test]
    fn test_parse_windows_arp_line_interface_header() {
        let line = "Interface: 192.168.1.100 --- 0x3";
        assert!(parse_windows_arp_line(line).is_none());
    }

    #[test]
    fn test_parse_windows_arp_line_empty() {
        assert!(parse_windows_arp_line("").is_none());
        assert!(parse_windows_arp_line("   ").is_none());
    }

    #[test]
    fn test_parse_windows_arp_line_multiple_entries() {
        let lines = vec![
            "  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic",
            "  192.168.1.2           aa-bb-cc-dd-ee-02     dynamic",
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static",
        ];
        let devices: Vec<Device> = lines
            .iter()
            .filter_map(|l| parse_windows_arp_line(l))
            .collect();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(devices[1].mac, "aa:bb:cc:dd:ee:02");
    }

    #[test]
    fn parses_spanish_arp_entries_without_accepting_broadcast_or_multicast() {
        let output = "Interfaz: 192.168.1.100 --- 0x3\n\
            Dirección de Internet Dirección física Tipo\n\
            192.168.1.1 aa-bb-cc-dd-ee-ff dinámico\n\
            192.168.1.255 FF-FF-FF-FF-FF-FF estático\n\
            224.0.0.251 01-00-5e-00-00-fb estático";
        let entries: Vec<_> = output.lines().filter_map(parse_windows_arp_line).collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "192.168.1.1");
        assert!(output
            .lines()
            .take(2)
            .filter_map(parse_windows_arp_line)
            .next()
            .is_none());
    }

    // -- normalize_windows_mac tests --

    #[test]
    fn test_normalize_windows_mac_valid() {
        assert_eq!(
            normalize_windows_mac("aa-bb-cc-dd-ee-ff"),
            Some("aa:bb:cc:dd:ee:ff".to_string())
        );
    }

    #[test]
    fn test_normalize_windows_mac_uppercase() {
        assert_eq!(
            normalize_windows_mac("AA-BB-CC-DD-EE-FF"),
            Some("AA:BB:CC:DD:EE:FF".to_string())
        );
    }

    #[test]
    fn test_normalize_windows_mac_invalid_length() {
        assert_eq!(normalize_windows_mac("aa-bb-cc"), None);
        assert_eq!(normalize_windows_mac("aa-bb-cc-dd-ee-ff-00"), None);
    }

    #[test]
    fn test_normalize_windows_mac_invalid_hex() {
        assert_eq!(normalize_windows_mac("gg-bb-cc-dd-ee-ff"), None);
    }

    #[test]
    fn test_normalize_windows_mac_colon_format() {
        // Already in colon format — should fail (not Windows format)
        assert_eq!(normalize_windows_mac("aa:bb:cc:dd:ee:ff"), None);
    }

    // -- parse_windows_route_output tests --

    #[test]
    fn test_parse_windows_route_output_valid() {
        let output = r#"
===========================================================================
Interface List
 12 ...00 50 56 c0 00 08 ...... VMware Network Adapter VMnet8
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.100     25
        127.0.0.0        255.0.0.0        127.0.0.1      127.0.0.1    331
===========================================================================
"#;
        assert_eq!(
            parse_windows_route_output(output),
            Some(DefaultRoute {
                gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                interface: Some(RouteInterface::Address(Ipv4Addr::new(192, 168, 1, 100))),
            })
        );
    }

    #[test]
    fn test_parse_windows_route_output_no_default() {
        let output = r#"
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
        127.0.0.0        255.0.0.0        127.0.0.1      127.0.0.1    331
"#;
        assert_eq!(parse_windows_route_output(output), None);
    }

    #[test]
    fn test_parse_windows_route_output_empty() {
        assert_eq!(parse_windows_route_output(""), None);
    }

    #[test]
    fn test_parse_windows_route_output_multiple_routes() {
        let output = r#"
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0     192.168.1.1    192.168.1.100   25
          0.0.0.0          0.0.0.0     10.0.0.1       10.0.0.50       10
"#;
        assert_eq!(
            parse_windows_route_output(output),
            Some(DefaultRoute {
                gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
                interface: Some(RouteInterface::Address(Ipv4Addr::new(10, 0, 0, 50))),
            })
        );
    }

    #[test]
    fn parses_spanish_on_link_route_and_ignores_persistent_route() {
        let output = "Rutas activas:\n\
            Destino de red Máscara de red Puerta de enlace Interfaz Métrica\n\
            0.0.0.0 0.0.0.0 En vínculo 10.0.0.50 10\n\
            Rutas persistentes:\n\
            0.0.0.0 0.0.0.0 192.168.1.1 1";
        assert_eq!(
            parse_windows_route_output(output),
            Some(DefaultRoute {
                gateway: None,
                interface: Some(RouteInterface::Address(Ipv4Addr::new(10, 0, 0, 50))),
            })
        );
    }
}
