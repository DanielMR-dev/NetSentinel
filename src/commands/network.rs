//! Read the IP address, MAC address, gateway, and interface name for the Dashboard.

use std::net::IpAddr;

use ipnetwork::Ipv4Network;
use sysinfo::{IpNetwork, MacAddr, Networks};

use crate::commands::NetworkInfo;
use crate::network::platform::{self, DefaultRoute, RouteInterface};

/// Error type for network information retrieval.
#[derive(thiserror::Error, Debug)]
pub enum NetworkCommandError {
    #[error("Failed to retrieve network information: {0}")]
    InfoError(String),
}

/// Get network information for the default route's interface when available.
pub async fn get_network_info() -> Result<NetworkInfo, NetworkCommandError> {
    let route = platform::create_gateway_provider()
        .get_default_route()
        .await;
    tokio::task::spawn_blocking(move || {
        let networks = Networks::new_with_refreshed_list();
        let candidates = networks.iter().flat_map(|(name, data)| {
            data.ip_networks()
                .iter()
                .map(|network| (name.as_str(), *network, data.mac_address()))
        });
        let info = build_network_info(candidates, route.as_ref());
        tracing::info!(
            interface = %info.network_name,
            ip_address = %info.ip_address,
            gateway = %info.gateway,
            "Retrieved network information"
        );
        info
    })
    .await
    .map_err(|error| NetworkCommandError::InfoError(error.to_string()))
}

fn build_network_info<'a>(
    candidates: impl Iterator<Item = (&'a str, IpNetwork, MacAddr)>,
    route: Option<&DefaultRoute>,
) -> NetworkInfo {
    let route_interface = route.and_then(|route| route.interface.as_ref());
    let route_gateway = route.and_then(|route| route.gateway);
    let selected = candidates
        .filter(|(name, network, _)| {
            !platform::is_loopback_interface(name)
                && !network.addr.is_loopback()
                && !network.addr.is_unspecified()
        })
        .map(|(name, network, mac)| {
            let matches_route = match route_interface {
                Some(RouteInterface::Name(interface)) => name == interface,
                Some(RouteInterface::Address(address)) => network.addr == IpAddr::V4(*address),
                None => false,
            };
            let on_gateway_subnet = match (network.addr, route_gateway) {
                (IpAddr::V4(address), Some(gateway)) => Ipv4Network::new(address, network.prefix)
                    .is_ok_and(|subnet| subnet.contains(gateway)),
                _ => false,
            };
            (
                (
                    !matches_route,
                    !on_gateway_subnet,
                    network.addr.is_ipv6(),
                    name,
                    network.addr,
                ),
                (mac, network.prefix),
            )
        })
        .min_by_key(|(priority, _)| *priority);

    let unknown = || "unknown".to_owned();
    match selected {
        Some(((different_interface, different_subnet, _, name, ip), (mac, prefix))) => {
            NetworkInfo {
                ip_address: ip.to_string(),
                ipv4_prefix: (ip.is_ipv4() && prefix <= 32).then_some(prefix),
                mac_address: if mac.is_unspecified() {
                    unknown()
                } else {
                    mac.to_string()
                },
                // Keep a known gateway associated only with a compatible local address.
                gateway: route_gateway
                    .filter(|_| {
                        ip.is_ipv4()
                            && (!different_interface
                                || (route_interface.is_none() && !different_subnet))
                    })
                    .map_or_else(unknown, |gateway| gateway.to_string()),
                network_name: name.to_owned(),
            }
        }
        None => NetworkInfo {
            ip_address: unknown(),
            ipv4_prefix: None,
            mac_address: unknown(),
            gateway: route_gateway.map_or_else(unknown, |gateway| gateway.to_string()),
            network_name: unknown(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter<'a>(name: &'a str, address: &str, mac: MacAddr) -> (&'a str, IpNetwork, MacAddr) {
        (
            name,
            IpNetwork {
                addr: address.parse().expect("test address"),
                prefix: 24,
            },
            mac,
        )
    }

    #[test]
    fn linux_route_interface_wins_and_uses_its_address_on_the_gateway_subnet() {
        let candidates = [
            adapter("eth0", "10.0.0.12", MacAddr([1; 6])),
            adapter("wlan0", "192.168.1.20", MacAddr([2; 6])),
            adapter("wlan0", "10.0.0.20", MacAddr([2; 6])),
        ];
        let route = DefaultRoute {
            gateway: Some("10.0.0.1".parse().expect("test address")),
            interface: Some(RouteInterface::Name("wlan0".to_owned())),
        };
        let info = build_network_info(candidates.into_iter(), Some(&route));

        assert_eq!(info.network_name, "wlan0");
        assert_eq!(info.ip_address, "10.0.0.20");
        assert_eq!(info.mac_address, "02:02:02:02:02:02");
        assert_eq!(info.gateway, "10.0.0.1");
    }

    #[test]
    fn windows_route_interface_address_wins_even_without_a_gateway() {
        let candidates = [
            adapter("Ethernet", "10.0.0.12", MacAddr([1; 6])),
            adapter("Wi-Fi", "192.168.1.20", MacAddr([2; 6])),
        ];
        let route = DefaultRoute {
            gateway: None,
            interface: Some(RouteInterface::Address(
                "192.168.1.20".parse().expect("test address"),
            )),
        };
        let info = build_network_info(candidates.into_iter(), Some(&route));

        assert_eq!(info.network_name, "Wi-Fi");
        assert_eq!(info.ip_address, "192.168.1.20");
        assert_eq!(info.gateway, "unknown");
    }

    #[test]
    fn missing_route_keeps_interface_fields_together_and_skips_loopback() {
        let candidates = [
            adapter("a-virtual", "fe80::1", MacAddr([1; 6])),
            adapter("b-loop", "127.0.0.2", MacAddr([2; 6])),
            adapter("wlan0", "192.168.1.20", MacAddr::UNSPECIFIED),
        ];
        let info = build_network_info(candidates.into_iter(), None);

        assert_eq!(info.network_name, "wlan0");
        assert_eq!(info.ip_address, "192.168.1.20");
        assert_eq!(info.mac_address, "unknown");
        assert_eq!(info.gateway, "unknown");
    }

    #[test]
    fn missing_route_interface_does_not_attach_its_gateway_to_another_adapter() {
        let candidates = [adapter("eth0", "10.0.0.12", MacAddr::UNSPECIFIED)];
        let route = DefaultRoute {
            gateway: Some("192.168.1.1".parse().expect("test address")),
            interface: Some(RouteInterface::Name("unavailable".to_owned())),
        };
        let info = build_network_info(candidates.into_iter(), Some(&route));

        assert_eq!(info.ip_address, "10.0.0.12");
        assert_eq!(info.gateway, "unknown");
    }
}
