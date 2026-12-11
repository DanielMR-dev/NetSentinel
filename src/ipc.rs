pub mod nexus_ipc {
    tonic::include_proto!("nexus.ipc");
}

use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status, Streaming};

use crate::events::AppEvent;
use crate::types::{Device, DeviceStatus, Port};
use nexus_ipc::nexus_intercom_server::{NexusIntercom, NexusIntercomServer};
use nexus_ipc::IpcMessage;

pub struct NexusIntercomImpl {
    event_tx: mpsc::Sender<AppEvent>,
}

#[tonic::async_trait]
impl NexusIntercom for NexusIntercomImpl {
    type StreamEventsStream = ReceiverStream<Result<IpcMessage, Status>>;

    async fn stream_events(
        &self,
        request: Request<Streaming<IpcMessage>>,
    ) -> Result<Response<Self::StreamEventsStream>, Status> {
        let mut in_stream = request.into_inner();
        let (tx, rx) = mpsc::channel(128);

        let event_tx = self.event_tx.clone();

        tokio::spawn(async move {
            while let Ok(Some(msg)) = in_stream.message().await {
                if let Some(payload) = msg.payload {
                    match payload {
                        nexus_ipc::ipc_message::Payload::HostDiscovered(host) => {
                            // Strict IP sanitization
                            if host.ip_address.parse::<IpAddr>().is_err() {
                                let _ = tx
                                    .send(Err(Status::invalid_argument(
                                        "Invalid IP address format",
                                    )))
                                    .await;
                                continue;
                            }

                            let mut device = Device::new(host.ip_address);
                            device.mac = host.mac_address;
                            device.status = DeviceStatus::Online;
                            if !host.os_guess.is_empty() {
                                device.os = Some(host.os_guess);
                            }
                            device.ports = host
                                .open_ports
                                .into_iter()
                                .map(|p| Port {
                                    number: p as u16,
                                    protocol: "tcp".to_string(),
                                    service: crate::types::get_service_name(p as u16),
                                    state: crate::types::PortState::Open,
                                })
                                .collect();

                            let event = AppEvent::DeviceFound(device);

                            // Backpressure check using try_send on the bounded channel
                            if let Err(mpsc::error::TrySendError::Full(_)) =
                                event_tx.try_send(event)
                            {
                                let _ = tx
                                    .send(Err(Status::resource_exhausted(
                                        "NetSentinel event queue is full",
                                    )))
                                    .await;
                            }
                        }
                        nexus_ipc::ipc_message::Payload::Alert(alert) => {
                            let severity_str = match alert.severity {
                                0 => "INFO",
                                1 => "LOW",
                                2 => "MEDIUM",
                                3 => "HIGH",
                                4 => "CRITICAL",
                                _ => "UNKNOWN",
                            };

                            let tool_str = match alert.source_tool {
                                0 => "NET_SENTINEL",
                                1 => "SHADOW_DECOY",
                                2 => "VENOM_WEAVER",
                                3 => "AEGIS_FUZZ",
                                4 => "SLEUTH_HOUND",
                                _ => "UNKNOWN",
                            };

                            let event = AppEvent::SecurityAlert {
                                source_tool: tool_str.to_string(),
                                severity: severity_str.to_string(),
                                title: alert.title,
                                description: alert.description,
                                target_artifact: alert.target_artifact,
                                timestamp: alert.timestamp,
                            };

                            if let Err(mpsc::error::TrySendError::Full(_)) =
                                event_tx.try_send(event)
                            {
                                let _ = tx
                                    .send(Err(Status::resource_exhausted(
                                        "NetSentinel event queue is full",
                                    )))
                                    .await;
                            }
                        }
                        nexus_ipc::ipc_message::Payload::CommandTrigger(cmd) => {
                            let event = AppEvent::IpcCommand(cmd);
                            if let Err(mpsc::error::TrySendError::Full(_)) =
                                event_tx.try_send(event)
                            {
                                let _ = tx
                                    .send(Err(Status::resource_exhausted(
                                        "NetSentinel event queue is full",
                                    )))
                                    .await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn trigger_action(
        &self,
        request: Request<IpcMessage>,
    ) -> Result<Response<IpcMessage>, Status> {
        let msg = request.into_inner();

        if let Some(payload) = msg.payload.clone() {
            match payload {
                nexus_ipc::ipc_message::Payload::HostDiscovered(host) => {
                    if host.ip_address.parse::<IpAddr>().is_err() {
                        return Err(Status::invalid_argument("Invalid IP address format"));
                    }
                    let mut device = Device::new(host.ip_address);
                    device.mac = host.mac_address;
                    device.status = DeviceStatus::Online;

                    let event = AppEvent::DeviceFound(device);
                    if let Err(mpsc::error::TrySendError::Full(_)) = self.event_tx.try_send(event) {
                        return Err(Status::resource_exhausted(
                            "NetSentinel event queue is full",
                        ));
                    }
                }
                nexus_ipc::ipc_message::Payload::Alert(alert) => {
                    let event = AppEvent::SecurityAlert {
                        source_tool: format!("{:?}", alert.source_tool),
                        severity: format!("{:?}", alert.severity),
                        title: alert.title,
                        description: alert.description,
                        target_artifact: alert.target_artifact,
                        timestamp: alert.timestamp,
                    };
                    if let Err(mpsc::error::TrySendError::Full(_)) = self.event_tx.try_send(event) {
                        return Err(Status::resource_exhausted(
                            "NetSentinel event queue is full",
                        ));
                    }
                }
                nexus_ipc::ipc_message::Payload::CommandTrigger(cmd) => {
                    let event = AppEvent::IpcCommand(cmd);
                    if let Err(mpsc::error::TrySendError::Full(_)) = self.event_tx.try_send(event) {
                        return Err(Status::resource_exhausted(
                            "NetSentinel event queue is full",
                        ));
                    }
                }
            }
        }

        Ok(Response::new(msg))
    }
}

pub struct IpcServer {
    socket_path: String,
}

impl IpcServer {
    pub fn new(socket_path: &str) -> Self {
        Self {
            socket_path: socket_path.to_string(),
        }
    }

    pub async fn run(
        self,
        event_tx: mpsc::Sender<AppEvent>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let path = Path::new(&self.socket_path);

        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let (listener, _socket) = bind_socket(path).await?;
        let stream = UnixListenerStream::new(listener);

        let intercom = NexusIntercomImpl { event_tx };
        tonic::transport::Server::builder()
            .add_service(NexusIntercomServer::new(intercom))
            .serve_with_incoming_shutdown(stream, async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;

        Ok(())
    }
}

struct BoundSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl BoundSocket {
    fn new(path: &Path, metadata: &std::fs::Metadata) -> Self {
        Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

async fn bind_socket(path: &Path) -> std::io::Result<(tokio::net::UnixListener, BoundSocket)> {
    let listener = match tokio::net::UnixListener::bind(path) {
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            let metadata = tokio::fs::symlink_metadata(path).await?;
            if !metadata.file_type().is_socket() {
                return Err(error);
            }
            match tokio::net::UnixStream::connect(path).await {
                Err(connect_error)
                    if connect_error.kind() == std::io::ErrorKind::ConnectionRefused =>
                {
                    drop(BoundSocket::new(path, &metadata));
                    tokio::net::UnixListener::bind(path)?
                }
                _ => return Err(error),
            }
        }
        result => result?,
    };

    let metadata = tokio::fs::symlink_metadata(path).await?;
    Ok((listener, BoundSocket::new(path, &metadata)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listener_preserves_occupied_paths_and_cleans_up_after_shutdown() {
        let directory = tempfile::tempdir().expect("temporary Nexus directory");
        let path = directory.path().join("nexus.sock");
        tokio::fs::write(&path, b"keep").await.expect("write file");
        assert!(bind_socket(&path).await.is_err());
        assert_eq!(tokio::fs::read(&path).await.expect("read file"), b"keep");
        tokio::fs::remove_file(&path).await.expect("remove file");

        // A stale socket left by an interrupted previous process is reusable.
        drop(tokio::net::UnixListener::bind(&path).expect("bind stale socket"));
        let (listener, socket) = bind_socket(&path).await.expect("bind listener");
        assert!(bind_socket(&path).await.is_err());
        let client = tokio::net::UnixStream::connect(&path).await;
        assert!(client.is_ok());
        drop(listener);
        drop(socket);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn nexus_host_event_reaches_the_ui_channel() {
        let (event_tx, mut event_rx) = mpsc::channel(1);
        let service = NexusIntercomImpl { event_tx };
        let host = nexus_ipc::NetworkHost {
            ip_address: "127.0.0.1".to_string(),
            ..Default::default()
        };
        service
            .trigger_action(Request::new(IpcMessage {
                payload: Some(nexus_ipc::ipc_message::Payload::HostDiscovered(host)),
            }))
            .await
            .expect("deliver host event");
        assert!(matches!(
            event_rx.try_recv(),
            Ok(AppEvent::DeviceFound(device)) if device.ip == "127.0.0.1"
        ));
    }
}
