pub mod types;

use chrono::Utc;
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};
use uuid::Uuid;

use types::{Alert, AlertSource, Severity};
use crate::detection::port_scan::PortScanEvent;
use crate::storage::StorageEvent;

/// Converts detection events into alerts and sends them to storage and broadcast.
pub struct AlertManager {
    storage_tx: mpsc::Sender<StorageEvent>,
    alert_broadcast: broadcast::Sender<Alert>,
}

impl AlertManager {
    pub fn new(
        storage_tx: mpsc::Sender<StorageEvent>,
        alert_broadcast: broadcast::Sender<Alert>,
    ) -> Self {
        Self {
            storage_tx,
            alert_broadcast,
        }
    }

    /// Create and dispatch an alert from a port scan detection event.
    pub async fn alert_port_scan(&self, event: PortScanEvent) {
        let ports_str = event
            .ports_sample
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");

        let msg = format!(
            "Possible {} port scan: {} -> {} ({} ports in window, sample: [{}])",
            event.scan_type, event.src_ip, event.dst_ip, event.port_count, ports_str
        );

        let alert = Alert {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            severity: Severity::High,
            source: AlertSource::PortScan,
            msg: msg.clone(),
            src_ip: Some(event.src_ip),
            src_port: None,
            dst_ip: Some(event.dst_ip),
            dst_port: None,
            protocol: Some(match event.scan_type {
                crate::detection::port_scan::ScanType::Syn => "TCP",
                crate::detection::port_scan::ScanType::Connect => "TCP",
                crate::detection::port_scan::ScanType::Udp => "UDP",
            }.to_string()),
            rule_sid: None,
            rule_classtype: Some("attempted-recon".to_string()),
            rule_priority: Some(2),
            packet_data: None,
            acknowledged: false,
            metadata: Some(serde_json::json!({
                "scan_type": event.scan_type.to_string(),
                "port_count": event.port_count,
                "ports_sample": event.ports_sample,
            })),
        };

        info!(
            severity = %alert.severity,
            source = %alert.source,
            src = %event.src_ip,
            dst = %event.dst_ip,
            "ALERT: {}",
            msg
        );

        // Send to storage
        if let Err(e) = self.storage_tx.send(StorageEvent::WriteAlert(alert.clone())).await {
            warn!("failed to send alert to storage: {}", e);
        }

        // Broadcast to WebSocket clients (ignore if no receivers)
        let _ = self.alert_broadcast.send(alert);
    }

    /// Create and dispatch a generic alert (used by rule engine in Phase 4).
    pub async fn alert_generic(&self, alert: Alert) {
        info!(
            severity = %alert.severity,
            source = %alert.source,
            "ALERT: {}",
            alert.msg
        );

        if let Err(e) = self.storage_tx.send(StorageEvent::WriteAlert(alert.clone())).await {
            warn!("failed to send alert to storage: {}", e);
        }

        let _ = self.alert_broadcast.send(alert);
    }
}
