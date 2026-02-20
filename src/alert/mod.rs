pub mod types;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};
use uuid::Uuid;

use types::{Alert, AlertSource, Severity};
use crate::detection::port_scan::PortScanEvent;
use crate::storage::StorageEvent;

/// Converts detection events into alerts and sends them to storage and broadcast.
/// Includes a deduplication cache to suppress repeated identical alerts.
pub struct AlertManager {
    storage_tx: mpsc::Sender<StorageEvent>,
    alert_broadcast: broadcast::Sender<Alert>,
    dedup: Mutex<DedupCache>,
}

/// Deduplication cache. Keyed by (source, classtype, identifying_ip).
struct DedupCache {
    entries: HashMap<String, DedupEntry>,
    window_secs: u64,
}

struct DedupEntry {
    last_fired: Instant,
    suppressed_count: u64,
}

impl DedupCache {
    fn new(window_secs: u64) -> Self {
        Self {
            entries: HashMap::new(),
            window_secs,
        }
    }

    /// Returns true if this alert should be emitted (not a duplicate).
    fn should_emit(&mut self, key: &str) -> bool {
        let now = Instant::now();
        if let Some(entry) = self.entries.get_mut(key) {
            if now.duration_since(entry.last_fired).as_secs() < self.window_secs {
                entry.suppressed_count += 1;
                return false;
            }
            // Window expired - log suppression count and reset
            if entry.suppressed_count > 0 {
                debug!(
                    key = key,
                    suppressed = entry.suppressed_count,
                    "alert dedup window reset"
                );
            }
            entry.last_fired = now;
            entry.suppressed_count = 0;
            true
        } else {
            self.entries.insert(
                key.to_string(),
                DedupEntry {
                    last_fired: now,
                    suppressed_count: 0,
                },
            );
            true
        }
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, e| now.duration_since(e.last_fired).as_secs() < self.window_secs * 2);
    }
}

impl AlertManager {
    pub fn new(
        storage_tx: mpsc::Sender<StorageEvent>,
        alert_broadcast: broadcast::Sender<Alert>,
        dedup_window_secs: u64,
    ) -> Self {
        Self {
            storage_tx,
            alert_broadcast,
            dedup: Mutex::new(DedupCache::new(dedup_window_secs)),
        }
    }

    /// Build a dedup key from an alert's identifying characteristics.
    fn dedup_key(alert: &Alert) -> String {
        let src = alert
            .src_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let classtype = alert.rule_classtype.as_deref().unwrap_or("none");
        format!("{}:{}:{}", alert.source, classtype, src)
    }

    /// Periodic cleanup of stale dedup entries (call from detection cleanup interval).
    pub fn cleanup_dedup(&self) {
        if let Ok(mut cache) = self.dedup.lock() {
            cache.cleanup();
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

        self.dispatch(alert).await;
    }

    /// Create and dispatch a generic alert (used by rule engine, device security, etc.).
    pub async fn alert_generic(&self, alert: Alert) {
        self.dispatch(alert).await;
    }

    /// Core dispatch: dedup check -> log -> store -> broadcast.
    async fn dispatch(&self, alert: Alert) {
        // Deduplication check
        let key = Self::dedup_key(&alert);
        {
            let mut cache = self.dedup.lock().unwrap();
            if !cache.should_emit(&key) {
                return;
            }
        }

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
