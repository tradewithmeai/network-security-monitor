pub mod connection_tracker;
pub mod device_profiler;
pub mod dns;
pub mod geoip;
pub mod port_scan;
pub mod protocol_analyzer;
pub mod rules;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::alert::AlertManager;
use crate::alert::types::{Alert, AlertSource, Severity};
use crate::capture::packet::ParsedPacket;
use crate::config::{AlertingConfig, DetectionConfig, DeviceSecurityConfig};
use crate::storage::StorageEvent;
use connection_tracker::ConnectionTracker;
use device_profiler::DeviceProfiler;
use dns::{DnsAnalyzer, DnsEvent};
use port_scan::PortScanDetector;
use protocol_analyzer::ProtocolAnalyzer;

/// Result of a rule hot-reload operation.
pub struct RuleReloadResult {
    pub rule_count: usize,
    pub rules_info: Vec<serde_json::Value>,
}

/// Spawn the detection engine task. Subscribes to the packet broadcast,
/// runs all detectors (port scan + rule engine + device security), and sends alerts.
pub fn spawn_detection_task(
    config: &DetectionConfig,
    device_security: &DeviceSecurityConfig,
    alerting_config: &AlertingConfig,
    mut rule_engine: Option<rules::matcher::RuleEngine>,
    mut packet_rx: broadcast::Receiver<ParsedPacket>,
    storage_tx: mpsc::Sender<StorageEvent>,
    alert_broadcast: broadcast::Sender<Alert>,
    mut shutdown: watch::Receiver<bool>,
    mut rule_reload_rx: Option<mpsc::Receiver<oneshot::Sender<RuleReloadResult>>>,
    rule_files: Vec<String>,
    rule_vars: HashMap<String, String>,
) -> tokio::task::JoinHandle<()> {
    let port_scan_enabled = config.port_scan_enabled;
    let syn_threshold = config.port_scan_syn_threshold;
    let connect_threshold = config.port_scan_connect_threshold;
    let udp_threshold = config.port_scan_udp_threshold;
    let time_window = config.port_scan_time_window_secs;
    let cooldown = config.port_scan_cooldown_secs;

    let dns_enabled = device_security.dns_analysis;
    let profiler_enabled = device_security.device_profiling;
    let protocol_enabled = device_security.protocol_analysis;
    let local_dns_servers = device_security.local_dns_servers.clone();
    let monitored_devices = device_security.monitored_devices.clone();
    let gateway_threshold = device_security.gateway_detection_threshold;
    let ip_change_cooldown = device_security.ip_change_cooldown_secs;
    let dedup_window = alerting_config.dedup_window_secs;

    tokio::spawn(async move {
        let alert_mgr = Arc::new(AlertManager::new(
            storage_tx.clone(),
            alert_broadcast,
            dedup_window,
        ));

        let mut port_scanner = if port_scan_enabled {
            Some(PortScanDetector::new(
                syn_threshold,
                connect_threshold,
                udp_threshold,
                time_window,
                cooldown,
            ))
        } else {
            None
        };

        let mut dns_analyzer = if dns_enabled {
            Some(DnsAnalyzer::new(&local_dns_servers))
        } else {
            None
        };

        let mut device_profiler = if profiler_enabled {
            Some(DeviceProfiler::new(
                &monitored_devices,
                gateway_threshold,
                ip_change_cooldown,
            ))
        } else {
            None
        };

        let mut protocol_analyzer = if protocol_enabled {
            Some(ProtocolAnalyzer::new())
        } else {
            None
        };

        let mut conn_tracker = ConnectionTracker::new();

        let mut cleanup_interval = tokio::time::interval(Duration::from_secs(30));
        cleanup_interval.tick().await;

        let mut packet_count: u64 = 0;

        loop {
            tokio::select! {
                result = packet_rx.recv() => {
                    match result {
                        Ok(pkt) => {
                            packet_count += 1;

                            // Port scan detection
                            if let Some(ref mut scanner) = port_scanner {
                                if let Some(event) = scanner.process_packet(&pkt) {
                                    alert_mgr.alert_port_scan(event).await;
                                }
                            }

                            // Rule engine detection
                            if let Some(ref mut engine) = rule_engine {
                                let matches = engine.process_packet(&pkt);
                                for m in matches {
                                    let alert = rule_match_to_alert(&m.rule, &pkt);
                                    alert_mgr.alert_generic(alert).await;
                                }
                            }

                            // DNS analysis
                            if let Some(ref mut analyzer) = dns_analyzer {
                                let events = analyzer.process_packet(&pkt);
                                for event in events {
                                    match event {
                                        DnsEvent::Query(record) => {
                                            // Track DNS query in device profiler
                                            if let Some(ref mut profiler) = device_profiler {
                                                if let Some(ref mac) = record.device_mac {
                                                    profiler.record_dns_query(mac);
                                                }
                                            }
                                            let _ = storage_tx.send(StorageEvent::WriteDnsQuery(record)).await;
                                        }
                                        DnsEvent::PlaintextLeak { device_mac, device_ip, query_name, dns_server } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::Low,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "Plaintext DNS query for {} from {}",
                                                    query_name,
                                                    device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                                ),
                                                src_ip: device_ip,
                                                src_port: None,
                                                dst_ip: dns_server,
                                                dst_port: Some(53),
                                                protocol: Some("UDP".into()),
                                                rule_sid: None,
                                                rule_classtype: Some("dns-leak".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": device_mac,
                                                    "query_name": query_name,
                                                    "event_type": "plaintext_dns",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                        DnsEvent::ExternalDns { device_mac, device_ip, query_name, dns_server } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::Medium,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "External DNS server {} used by {} (query: {})",
                                                    dns_server,
                                                    device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                                    query_name,
                                                ),
                                                src_ip: device_ip,
                                                src_port: None,
                                                dst_ip: Some(dns_server),
                                                dst_port: Some(53),
                                                protocol: Some("UDP".into()),
                                                rule_sid: None,
                                                rule_classtype: Some("external-dns".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": device_mac,
                                                    "query_name": query_name,
                                                    "dns_server": dns_server.to_string(),
                                                    "event_type": "external_dns",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                        DnsEvent::SuspiciousDomain { device_mac, device_ip, query_name, entropy } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::High,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "Suspicious domain (entropy {:.1}): {} from {}",
                                                    entropy,
                                                    query_name,
                                                    device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                                ),
                                                src_ip: device_ip,
                                                src_port: None,
                                                dst_ip: None,
                                                dst_port: Some(53),
                                                protocol: Some("UDP".into()),
                                                rule_sid: None,
                                                rule_classtype: Some("suspicious-domain".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": device_mac,
                                                    "query_name": query_name,
                                                    "entropy": entropy,
                                                    "event_type": "suspicious_domain",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                        DnsEvent::DnsTunneling { device_mac, device_ip, query_name, max_label_len } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::High,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "Possible DNS tunneling (label len {}): {} from {}",
                                                    max_label_len,
                                                    query_name,
                                                    device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                                ),
                                                src_ip: device_ip,
                                                src_port: None,
                                                dst_ip: None,
                                                dst_port: Some(53),
                                                protocol: Some("UDP".into()),
                                                rule_sid: None,
                                                rule_classtype: Some("dns-tunneling".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": device_mac,
                                                    "query_name": query_name,
                                                    "max_label_len": max_label_len,
                                                    "event_type": "dns_tunneling",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                        DnsEvent::NxdomainStorm { device_mac, device_ip, count } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::Medium,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "NXDOMAIN storm ({} failures) from {}",
                                                    count,
                                                    device_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                                                ),
                                                src_ip: device_ip,
                                                src_port: None,
                                                dst_ip: None,
                                                dst_port: Some(53),
                                                protocol: Some("UDP".into()),
                                                rule_sid: None,
                                                rule_classtype: Some("nxdomain-storm".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": device_mac,
                                                    "count": count,
                                                    "event_type": "nxdomain_storm",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                    }
                                }
                            }

                            // Device profiling
                            if let Some(ref mut profiler) = device_profiler {
                                let events = profiler.process_packet(&pkt);
                                for event in events {
                                    match event {
                                        device_profiler::DeviceEvent::NewDevice { mac, ip, vendor } => {
                                            info!(
                                                mac = %mac,
                                                ip = ?ip,
                                                vendor = ?vendor,
                                                "new device discovered"
                                            );
                                        }
                                        device_profiler::DeviceEvent::IpChanged { mac, old_ip, new_ip } => {
                                            let alert = Alert {
                                                id: Uuid::new_v4().to_string(),
                                                timestamp: Utc::now(),
                                                severity: Severity::Info,
                                                source: AlertSource::DeviceSecurity,
                                                msg: format!(
                                                    "Device {} changed IP: {} -> {}",
                                                    mac, old_ip, new_ip,
                                                ),
                                                src_ip: Some(new_ip),
                                                src_port: None,
                                                dst_ip: None,
                                                dst_port: None,
                                                protocol: None,
                                                rule_sid: None,
                                                rule_classtype: Some("ip-change".into()),
                                                rule_priority: None,
                                                packet_data: None,
                                                acknowledged: false,
                                                metadata: Some(serde_json::json!({
                                                    "device_mac": mac,
                                                    "old_ip": old_ip.to_string(),
                                                    "new_ip": new_ip.to_string(),
                                                    "event_type": "ip_changed",
                                                })),
                                            };
                                            alert_mgr.alert_generic(alert).await;
                                        }
                                    }
                                }
                            }

                            // Protocol security analysis
                            if let Some(ref mut analyzer) = protocol_analyzer {
                                let events = analyzer.process_packet(&pkt);
                                for pse in events {
                                    // Store protocol event
                                    let _ = storage_tx.send(
                                        StorageEvent::WriteProtocolEvent(pse.record)
                                    ).await;

                                    // Generate alert for non-info events
                                    if !pse.alert_msg.is_empty() {
                                        let severity = Severity::from_str_loose(pse.severity);
                                        let alert = Alert {
                                            id: Uuid::new_v4().to_string(),
                                            timestamp: Utc::now(),
                                            severity,
                                            source: AlertSource::DeviceSecurity,
                                            msg: pse.alert_msg,
                                            src_ip: pkt.src_ip,
                                            src_port: pkt.src_port,
                                            dst_ip: pkt.dst_ip,
                                            dst_port: pkt.dst_port,
                                            protocol: Some("TCP".into()),
                                            rule_sid: None,
                                            rule_classtype: Some("insecure-protocol".into()),
                                            rule_priority: None,
                                            packet_data: None,
                                            acknowledged: false,
                                            metadata: None,
                                        };
                                        alert_mgr.alert_generic(alert).await;
                                    }
                                }
                            }

                            // Connection tracking
                            conn_tracker.process_packet(&pkt);
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            debug!(missed = n, "detection engine lagged");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            // Flush connection tracker before exit
                            for record in conn_tracker.flush() {
                                let _ = storage_tx.send(StorageEvent::UpsertConnection(record)).await;
                            }
                            // Flush device profiler before exit
                            if let Some(ref mut profiler) = device_profiler {
                                let records = profiler.flush();
                                for record in records {
                                    let _ = storage_tx.send(StorageEvent::UpsertDevice(record)).await;
                                }
                            }
                            info!(packets = packet_count, "detection engine shutting down");
                            return;
                        }
                    }
                }
                _ = cleanup_interval.tick() => {
                    if let Some(ref mut scanner) = port_scanner {
                        scanner.cleanup();
                    }
                    if let Some(ref mut engine) = rule_engine {
                        engine.cleanup_threshold_state();
                    }
                    if let Some(ref mut analyzer) = dns_analyzer {
                        analyzer.cleanup();
                    }
                    if let Some(ref mut analyzer) = protocol_analyzer {
                        analyzer.cleanup();
                    }
                    alert_mgr.cleanup_dedup();
                    // Flush connection tracker to storage
                    let conn_records = conn_tracker.flush();
                    for record in conn_records {
                        if let Err(e) = storage_tx.send(StorageEvent::UpsertConnection(record)).await {
                            warn!("failed to send connection record: {}", e);
                            break;
                        }
                    }
                    // Flush device profiler stats to storage
                    if let Some(ref mut profiler) = device_profiler {
                        let records = profiler.flush();
                        for record in records {
                            if let Err(e) = storage_tx.send(StorageEvent::UpsertDevice(record)).await {
                                warn!("failed to send device record: {}", e);
                            }
                        }
                    }
                }
                result = async {
                    match rule_reload_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<oneshot::Sender<RuleReloadResult>>>().await,
                    }
                } => {
                    if let Some(reply_tx) = result {
                        let new_engine = rules::load_rule_engine(&rule_files, &rule_vars);
                        let count = new_engine.rule_count();
                        let new_info: Vec<serde_json::Value> = new_engine
                            .rules()
                            .iter()
                            .filter(|r| r.enabled)
                            .map(|r| {
                                serde_json::json!({
                                    "sid": r.sid,
                                    "rev": r.rev,
                                    "msg": &r.msg,
                                    "protocol": format!("{:?}", r.protocol).to_lowercase(),
                                    "classtype": &r.classtype,
                                    "priority": r.priority,
                                    "enabled": r.enabled,
                                })
                            })
                            .collect();
                        rule_engine = Some(new_engine);
                        let _ = reply_tx.send(RuleReloadResult {
                            rule_count: count,
                            rules_info: new_info,
                        });
                        info!(rules = count, "rules hot-reloaded");
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        // Flush connection tracker before exit
                        for record in conn_tracker.flush() {
                            let _ = storage_tx.send(StorageEvent::UpsertConnection(record)).await;
                        }
                        // Flush device profiler before exit
                        if let Some(ref mut profiler) = device_profiler {
                            let records = profiler.flush();
                            for record in records {
                                let _ = storage_tx.send(StorageEvent::UpsertDevice(record)).await;
                            }
                        }
                        info!(packets = packet_count, "detection engine shutting down");
                        return;
                    }
                }
            }
        }
    })
}

/// Convert a rule match into an Alert.
fn rule_match_to_alert(
    rule: &rules::types::Rule,
    pkt: &ParsedPacket,
) -> Alert {
    let severity = match rule.priority {
        Some(p) => Severity::from_priority(p),
        None => Severity::Medium,
    };

    let protocol_str = match rule.protocol {
        rules::types::RuleProtocol::Tcp => "TCP",
        rules::types::RuleProtocol::Udp => "UDP",
        rules::types::RuleProtocol::Icmp => "ICMP",
        rules::types::RuleProtocol::Ip => "IP",
    };

    Alert {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        severity,
        source: AlertSource::RuleEngine,
        msg: rule.msg.clone(),
        src_ip: pkt.src_ip,
        src_port: pkt.src_port,
        dst_ip: pkt.dst_ip,
        dst_port: pkt.dst_port,
        protocol: Some(protocol_str.to_string()),
        rule_sid: Some(rule.sid),
        rule_classtype: rule.classtype.clone(),
        rule_priority: rule.priority,
        packet_data: None,
        acknowledged: false,
        metadata: Some(serde_json::json!({
            "sid": rule.sid,
            "rev": rule.rev,
        })),
    }
}
