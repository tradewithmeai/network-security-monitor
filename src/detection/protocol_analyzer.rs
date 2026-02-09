use std::collections::HashMap;
use std::time::Instant;

use chrono::Utc;

use crate::capture::packet::{ParsedPacket, Protocol};
use crate::storage::models::ProtocolEventRecord;

/// Events produced by the protocol security analyzer.
pub struct ProtocolSecurityEvent {
    pub record: ProtocolEventRecord,
    pub alert_msg: String,
    pub severity: &'static str,
}

pub struct ProtocolAnalyzer {
    /// Cooldown per (device_mac, event_type) to prevent alert spam.
    cooldown: HashMap<(String, String), Instant>,
    cooldown_secs: u64,
}

impl ProtocolAnalyzer {
    pub fn new() -> Self {
        Self {
            cooldown: HashMap::new(),
            cooldown_secs: 300,
        }
    }

    pub fn process_packet(&mut self, pkt: &ParsedPacket) -> Vec<ProtocolSecurityEvent> {
        let mut events = Vec::new();

        if pkt.protocol != Protocol::Tcp || pkt.payload_data.is_empty() {
            return events;
        }

        let device_mac = pkt.src_mac.clone().unwrap_or_default();
        let payload = &pkt.payload_data;
        let dst_port = pkt.dst_port.unwrap_or(0);

        // Plaintext HTTP detection
        if is_http_request(payload) {
            if self.check_cooldown(&device_mac, "plaintext_http") {
                let url_hint = extract_http_host(payload);
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "plaintext_http", serde_json::json!({
                        "hint": url_hint,
                    }), "medium"),
                    alert_msg: format!(
                        "Plaintext HTTP detected from {} to {}:{} ({})",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        dst_port,
                        url_hint.unwrap_or_default(),
                    ),
                    severity: "medium",
                });
            }
        }

        // FTP cleartext
        if dst_port == 21 && (starts_with_ci(payload, b"USER ") || starts_with_ci(payload, b"PASS ")) {
            if self.check_cooldown(&device_mac, "cleartext_ftp") {
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "cleartext_ftp", serde_json::json!({
                        "note": "FTP credentials sent in cleartext"
                    }), "high"),
                    alert_msg: format!(
                        "FTP cleartext credentials from {} to {}",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    ),
                    severity: "high",
                });
            }
        }

        // Telnet
        if dst_port == 23 && payload.len() > 0 {
            if self.check_cooldown(&device_mac, "telnet") {
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "telnet", serde_json::json!({}), "high"),
                    alert_msg: format!(
                        "Telnet connection from {} to {}",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    ),
                    severity: "high",
                });
            }
        }

        // SMTP unencrypted
        if dst_port == 25 && (starts_with_ci(payload, b"EHLO ") || starts_with_ci(payload, b"HELO ")) {
            if self.check_cooldown(&device_mac, "cleartext_smtp") {
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "cleartext_smtp", serde_json::json!({}), "medium"),
                    alert_msg: format!(
                        "Unencrypted SMTP from {} to {}",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    ),
                    severity: "medium",
                });
            }
        }

        // POP3 cleartext
        if dst_port == 110 && payload.len() > 0 {
            if self.check_cooldown(&device_mac, "cleartext_pop3") {
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "cleartext_pop3", serde_json::json!({}), "medium"),
                    alert_msg: format!(
                        "Cleartext POP3 from {} to {}",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    ),
                    severity: "medium",
                });
            }
        }

        // IMAP cleartext
        if dst_port == 143 && payload.len() > 0 {
            if self.check_cooldown(&device_mac, "cleartext_imap") {
                events.push(ProtocolSecurityEvent {
                    record: self.make_record(pkt, "cleartext_imap", serde_json::json!({}), "medium"),
                    alert_msg: format!(
                        "Cleartext IMAP from {} to {}",
                        pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                        pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                    ),
                    severity: "medium",
                });
            }
        }

        // TLS version detection + SNI extraction
        if let Some(tls_info) = parse_tls_client_hello(payload) {
            // Flag old TLS versions
            if tls_info.version_major == 3 && tls_info.version_minor <= 2 {
                let version_str = match tls_info.version_minor {
                    0 => "SSL 3.0",
                    1 => "TLS 1.0",
                    2 => "TLS 1.1",
                    _ => "unknown",
                };
                if self.check_cooldown(&device_mac, &format!("old_tls_{}", dst_port)) {
                    events.push(ProtocolSecurityEvent {
                        record: self.make_record(pkt, "old_tls", serde_json::json!({
                            "version": version_str,
                            "sni": tls_info.sni,
                        }), "low"),
                        alert_msg: format!(
                            "Deprecated {} from {} to {}:{} (SNI: {})",
                            version_str,
                            pkt.src_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                            pkt.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                            dst_port,
                            tls_info.sni.as_deref().unwrap_or("unknown"),
                        ),
                        severity: "low",
                    });
                }
            }

            // Log TLS SNI as a protocol event (info-level, no alert)
            if let Some(ref sni) = tls_info.sni {
                if self.check_cooldown(&device_mac, &format!("tls_sni_{}_{}", sni, dst_port)) {
                    events.push(ProtocolSecurityEvent {
                        record: self.make_record(pkt, "tls_connection", serde_json::json!({
                            "sni": sni,
                            "tls_version": format!("{}.{}", tls_info.version_major, tls_info.version_minor),
                        }), "info"),
                        alert_msg: String::new(), // No alert for TLS connections
                        severity: "info",
                    });
                }
            }
        }

        events
    }

    fn make_record(
        &self,
        pkt: &ParsedPacket,
        event_type: &str,
        detail: serde_json::Value,
        severity: &str,
    ) -> ProtocolEventRecord {
        ProtocolEventRecord {
            timestamp: Utc::now().to_rfc3339(),
            device_mac: pkt.src_mac.clone(),
            device_ip: pkt.src_ip.map(|ip| ip.to_string()),
            dst_ip: pkt.dst_ip.map(|ip| ip.to_string()),
            dst_port: pkt.dst_port,
            protocol: Some("TCP".into()),
            event_type: event_type.to_string(),
            detail: Some(detail),
            severity: severity.to_string(),
        }
    }

    fn check_cooldown(&mut self, device_mac: &str, key: &str) -> bool {
        let cache_key = (device_mac.to_string(), key.to_string());
        let now = Instant::now();
        if let Some(last) = self.cooldown.get(&cache_key) {
            if now.duration_since(*last).as_secs() < self.cooldown_secs {
                return false;
            }
        }
        self.cooldown.insert(cache_key, now);
        true
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.cooldown
            .retain(|_, ts| now.duration_since(*ts).as_secs() < self.cooldown_secs * 2);
    }
}

/// Check if payload starts with an HTTP request method.
fn is_http_request(payload: &[u8]) -> bool {
    starts_with_ci(payload, b"GET ")
        || starts_with_ci(payload, b"POST ")
        || starts_with_ci(payload, b"PUT ")
        || starts_with_ci(payload, b"DELETE ")
        || starts_with_ci(payload, b"HEAD ")
        || starts_with_ci(payload, b"PATCH ")
        || starts_with_ci(payload, b"OPTIONS ")
        || starts_with_ci(payload, b"HTTP/1.")
}

fn starts_with_ci(data: &[u8], prefix: &[u8]) -> bool {
    if data.len() < prefix.len() {
        return false;
    }
    data[..prefix.len()]
        .iter()
        .zip(prefix)
        .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

/// Try to extract the Host header from an HTTP request.
fn extract_http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines().take(20) {
        if line.len() > 6 && line[..5].eq_ignore_ascii_case("host:") {
            return Some(line[5..].trim().to_string());
        }
    }
    None
}

struct TlsInfo {
    version_major: u8,
    version_minor: u8,
    sni: Option<String>,
}

/// Parse a TLS ClientHello to extract version and SNI.
fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsInfo> {
    // TLS record: content_type(1) + version(2) + length(2) + handshake_type(1) + ...
    if payload.len() < 6 {
        return None;
    }

    // Content type 0x16 = Handshake
    if payload[0] != 0x16 {
        return None;
    }

    let _record_version_major = payload[1];
    let _record_version_minor = payload[2];

    // Handshake type 0x01 = ClientHello
    if payload.len() < 6 || payload[5] != 0x01 {
        return None;
    }

    // ClientHello body starts at offset 9 (after handshake header)
    if payload.len() < 43 {
        return None;
    }

    // Client version is at offset 9-10
    let client_version_major = payload[9];
    let client_version_minor = payload[10];

    // Skip: random(32) starting at 11
    let mut offset = 43; // 9 + 2 (version) + 32 (random)

    // Session ID length
    if offset >= payload.len() {
        return Some(TlsInfo {
            version_major: client_version_major,
            version_minor: client_version_minor,
            sni: None,
        });
    }
    let session_id_len = payload[offset] as usize;
    offset += 1 + session_id_len;

    // Cipher suites length (2 bytes)
    if offset + 2 > payload.len() {
        return Some(TlsInfo {
            version_major: client_version_major,
            version_minor: client_version_minor,
            sni: None,
        });
    }
    let cipher_suites_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
    offset += 2 + cipher_suites_len;

    // Compression methods length (1 byte)
    if offset >= payload.len() {
        return Some(TlsInfo {
            version_major: client_version_major,
            version_minor: client_version_minor,
            sni: None,
        });
    }
    let compression_len = payload[offset] as usize;
    offset += 1 + compression_len;

    // Extensions length (2 bytes)
    if offset + 2 > payload.len() {
        return Some(TlsInfo {
            version_major: client_version_major,
            version_minor: client_version_minor,
            sni: None,
        });
    }
    let extensions_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
    offset += 2;

    let extensions_end = (offset + extensions_len).min(payload.len());

    // Walk extensions looking for SNI (type 0x0000)
    let mut sni = None;
    while offset + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let ext_len = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]) as usize;
        offset += 4;

        if ext_type == 0x0000 && ext_len > 5 && offset + ext_len <= extensions_end {
            // SNI extension: list_length(2) + type(1) + name_length(2) + name
            let name_len =
                u16::from_be_bytes([payload[offset + 3], payload[offset + 4]]) as usize;
            if offset + 5 + name_len <= extensions_end {
                if let Ok(name) = std::str::from_utf8(&payload[offset + 5..offset + 5 + name_len])
                {
                    sni = Some(name.to_string());
                }
            }
        }

        offset += ext_len;
    }

    Some(TlsInfo {
        version_major: client_version_major,
        version_minor: client_version_minor,
        sni,
    })
}
