use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

use chrono::Utc;

use crate::capture::packet::{ParsedPacket, Protocol};
use crate::storage::models::DnsQueryRecord;

/// Events produced by the DNS analyzer.
pub enum DnsEvent {
    /// A DNS query was observed (always emitted for storage).
    Query(DnsQueryRecord),
    /// Plaintext DNS detected (port 53 instead of DoH/DoT).
    PlaintextLeak {
        device_mac: Option<String>,
        device_ip: Option<IpAddr>,
        query_name: String,
        dns_server: Option<IpAddr>,
    },
    /// DNS query going to an unexpected server.
    ExternalDns {
        device_mac: Option<String>,
        device_ip: Option<IpAddr>,
        query_name: String,
        dns_server: IpAddr,
    },
    /// High-entropy domain name (possible DGA/C2).
    SuspiciousDomain {
        device_mac: Option<String>,
        device_ip: Option<IpAddr>,
        query_name: String,
        entropy: f64,
    },
    /// Abnormally long subdomain labels (possible DNS tunneling).
    DnsTunneling {
        device_mac: Option<String>,
        device_ip: Option<IpAddr>,
        query_name: String,
        max_label_len: usize,
    },
    /// Many NXDOMAIN responses in a short window.
    NxdomainStorm {
        device_mac: Option<String>,
        device_ip: Option<IpAddr>,
        count: usize,
    },
}

pub struct DnsAnalyzer {
    local_dns_servers: HashSet<IpAddr>,
    /// Track NXDOMAIN counts per device IP over time windows.
    nxdomain_tracker: HashMap<IpAddr, (Instant, usize)>,
    /// Cooldown for alerts per (device_ip, alert_type_key) to prevent spam.
    alert_cooldown: HashMap<(Option<IpAddr>, String), Instant>,
    cooldown_secs: u64,
}

impl DnsAnalyzer {
    pub fn new(local_dns_servers: &[String]) -> Self {
        let servers: HashSet<IpAddr> = local_dns_servers
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        Self {
            local_dns_servers: servers,
            nxdomain_tracker: HashMap::new(),
            alert_cooldown: HashMap::new(),
            cooldown_secs: 300,
        }
    }

    pub fn process_packet(&mut self, pkt: &ParsedPacket) -> Vec<DnsEvent> {
        let mut events = Vec::new();

        // Only process UDP/TCP port 53 packets with payload
        let is_dns = match (pkt.src_port, pkt.dst_port) {
            (Some(53), _) | (_, Some(53)) => true,
            _ => false,
        };
        if !is_dns || pkt.payload_data.is_empty() {
            return events;
        }
        if pkt.protocol != Protocol::Udp && pkt.protocol != Protocol::Tcp {
            return events;
        }

        let payload = if pkt.protocol == Protocol::Tcp && pkt.payload_data.len() > 2 {
            // TCP DNS has a 2-byte length prefix
            &pkt.payload_data[2..]
        } else {
            &pkt.payload_data
        };

        if let Some(parsed) = parse_dns_packet(payload) {
            let is_query = pkt.dst_port == Some(53);
            let is_response = pkt.src_port == Some(53);

            // Determine device vs DNS server
            let (device_ip, device_mac, dns_server_ip) = if is_query {
                (pkt.src_ip, pkt.src_mac.clone(), pkt.dst_ip)
            } else {
                (pkt.dst_ip, pkt.dst_mac.clone(), pkt.src_ip)
            };

            let is_external = if let Some(server) = dns_server_ip {
                !self.local_dns_servers.is_empty() && !self.local_dns_servers.contains(&server)
            } else {
                false
            };

            for question in &parsed.questions {
                // Always emit a query record for storage
                let record = DnsQueryRecord {
                    timestamp: Utc::now().to_rfc3339(),
                    device_mac: device_mac.clone(),
                    device_ip: device_ip.map(|ip| ip.to_string()),
                    query_name: question.name.clone(),
                    query_type: question.qtype_str.clone(),
                    response_ips: if !parsed.answers.is_empty() {
                        Some(serde_json::to_string(&parsed.answers).unwrap_or_default())
                    } else {
                        None
                    },
                    response_code: if is_response {
                        Some(rcode_str(parsed.rcode))
                    } else {
                        None
                    },
                    dns_server_ip: dns_server_ip.map(|ip| ip.to_string()),
                    is_plaintext: true, // Port 53 is always plaintext
                    is_external_dns: is_external,
                };
                events.push(DnsEvent::Query(record));

                // Plaintext DNS leak alert (only on queries, not responses)
                if is_query && self.check_cooldown(device_ip, "plaintext_dns") {
                    events.push(DnsEvent::PlaintextLeak {
                        device_mac: device_mac.clone(),
                        device_ip,
                        query_name: question.name.clone(),
                        dns_server: dns_server_ip,
                    });
                }

                // External DNS server alert
                if is_query && is_external {
                    if let Some(server) = dns_server_ip {
                        if self.check_cooldown(device_ip, &format!("ext_dns_{}", server)) {
                            events.push(DnsEvent::ExternalDns {
                                device_mac: device_mac.clone(),
                                device_ip,
                                query_name: question.name.clone(),
                                dns_server: server,
                            });
                        }
                    }
                }

                // Suspicious domain (high entropy)
                if is_query {
                    let entropy = shannon_entropy(&question.name);
                    if entropy > 4.3
                        && question.name.len() > 30
                        && !is_known_cloud_domain(&question.name)
                    {
                        if self.check_cooldown(device_ip, &format!("dga_{}", &question.name)) {
                            events.push(DnsEvent::SuspiciousDomain {
                                device_mac: device_mac.clone(),
                                device_ip,
                                query_name: question.name.clone(),
                                entropy,
                            });
                        }
                    }

                    // DNS tunneling check (long labels)
                    let max_label = question.name.split('.').map(|l| l.len()).max().unwrap_or(0);
                    if max_label > 50 && !is_known_cloud_domain(&question.name) {
                        if self.check_cooldown(device_ip, "dns_tunnel") {
                            events.push(DnsEvent::DnsTunneling {
                                device_mac: device_mac.clone(),
                                device_ip,
                                query_name: question.name.clone(),
                                max_label_len: max_label,
                            });
                        }
                    }
                }
            }

            // NXDOMAIN storm detection on responses
            if is_response && parsed.rcode == 3 {
                if let Some(dev_ip) = device_ip {
                    let now = Instant::now();
                    let entry = self.nxdomain_tracker.entry(dev_ip).or_insert((now, 0));
                    if now.duration_since(entry.0).as_secs() > 60 {
                        *entry = (now, 0);
                    }
                    entry.1 += 1;
                    let should_alert = entry.1 >= 50;
                    let current_count = entry.1;
                    if should_alert && self.check_cooldown(Some(dev_ip), "nxdomain_storm") {
                        events.push(DnsEvent::NxdomainStorm {
                            device_mac: device_mac.clone(),
                            device_ip: Some(dev_ip),
                            count: current_count,
                        });
                        if let Some(entry) = self.nxdomain_tracker.get_mut(&dev_ip) {
                            entry.1 = 0;
                        }
                    }
                }
            }
        }

        events
    }

    fn check_cooldown(&mut self, device_ip: Option<IpAddr>, key: &str) -> bool {
        let cache_key = (device_ip, key.to_string());
        let now = Instant::now();
        if let Some(last) = self.alert_cooldown.get(&cache_key) {
            if now.duration_since(*last).as_secs() < self.cooldown_secs {
                return false;
            }
        }
        self.alert_cooldown.insert(cache_key, now);
        true
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.nxdomain_tracker
            .retain(|_, (ts, _)| now.duration_since(*ts).as_secs() < 120);
        self.alert_cooldown
            .retain(|_, ts| now.duration_since(*ts).as_secs() < self.cooldown_secs * 2);
    }
}

// --- DNS wire format parser ---

struct DnsParsed {
    questions: Vec<DnsQuestion>,
    answers: Vec<String>,
    rcode: u8,
}

struct DnsQuestion {
    name: String,
    qtype_str: String,
}

fn parse_dns_packet(data: &[u8]) -> Option<DnsParsed> {
    if data.len() < 12 {
        return None;
    }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;

    let mut offset = 12;
    let mut questions = Vec::new();

    // Parse questions
    for _ in 0..qdcount.min(10) {
        let (name, new_offset) = parse_dns_name(data, offset)?;
        offset = new_offset;
        if offset + 4 > data.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        offset += 4; // skip qtype + qclass

        questions.push(DnsQuestion {
            name,
            qtype_str: qtype_to_string(qtype),
        });
    }

    // Parse answers (just extract A/AAAA record data)
    let mut answers = Vec::new();
    for _ in 0..ancount.min(20) {
        // Skip name (could be pointer)
        let (_, new_offset) = parse_dns_name(data, offset)?;
        offset = new_offset;
        if offset + 10 > data.len() {
            break;
        }
        let atype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > data.len() {
            break;
        }

        match atype {
            1 if rdlength == 4 => {
                // A record
                let ip = format!("{}.{}.{}.{}", data[offset], data[offset + 1], data[offset + 2], data[offset + 3]);
                answers.push(ip);
            }
            28 if rdlength == 16 => {
                // AAAA record
                let mut parts = Vec::new();
                for i in 0..8 {
                    let val = u16::from_be_bytes([data[offset + i * 2], data[offset + i * 2 + 1]]);
                    parts.push(format!("{:x}", val));
                }
                answers.push(parts.join(":"));
            }
            _ => {}
        }

        offset += rdlength;
    }

    Some(DnsParsed {
        questions,
        answers,
        rcode,
    })
}

/// Parse a DNS label-encoded name starting at `offset`.
/// Handles compression pointers (0xC0 prefix).
fn parse_dns_name(data: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut return_offset = 0;
    let mut seen_pointers = 0;

    loop {
        if offset >= data.len() {
            return None;
        }
        let len = data[offset] as usize;
        if len == 0 {
            if !jumped {
                return_offset = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer
            if offset + 1 >= data.len() {
                return None;
            }
            if !jumped {
                return_offset = offset + 2;
            }
            let ptr = ((len & 0x3F) << 8) | data[offset + 1] as usize;
            offset = ptr;
            jumped = true;
            seen_pointers += 1;
            if seen_pointers > 10 {
                return None; // prevent loops
            }
            continue;
        }
        offset += 1;
        if offset + len > data.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&data[offset..offset + len]).to_string();
        labels.push(label);
        offset += len;
    }

    let name = labels.join(".");
    Some((name, return_offset))
}

fn qtype_to_string(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        _ => format!("TYPE{}", qtype),
    }
}

fn rcode_str(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        _ => format!("RCODE{}", rcode),
    }
}

/// Known cloud/CDN domain suffixes that legitimately have long, high-entropy names.
/// These are excluded from DGA and tunneling heuristics.
const KNOWN_CLOUD_SUFFIXES: &[&str] = &[
    ".amazonaws.com",
    ".cloudfront.net",
    ".azurewebsites.net",
    ".azure.com",
    ".azure-dns.com",
    ".windows.net",
    ".microsoftonline.com",
    ".googleapis.com",
    ".googleusercontent.com",
    ".google.com",
    ".gstatic.com",
    ".cloudflare.com",
    ".cloudflare-dns.com",
    ".akamaiedge.net",
    ".akamai.net",
    ".akadns.net",
    ".edgekey.net",
    ".edgesuite.net",
    ".fastly.net",
    ".cdn77.org",
    ".incapdns.net",
    ".trafficmanager.net",
    ".datadoghq.com",
    ".datadoghq.eu",
    ".sentry.io",
    ".newrelic.com",
    ".nr-data.net",
    ".pendo.io",
    ".segment.io",
    ".segment.com",
    ".launchdarkly.com",
    ".doubleclick.net",
    ".googlesyndication.com",
    ".facebook.com",
    ".fbcdn.net",
    ".apple.com",
    ".icloud.com",
    ".apple-dns.net",
    ".mzstatic.com",
    ".github.com",
    ".github.io",
    ".githubusercontent.com",
    ".elb.amazonaws.com",
    ".s3.amazonaws.com",
    ".execute-api.amazonaws.com",
];

fn is_known_cloud_domain(name: &str) -> bool {
    let lower = name.to_lowercase();
    KNOWN_CLOUD_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Calculate Shannon entropy of a string (ignoring dots).
fn shannon_entropy(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().filter(|c| *c != '.').collect();
    if chars.is_empty() {
        return 0.0;
    }
    let len = chars.len() as f64;
    let mut freq = HashMap::new();
    for c in &chars {
        *freq.entry(c).or_insert(0u32) += 1;
    }
    let mut entropy = 0.0;
    for count in freq.values() {
        let p = *count as f64 / len;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dns_name_simple() {
        // Encode "example.com" in DNS wire format
        let data = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header padding
            0x00, 0x00, 0x00, 0x00,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', // "example" label
            0x03, b'c', b'o', b'm', // "com" label
            0x00, // root
        ];
        let (name, offset) = parse_dns_name(&data, 12).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(offset, 25);
    }

    #[test]
    fn test_parse_dns_name_with_pointer() {
        // Name with compression pointer
        let mut data = vec![0u8; 20];
        // Put "com" at offset 12
        data[12] = 3;
        data[13] = b'c';
        data[14] = b'o';
        data[15] = b'm';
        data[16] = 0; // root
        // Put a pointer to offset 12 at position 17
        data[17] = 0xC0;
        data[18] = 12;

        let (name, _) = parse_dns_name(&data, 12).unwrap();
        assert_eq!(name, "com");

        // Now a name that uses the pointer
        // "test" + pointer to offset 12
        data.push(4); // length 4 at index 20
        data.push(b't');
        data.push(b'e');
        data.push(b's');
        data.push(b't');
        data.push(0xC0); // pointer
        data.push(12); // to offset 12

        let (name, _) = parse_dns_name(&data, 20).unwrap();
        assert_eq!(name, "test.com");
    }

    #[test]
    fn test_parse_dns_packet_query() {
        // Minimal DNS query for "test.com" type A
        let mut pkt = vec![
            0x12, 0x34, // transaction ID
            0x01, 0x00, // flags: standard query
            0x00, 0x01, // questions: 1
            0x00, 0x00, // answers: 0
            0x00, 0x00, // authority: 0
            0x00, 0x00, // additional: 0
        ];
        // Question: test.com type A class IN
        pkt.extend_from_slice(&[
            0x04, b't', b'e', b's', b't',
            0x03, b'c', b'o', b'm',
            0x00,       // root
            0x00, 0x01, // type A
            0x00, 0x01, // class IN
        ]);

        let parsed = parse_dns_packet(&pkt).unwrap();
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].name, "test.com");
        assert_eq!(parsed.questions[0].qtype_str, "A");
        assert_eq!(parsed.rcode, 0);
    }

    #[test]
    fn test_parse_dns_packet_response_with_answer() {
        let mut pkt = vec![
            0x12, 0x34, // transaction ID
            0x81, 0x80, // flags: response, no error
            0x00, 0x01, // questions: 1
            0x00, 0x01, // answers: 1
            0x00, 0x00,
            0x00, 0x00,
        ];
        // Question
        pkt.extend_from_slice(&[
            0x04, b't', b'e', b's', b't',
            0x03, b'c', b'o', b'm',
            0x00, 0x00, 0x01, 0x00, 0x01,
        ]);
        // Answer: pointer to name, type A, class IN, TTL, rdlen 4, IP
        pkt.extend_from_slice(&[
            0xC0, 12,   // pointer to question name
            0x00, 0x01, // type A
            0x00, 0x01, // class IN
            0x00, 0x00, 0x00, 0x3C, // TTL = 60
            0x00, 0x04, // rdlength = 4
            0x01, 0x02, 0x03, 0x04, // IP 1.2.3.4
        ]);

        let parsed = parse_dns_packet(&pkt).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0], "1.2.3.4");
    }

    #[test]
    fn test_parse_dns_nxdomain() {
        let pkt = vec![
            0x12, 0x34,
            0x81, 0x83, // flags: response, NXDOMAIN (rcode=3)
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, b'f', b'o', b'o',
            0x03, b'b', b'a', b'r',
            0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let parsed = parse_dns_packet(&pkt).unwrap();
        assert_eq!(parsed.rcode, 3);
        assert_eq!(parsed.questions[0].name, "foo.bar");
    }

    #[test]
    fn test_parse_dns_too_short() {
        assert!(parse_dns_packet(&[0; 5]).is_none());
    }

    #[test]
    fn test_shannon_entropy_uniform() {
        // All unique characters should have high entropy
        let e = shannon_entropy("abcdefghijklmnop");
        assert!(e > 3.5, "entropy should be high for uniform distribution: {}", e);
    }

    #[test]
    fn test_shannon_entropy_repeated() {
        // All same character should have zero entropy
        let e = shannon_entropy("aaaaaaaaaa");
        assert!(e < 0.01, "entropy should be near 0 for repeated: {}", e);
    }

    #[test]
    fn test_is_known_cloud_domain() {
        assert!(is_known_cloud_domain("something.amazonaws.com"));
        assert!(is_known_cloud_domain("cdn.cloudflare.com"));
        assert!(!is_known_cloud_domain("evil-c2.badactor.xyz"));
    }

    #[test]
    fn test_qtype_to_string() {
        assert_eq!(qtype_to_string(1), "A");
        assert_eq!(qtype_to_string(28), "AAAA");
        assert_eq!(qtype_to_string(15), "MX");
        assert_eq!(qtype_to_string(999), "TYPE999");
    }

    #[test]
    fn test_rcode_str() {
        assert_eq!(rcode_str(0), "NOERROR");
        assert_eq!(rcode_str(3), "NXDOMAIN");
        assert_eq!(rcode_str(5), "REFUSED");
    }
}
