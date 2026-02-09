use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;

use crate::capture::packet::{ParsedPacket, Protocol};

/// Aggregated traffic statistics for a time interval.
#[derive(Debug, Clone, Serialize)]
pub struct TrafficStats {
    pub interval_start: DateTime<Utc>,
    pub interval_seconds: u32,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub icmp_packets: u64,
    pub other_packets: u64,
    pub tcp_bytes: u64,
    pub udp_bytes: u64,
    pub icmp_bytes: u64,
    pub other_bytes: u64,
    pub unique_src_ips: u32,
    pub unique_dst_ips: u32,
    pub syn_count: u64,
    pub rst_count: u64,
}

/// In-memory accumulator for building TrafficStats over an interval.
pub struct StatsAccumulator {
    pub interval_start: DateTime<Utc>,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub icmp_packets: u64,
    pub other_packets: u64,
    pub tcp_bytes: u64,
    pub udp_bytes: u64,
    pub icmp_bytes: u64,
    pub other_bytes: u64,
    pub src_ips: HashSet<IpAddr>,
    pub dst_ips: HashSet<IpAddr>,
    pub syn_count: u64,
    pub rst_count: u64,
}

impl StatsAccumulator {
    pub fn new(interval_start: DateTime<Utc>) -> Self {
        Self {
            interval_start,
            total_packets: 0,
            total_bytes: 0,
            tcp_packets: 0,
            udp_packets: 0,
            icmp_packets: 0,
            other_packets: 0,
            tcp_bytes: 0,
            udp_bytes: 0,
            icmp_bytes: 0,
            other_bytes: 0,
            src_ips: HashSet::new(),
            dst_ips: HashSet::new(),
            syn_count: 0,
            rst_count: 0,
        }
    }

    pub fn record_packet(&mut self, pkt: &ParsedPacket) {
        self.total_packets += 1;
        self.total_bytes += pkt.total_len as u64;

        let len = pkt.total_len as u64;
        match pkt.protocol {
            Protocol::Tcp => {
                self.tcp_packets += 1;
                self.tcp_bytes += len;
            }
            Protocol::Udp => {
                self.udp_packets += 1;
                self.udp_bytes += len;
            }
            Protocol::Icmp | Protocol::Icmpv6 => {
                self.icmp_packets += 1;
                self.icmp_bytes += len;
            }
            Protocol::Other(_) => {
                self.other_packets += 1;
                self.other_bytes += len;
            }
        }

        if let Some(ip) = pkt.src_ip {
            self.src_ips.insert(ip);
        }
        if let Some(ip) = pkt.dst_ip {
            self.dst_ips.insert(ip);
        }

        if let Some(ref flags) = pkt.tcp_flags {
            if flags.syn && !flags.ack {
                self.syn_count += 1;
            }
            if flags.rst {
                self.rst_count += 1;
            }
        }
    }

    pub fn finalize(self, interval_seconds: u32) -> TrafficStats {
        TrafficStats {
            interval_start: self.interval_start,
            interval_seconds,
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            tcp_packets: self.tcp_packets,
            udp_packets: self.udp_packets,
            icmp_packets: self.icmp_packets,
            other_packets: self.other_packets,
            tcp_bytes: self.tcp_bytes,
            udp_bytes: self.udp_bytes,
            icmp_bytes: self.icmp_bytes,
            other_bytes: self.other_bytes,
            unique_src_ips: self.src_ips.len() as u32,
            unique_dst_ips: self.dst_ips.len() as u32,
            syn_count: self.syn_count,
            rst_count: self.rst_count,
        }
    }
}

/// A top talker entry for a given interval.
#[derive(Debug, Clone, Serialize)]
pub struct TopTalker {
    pub interval_start: DateTime<Utc>,
    pub ip_address: IpAddr,
    pub direction: String,
    pub packet_count: u64,
    pub byte_count: u64,
}

/// A tracked network connection.
#[derive(Debug, Clone, Serialize)]
pub struct TrackedConnection {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: String,
    pub state: ConnectionState,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packets_to_dst: u64,
    pub packets_to_src: u64,
    pub bytes_to_dst: u64,
    pub bytes_to_src: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ConnectionState {
    New,
    Established,
    Closing,
    Closed,
}

impl std::fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectionState::New => write!(f, "new"),
            ConnectionState::Established => write!(f, "established"),
            ConnectionState::Closing => write!(f, "closing"),
            ConnectionState::Closed => write!(f, "closed"),
        }
    }
}

/// An application-level event log entry.
#[derive(Debug, Clone, Serialize)]
pub struct AppEvent {
    pub level: String,
    pub source: String,
    pub message: String,
    pub metadata: Option<serde_json::Value>,
}

// --- Device Security models ---

/// A DNS query record for storage.
#[derive(Debug, Clone, Serialize)]
pub struct DnsQueryRecord {
    pub timestamp: String,
    pub device_mac: Option<String>,
    pub device_ip: Option<String>,
    pub query_name: String,
    pub query_type: String,
    pub response_ips: Option<String>,
    pub response_code: Option<String>,
    pub dns_server_ip: Option<String>,
    pub is_plaintext: bool,
    pub is_external_dns: bool,
}

/// A device record for upsert into the devices table.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceRecord {
    pub mac_address: String,
    pub last_ipv4: Option<String>,
    pub last_ipv6: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub dns_query_count: u64,
    pub alert_count: u64,
}

/// A protocol security event for storage.
#[derive(Debug, Clone, Serialize)]
pub struct ProtocolEventRecord {
    pub timestamp: String,
    pub device_mac: Option<String>,
    pub device_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub protocol: Option<String>,
    pub event_type: String,
    pub detail: Option<serde_json::Value>,
    pub severity: String,
}
