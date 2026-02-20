use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::capture::packet::{ParsedPacket, Protocol};

/// A tracked network connection (flow).
struct Flow {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    protocol: &'static str,
    state: FlowState,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    last_seen_instant: Instant,
    packets_to_dst: u64,
    packets_to_src: u64,
    bytes_to_dst: u64,
    bytes_to_src: u64,
    /// Whether this flow has been modified since the last flush.
    dirty: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowState {
    New,
    Established,
    Closing,
    Closed,
}

impl FlowState {
    fn as_str(&self) -> &'static str {
        match self {
            FlowState::New => "new",
            FlowState::Established => "established",
            FlowState::Closing => "closing",
            FlowState::Closed => "closed",
        }
    }
}

/// Canonical flow key: always store with the lower IP:port as "src" to avoid
/// duplicate entries for opposite directions of the same connection.
#[derive(Hash, Eq, PartialEq, Clone)]
struct FlowKey {
    ip_a: IpAddr,
    port_a: u16,
    ip_b: IpAddr,
    port_b: u16,
    protocol: u8,
}

fn make_flow_key(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    proto: u8,
) -> (FlowKey, bool) {
    // Canonical ordering: lower IP first; if equal, lower port first.
    let forward = (src_ip, src_port) <= (dst_ip, dst_port);
    let key = if forward {
        FlowKey {
            ip_a: src_ip,
            port_a: src_port,
            ip_b: dst_ip,
            port_b: dst_port,
            protocol: proto,
        }
    } else {
        FlowKey {
            ip_a: dst_ip,
            port_a: dst_port,
            ip_b: src_ip,
            port_b: src_port,
            protocol: proto,
        }
    };
    (key, forward)
}

/// Record emitted for storage.
pub struct ConnectionRecord {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub state: String,
    pub first_seen: String,
    pub last_seen: String,
    pub packets_to_dst: u64,
    pub packets_to_src: u64,
    pub bytes_to_dst: u64,
    pub bytes_to_src: u64,
}

pub struct ConnectionTracker {
    flows: HashMap<FlowKey, Flow>,
    /// Max idle time before a flow is considered expired (seconds).
    idle_timeout_secs: u64,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            idle_timeout_secs: 120,
        }
    }

    pub fn process_packet(&mut self, pkt: &ParsedPacket) {
        let (src_ip, dst_ip) = match (pkt.src_ip, pkt.dst_ip) {
            (Some(s), Some(d)) => (s, d),
            _ => return,
        };
        let (src_port, dst_port) = match (pkt.src_port, pkt.dst_port) {
            (Some(s), Some(d)) => (s, d),
            _ => return, // Only track TCP/UDP with ports
        };

        let proto_num = match pkt.protocol {
            Protocol::Tcp => 6u8,
            Protocol::Udp => 17u8,
            _ => return, // Only track TCP and UDP
        };
        let proto_str = match pkt.protocol {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            _ => unreachable!(),
        };

        let (key, is_forward) = make_flow_key(src_ip, src_port, dst_ip, dst_port, proto_num);
        let now = Utc::now();
        let now_inst = Instant::now();
        let bytes = pkt.total_len as u64;

        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_seen = now;
            flow.last_seen_instant = now_inst;
            flow.dirty = true;

            if is_forward {
                flow.packets_to_dst += 1;
                flow.bytes_to_dst += bytes;
            } else {
                flow.packets_to_src += 1;
                flow.bytes_to_src += bytes;
            }

            // TCP state tracking
            if proto_num == 6 {
                if let Some(ref flags) = pkt.tcp_flags {
                    match flow.state {
                        FlowState::New => {
                            if flags.syn && flags.ack {
                                flow.state = FlowState::Established;
                            }
                        }
                        FlowState::Established => {
                            if flags.fin {
                                flow.state = FlowState::Closing;
                            }
                            if flags.rst {
                                flow.state = FlowState::Closed;
                            }
                        }
                        FlowState::Closing => {
                            if flags.fin || flags.rst {
                                flow.state = FlowState::Closed;
                            }
                        }
                        FlowState::Closed => {}
                    }
                }
            }
        } else {
            // New flow
            let state = if proto_num == 6 {
                if let Some(ref flags) = pkt.tcp_flags {
                    if flags.syn && !flags.ack {
                        FlowState::New
                    } else {
                        // Mid-stream pickup
                        FlowState::Established
                    }
                } else {
                    FlowState::New
                }
            } else {
                // UDP: immediately "established"
                FlowState::Established
            };

            let (p_dst, p_src, b_dst, b_src) = if is_forward {
                (1u64, 0u64, bytes, 0u64)
            } else {
                (0u64, 1u64, 0u64, bytes)
            };

            self.flows.insert(
                key,
                Flow {
                    src_ip: if is_forward { src_ip } else { dst_ip },
                    src_port: if is_forward { src_port } else { dst_port },
                    dst_ip: if is_forward { dst_ip } else { src_ip },
                    dst_port: if is_forward { dst_port } else { src_port },
                    protocol: proto_str,
                    state,
                    first_seen: now,
                    last_seen: now,
                    last_seen_instant: now_inst,
                    packets_to_dst: p_dst,
                    packets_to_src: p_src,
                    bytes_to_dst: b_dst,
                    bytes_to_src: b_src,
                    dirty: true,
                },
            );
        }
    }

    /// Flush dirty flows as records for storage, then clean up expired flows.
    /// Returns records to upsert.
    pub fn flush(&mut self) -> Vec<ConnectionRecord> {
        let now = Instant::now();
        let mut records = Vec::new();

        // Collect dirty flows
        for flow in self.flows.values_mut() {
            if flow.dirty {
                records.push(ConnectionRecord {
                    src_ip: flow.src_ip.to_string(),
                    src_port: flow.src_port,
                    dst_ip: flow.dst_ip.to_string(),
                    dst_port: flow.dst_port,
                    protocol: flow.protocol.to_string(),
                    state: flow.state.as_str().to_string(),
                    first_seen: flow.first_seen.to_rfc3339(),
                    last_seen: flow.last_seen.to_rfc3339(),
                    packets_to_dst: flow.packets_to_dst,
                    packets_to_src: flow.packets_to_src,
                    bytes_to_dst: flow.bytes_to_dst,
                    bytes_to_src: flow.bytes_to_src,
                });
                flow.dirty = false;
            }
        }

        // Remove expired flows
        self.flows.retain(|_, flow| {
            now.duration_since(flow.last_seen_instant).as_secs() < self.idle_timeout_secs
        });

        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::packet::{ParsedPacket, Protocol, TcpFlags};
    use chrono::Utc;

    fn make_tcp_packet(
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        syn: bool,
        ack: bool,
        fin: bool,
        rst: bool,
        size: usize,
    ) -> ParsedPacket {
        ParsedPacket {
            timestamp: Utc::now(),
            src_mac: None,
            dst_mac: None,
            eth_type: 0x0800,
            src_ip: Some(src_ip.parse().unwrap()),
            dst_ip: Some(dst_ip.parse().unwrap()),
            protocol: Protocol::Tcp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: Some(TcpFlags { syn, ack, fin, rst, psh: false, urg: false }),
            payload_len: size,
            total_len: size + 54,
            ttl: Some(64),
            raw_data: vec![],
            payload_data: vec![],
        }
    }

    fn make_udp_packet(src_ip: &str, src_port: u16, dst_ip: &str, dst_port: u16, size: usize) -> ParsedPacket {
        ParsedPacket {
            timestamp: Utc::now(),
            src_mac: None,
            dst_mac: None,
            eth_type: 0x0800,
            src_ip: Some(src_ip.parse().unwrap()),
            dst_ip: Some(dst_ip.parse().unwrap()),
            protocol: Protocol::Udp,
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            tcp_flags: None,
            payload_len: size,
            total_len: size + 42,
            ttl: Some(64),
            raw_data: vec![],
            payload_data: vec![],
        }
    }

    #[test]
    fn test_new_tcp_flow_created() {
        let mut tracker = ConnectionTracker::new();
        let pkt = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, true, false, false, false, 0);
        tracker.process_packet(&pkt);

        let records = tracker.flush();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].protocol, "TCP");
        assert_eq!(records[0].state, "new");
    }

    #[test]
    fn test_tcp_flow_state_transitions() {
        let mut tracker = ConnectionTracker::new();

        // SYN
        let pkt = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, true, false, false, false, 0);
        tracker.process_packet(&pkt);
        let records = tracker.flush();
        assert_eq!(records[0].state, "new");

        // SYN-ACK
        let pkt = make_tcp_packet("10.0.0.2", 80, "10.0.0.1", 12345, true, true, false, false, 0);
        tracker.process_packet(&pkt);
        let records = tracker.flush();
        assert_eq!(records[0].state, "established");

        // FIN
        let pkt = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, false, true, true, false, 0);
        tracker.process_packet(&pkt);
        let records = tracker.flush();
        assert_eq!(records[0].state, "closing");

        // FIN-ACK from other side
        let pkt = make_tcp_packet("10.0.0.2", 80, "10.0.0.1", 12345, false, true, true, false, 0);
        tracker.process_packet(&pkt);
        let records = tracker.flush();
        assert_eq!(records[0].state, "closed");
    }

    #[test]
    fn test_bidirectional_byte_counting() {
        let mut tracker = ConnectionTracker::new();

        let pkt1 = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, true, false, false, false, 100);
        let pkt2 = make_tcp_packet("10.0.0.2", 80, "10.0.0.1", 12345, true, true, false, false, 200);
        let pkt3 = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, false, true, false, false, 500);

        tracker.process_packet(&pkt1);
        tracker.process_packet(&pkt2);
        tracker.process_packet(&pkt3);

        let records = tracker.flush();
        assert_eq!(records.len(), 1);
        // Canonical ordering: lower IP:port is "src" -- 10.0.0.1:12345 < 10.0.0.2:80
        assert_eq!(records[0].packets_to_dst, 2); // pkt1 + pkt3 (forward)
        assert_eq!(records[0].packets_to_src, 1); // pkt2 (reverse)
    }

    #[test]
    fn test_udp_flow_immediately_established() {
        let mut tracker = ConnectionTracker::new();
        let pkt = make_udp_packet("10.0.0.1", 5000, "10.0.0.2", 53, 50);
        tracker.process_packet(&pkt);

        let records = tracker.flush();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].protocol, "UDP");
        assert_eq!(records[0].state, "established");
    }

    #[test]
    fn test_dirty_flag_prevents_duplicate_flush() {
        let mut tracker = ConnectionTracker::new();
        let pkt = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, true, false, false, false, 0);
        tracker.process_packet(&pkt);

        let first = tracker.flush();
        assert_eq!(first.len(), 1);

        // Second flush without new packets should return empty
        let second = tracker.flush();
        assert_eq!(second.len(), 0);
    }

    #[test]
    fn test_multiple_distinct_flows() {
        let mut tracker = ConnectionTracker::new();

        let pkt1 = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 80, true, false, false, false, 0);
        let pkt2 = make_tcp_packet("10.0.0.1", 12345, "10.0.0.2", 443, true, false, false, false, 0);
        let pkt3 = make_udp_packet("10.0.0.1", 5000, "10.0.0.3", 53, 50);

        tracker.process_packet(&pkt1);
        tracker.process_packet(&pkt2);
        tracker.process_packet(&pkt3);

        let records = tracker.flush();
        assert_eq!(records.len(), 3);
    }

    #[test]
    fn test_canonical_ordering() {
        let mut tracker = ConnectionTracker::new();

        // Send from high IP to low IP
        let pkt = make_tcp_packet("10.0.0.2", 80, "10.0.0.1", 12345, true, true, false, false, 100);
        tracker.process_packet(&pkt);

        let records = tracker.flush();
        assert_eq!(records.len(), 1);
        // Canonical: 10.0.0.1:12345 is the "src" (lower)
        assert_eq!(records[0].src_ip, "10.0.0.1");
        assert_eq!(records[0].src_port, 12345);
        assert_eq!(records[0].dst_ip, "10.0.0.2");
        assert_eq!(records[0].dst_port, 80);
        // Packet went from 10.0.0.2 -> 10.0.0.1, so it's "to src" (reverse)
        assert_eq!(records[0].packets_to_src, 1);
        assert_eq!(records[0].packets_to_dst, 0);
    }

    #[test]
    fn test_rst_closes_flow() {
        let mut tracker = ConnectionTracker::new();

        // SYN -> SYN-ACK -> RST
        tracker.process_packet(&make_tcp_packet("10.0.0.1", 1234, "10.0.0.2", 80, true, false, false, false, 0));
        tracker.process_packet(&make_tcp_packet("10.0.0.2", 80, "10.0.0.1", 1234, true, true, false, false, 0));
        tracker.process_packet(&make_tcp_packet("10.0.0.1", 1234, "10.0.0.2", 80, false, false, false, true, 0));

        let records = tracker.flush();
        assert_eq!(records[0].state, "closed");
    }

    #[test]
    fn test_icmp_packets_ignored() {
        let mut tracker = ConnectionTracker::new();
        let pkt = ParsedPacket {
            timestamp: Utc::now(),
            src_mac: None,
            dst_mac: None,
            eth_type: 0x0800,
            src_ip: Some("10.0.0.1".parse().unwrap()),
            dst_ip: Some("10.0.0.2".parse().unwrap()),
            protocol: Protocol::Icmp,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            payload_len: 8,
            total_len: 42,
            ttl: Some(64),
            raw_data: vec![],
            payload_data: vec![],
        };
        tracker.process_packet(&pkt);
        let records = tracker.flush();
        assert_eq!(records.len(), 0);
    }
}
