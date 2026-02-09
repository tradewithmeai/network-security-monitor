use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

use crate::capture::packet::{ParsedPacket, Protocol};

/// Tracks port scan activity per (source_ip, dest_ip) pair.
pub struct PortScanDetector {
    syn_tracker: HashMap<(IpAddr, IpAddr), TimedPortSet>,
    connect_tracker: HashMap<(IpAddr, IpAddr), TimedPortSet>,
    udp_tracker: HashMap<(IpAddr, IpAddr), TimedPortSet>,
    syn_threshold: u32,
    connect_threshold: u32,
    udp_threshold: u32,
    time_window: std::time::Duration,
    cooldown: std::time::Duration,
    /// (source_ip, dest_ip, scan_type) -> last alert time
    last_alerted: HashMap<(IpAddr, IpAddr, ScanType), Instant>,
}

struct TimedPortSet {
    ports: HashSet<u16>,
    first_seen: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanType {
    Syn,
    Connect,
    Udp,
}

impl std::fmt::Display for ScanType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanType::Syn => write!(f, "SYN"),
            ScanType::Connect => write!(f, "connect"),
            ScanType::Udp => write!(f, "UDP"),
        }
    }
}

/// A detected port scan event.
pub struct PortScanEvent {
    pub scan_type: ScanType,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub port_count: u32,
    pub ports_sample: Vec<u16>,
}

impl PortScanDetector {
    pub fn new(
        syn_threshold: u32,
        connect_threshold: u32,
        udp_threshold: u32,
        time_window_secs: u64,
        cooldown_secs: u64,
    ) -> Self {
        Self {
            syn_tracker: HashMap::new(),
            connect_tracker: HashMap::new(),
            udp_tracker: HashMap::new(),
            syn_threshold,
            connect_threshold,
            udp_threshold,
            time_window: std::time::Duration::from_secs(time_window_secs),
            cooldown: std::time::Duration::from_secs(cooldown_secs),
            last_alerted: HashMap::new(),
        }
    }

    /// Process a packet and return a scan event if a threshold is crossed.
    pub fn process_packet(&mut self, pkt: &ParsedPacket) -> Option<PortScanEvent> {
        let src_ip = pkt.src_ip?;
        let dst_ip = pkt.dst_ip?;
        let dst_port = pkt.dst_port?;

        match pkt.protocol {
            Protocol::Tcp => {
                if let Some(ref flags) = pkt.tcp_flags {
                    if flags.syn && !flags.ack {
                        return self.track(ScanType::Syn, src_ip, dst_ip, dst_port);
                    }
                    // Track connections to many distinct ports (connect scan indicator)
                    if flags.syn {
                        return self.track(ScanType::Connect, src_ip, dst_ip, dst_port);
                    }
                }
            }
            Protocol::Udp => {
                return self.track(ScanType::Udp, src_ip, dst_ip, dst_port);
            }
            _ => {}
        }

        None
    }

    fn track(
        &mut self,
        scan_type: ScanType,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<PortScanEvent> {
        let now = Instant::now();
        let (tracker, threshold) = match scan_type {
            ScanType::Syn => (&mut self.syn_tracker, self.syn_threshold),
            ScanType::Connect => (&mut self.connect_tracker, self.connect_threshold),
            ScanType::Udp => (&mut self.udp_tracker, self.udp_threshold),
        };

        let key = (src_ip, dst_ip);
        let entry = tracker.entry(key).or_insert_with(|| TimedPortSet {
            ports: HashSet::new(),
            first_seen: now,
        });

        // Reset if window has expired
        if now.duration_since(entry.first_seen) > self.time_window {
            entry.ports.clear();
            entry.first_seen = now;
        }

        entry.ports.insert(dst_port);

        if entry.ports.len() as u32 >= threshold {
            // Check cooldown
            let alert_key = (src_ip, dst_ip, scan_type);
            if let Some(last) = self.last_alerted.get(&alert_key) {
                if now.duration_since(*last) < self.cooldown {
                    return None;
                }
            }

            let port_count = entry.ports.len() as u32;
            let mut ports_sample: Vec<u16> = entry.ports.iter().copied().collect();
            ports_sample.sort();
            ports_sample.truncate(10);

            // Record alert time and reset tracker
            self.last_alerted.insert(alert_key, now);
            entry.ports.clear();
            entry.first_seen = now;

            return Some(PortScanEvent {
                scan_type,
                src_ip,
                dst_ip,
                port_count,
                ports_sample,
            });
        }

        None
    }

    /// Purge stale entries older than 2x the time window. Call periodically.
    pub fn cleanup(&mut self) {
        let now = Instant::now();
        let cutoff = self.time_window * 2;

        self.syn_tracker.retain(|_, v| now.duration_since(v.first_seen) < cutoff);
        self.connect_tracker.retain(|_, v| now.duration_since(v.first_seen) < cutoff);
        self.udp_tracker.retain(|_, v| now.duration_since(v.first_seen) < cutoff);

        let cooldown_cutoff = self.cooldown * 2;
        self.last_alerted.retain(|_, v| now.duration_since(*v) < cooldown_cutoff);
    }
}
