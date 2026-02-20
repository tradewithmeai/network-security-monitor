use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Instant;

use chrono::Utc;

use crate::capture::packet::ParsedPacket;
use crate::storage::models::DeviceRecord;

/// Events produced by the device profiler.
pub enum DeviceEvent {
    /// First time this MAC was seen on the network.
    NewDevice {
        mac: String,
        ip: Option<IpAddr>,
        vendor: Option<String>,
    },
    /// Device changed its IP address.
    IpChanged {
        mac: String,
        old_ip: IpAddr,
        new_ip: IpAddr,
    },
}

struct DeviceProfile {
    mac_address: String,
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
    hostname: Option<String>,
    vendor: Option<String>,
    first_seen: String,
    last_seen: String,
    packets_since_flush: u64,
    bytes_since_flush: u64,
    dns_queries_since_flush: u64,
    /// Whether this device is detected as a gateway/NAT (many IPs behind one MAC).
    is_gateway: bool,
    /// Unique IPs seen in the current detection window.
    recent_ips: HashSet<IpAddr>,
    /// Start of the current IP detection window.
    ip_window_start: Instant,
    /// Last time an IP change alert was fired for this device.
    last_ip_change_alert: Option<Instant>,
}

pub struct DeviceProfiler {
    devices: HashMap<String, DeviceProfile>,
    monitored_only: Vec<String>,
    /// Number of unique IPs in a window before a device is classified as a gateway.
    gateway_threshold: usize,
    /// Seconds for the IP detection window.
    gateway_window_secs: u64,
    /// Minimum seconds between IP-change alerts per device.
    ip_change_cooldown_secs: u64,
}

impl DeviceProfiler {
    pub fn new(
        monitored_devices: &[String],
        gateway_threshold: usize,
        ip_change_cooldown_secs: u64,
    ) -> Self {
        Self {
            devices: HashMap::new(),
            monitored_only: monitored_devices.to_vec(),
            gateway_threshold: if gateway_threshold == 0 { 10 } else { gateway_threshold },
            gateway_window_secs: 60,
            ip_change_cooldown_secs,
        }
    }

    pub fn process_packet(&mut self, pkt: &ParsedPacket) -> Vec<DeviceEvent> {
        let mut events = Vec::new();

        // Process source MAC
        if let Some(ref mac) = pkt.src_mac {
            if self.should_track(mac) {
                let evts = self.update_device(mac, pkt.src_ip, pkt.total_len);
                events.extend(evts);
            }
        }

        // Process destination MAC (track it too, but with zero bytes - we only
        // count bytes on the sending side to avoid double-counting)
        if let Some(ref mac) = pkt.dst_mac {
            if self.should_track(mac) && !is_broadcast(mac) {
                self.update_device(mac, pkt.dst_ip, 0);
            }
        }

        events
    }

    fn should_track(&self, mac: &str) -> bool {
        if self.monitored_only.is_empty() {
            return true;
        }
        self.monitored_only.iter().any(|m| m.eq_ignore_ascii_case(mac))
    }

    fn update_device(&mut self, mac: &str, ip: Option<IpAddr>, bytes: usize) -> Vec<DeviceEvent> {
        let mut events = Vec::new();
        let now_ts = Utc::now().to_rfc3339();
        let now = Instant::now();

        if let Some(profile) = self.devices.get_mut(mac) {
            // Existing device: update stats
            profile.last_seen = now_ts;
            profile.packets_since_flush += 1;
            profile.bytes_since_flush += bytes as u64;

            // Check for IP change
            if let Some(new_ip) = ip {
                match new_ip {
                    IpAddr::V4(_) => {
                        // Track unique IPs for gateway detection
                        if now.duration_since(profile.ip_window_start).as_secs()
                            > self.gateway_window_secs
                        {
                            // Reset window
                            if !profile.is_gateway
                                && profile.recent_ips.len() >= self.gateway_threshold
                            {
                                profile.is_gateway = true;
                            }
                            profile.recent_ips.clear();
                            profile.ip_window_start = now;
                        }
                        profile.recent_ips.insert(new_ip);

                        // Check for gateway threshold mid-window
                        if !profile.is_gateway
                            && profile.recent_ips.len() >= self.gateway_threshold
                        {
                            profile.is_gateway = true;
                        }

                        if let Some(old_ip) = profile.ipv4 {
                            if old_ip != new_ip {
                                profile.ipv4 = Some(new_ip);

                                // Only alert if: not a gateway AND cooldown expired
                                if !profile.is_gateway {
                                    let can_alert = match profile.last_ip_change_alert {
                                        Some(last) => now.duration_since(last).as_secs()
                                            >= self.ip_change_cooldown_secs,
                                        None => true,
                                    };
                                    if can_alert {
                                        profile.last_ip_change_alert = Some(now);
                                        events.push(DeviceEvent::IpChanged {
                                            mac: mac.to_string(),
                                            old_ip,
                                            new_ip,
                                        });
                                    }
                                }
                            }
                        } else {
                            profile.ipv4 = Some(new_ip);
                        }
                    }
                    IpAddr::V6(_) => {
                        profile.ipv6 = Some(new_ip);
                    }
                }
            }
        } else {
            // New device
            let vendor = lookup_oui(mac);
            events.push(DeviceEvent::NewDevice {
                mac: mac.to_string(),
                ip,
                vendor: vendor.clone(),
            });

            let (ipv4, ipv6) = match ip {
                Some(IpAddr::V4(_)) => (ip, None),
                Some(IpAddr::V6(_)) => (None, ip),
                None => (None, None),
            };

            self.devices.insert(
                mac.to_string(),
                DeviceProfile {
                    mac_address: mac.to_string(),
                    ipv4,
                    ipv6,
                    hostname: None,
                    vendor,
                    first_seen: now_ts.clone(),
                    last_seen: now_ts,
                    packets_since_flush: 1,
                    bytes_since_flush: bytes as u64,
                    dns_queries_since_flush: 0,
                    is_gateway: false,
                    recent_ips: HashSet::new(),
                    ip_window_start: now,
                    last_ip_change_alert: None,
                },
            );
        }

        events
    }

    /// Record that a DNS query was made by a device.
    pub fn record_dns_query(&mut self, mac: &str) {
        if let Some(profile) = self.devices.get_mut(mac) {
            profile.dns_queries_since_flush += 1;
        }
    }

    /// Set hostname for a device (discovered from DNS/mDNS).
    pub fn set_hostname(&mut self, mac: &str, hostname: String) {
        if let Some(profile) = self.devices.get_mut(mac) {
            profile.hostname = Some(hostname);
        }
    }

    /// Flush accumulated stats into DeviceRecords for storage.
    /// Resets per-flush counters.
    pub fn flush(&mut self) -> Vec<DeviceRecord> {
        let mut records = Vec::new();
        for profile in self.devices.values_mut() {
            if profile.packets_since_flush == 0 && profile.dns_queries_since_flush == 0 {
                continue;
            }
            records.push(DeviceRecord {
                mac_address: profile.mac_address.clone(),
                last_ipv4: profile.ipv4.map(|ip| ip.to_string()),
                last_ipv6: profile.ipv6.map(|ip| ip.to_string()),
                hostname: profile.hostname.clone(),
                vendor: profile.vendor.clone(),
                first_seen: profile.first_seen.clone(),
                last_seen: profile.last_seen.clone(),
                total_packets: profile.packets_since_flush,
                total_bytes: profile.bytes_since_flush,
                dns_query_count: profile.dns_queries_since_flush,
                alert_count: 0,
            });
            profile.packets_since_flush = 0;
            profile.bytes_since_flush = 0;
            profile.dns_queries_since_flush = 0;
        }
        records
    }
}

fn is_broadcast(mac: &str) -> bool {
    mac == "ff:ff:ff:ff:ff:ff" || mac.starts_with("01:00:5e") || mac.starts_with("33:33:")
}

/// Look up vendor from the first 3 bytes (OUI) of a MAC address.
fn lookup_oui(mac: &str) -> Option<String> {
    let prefix = mac.get(..8)?.to_uppercase();
    OUI_TABLE.iter().find(|(oui, _)| *oui == prefix).map(|(_, vendor)| vendor.to_string())
}

/// Common OUI prefixes. Covers the most common consumer device manufacturers.
const OUI_TABLE: &[(&str, &str)] = &[
    ("00:03:93", "Apple"),
    ("00:05:02", "Apple"),
    ("00:0A:95", "Apple"),
    ("00:0D:93", "Apple"),
    ("00:11:24", "Apple"),
    ("00:14:51", "Apple"),
    ("00:16:CB", "Apple"),
    ("00:17:F2", "Apple"),
    ("00:19:E3", "Apple"),
    ("00:1B:63", "Apple"),
    ("00:1C:B3", "Apple"),
    ("00:1D:4F", "Apple"),
    ("00:1E:52", "Apple"),
    ("00:1E:C2", "Apple"),
    ("00:1F:5B", "Apple"),
    ("00:1F:F3", "Apple"),
    ("00:21:E9", "Apple"),
    ("00:22:41", "Apple"),
    ("00:23:12", "Apple"),
    ("00:23:32", "Apple"),
    ("00:23:6C", "Apple"),
    ("00:23:DF", "Apple"),
    ("00:24:36", "Apple"),
    ("00:25:00", "Apple"),
    ("00:25:BC", "Apple"),
    ("00:26:08", "Apple"),
    ("00:26:4A", "Apple"),
    ("00:26:B0", "Apple"),
    ("00:26:BB", "Apple"),
    ("00:50:E4", "Apple"),
    ("00:61:71", "Apple"),
    ("04:0C:CE", "Apple"),
    ("04:15:52", "Apple"),
    ("04:26:65", "Apple"),
    ("04:F1:28", "Apple"),
    ("08:00:27", "Oracle VirtualBox"),
    ("08:66:98", "Apple"),
    ("0C:74:C2", "Apple"),
    ("10:DD:B1", "Apple"),
    ("14:10:9F", "Apple"),
    ("18:E7:F4", "Apple"),
    ("1C:36:BB", "Apple"),
    ("20:78:F0", "Apple"),
    ("24:A0:74", "Apple"),
    ("28:6A:BA", "Apple"),
    ("28:CF:DA", "Apple"),
    ("2C:BE:08", "Apple"),
    ("30:35:AD", "Apple"),
    ("34:08:BC", "Apple"),
    ("38:C9:86", "Apple"),
    ("3C:07:54", "Apple"),
    ("3C:15:C2", "Apple"),
    ("40:A6:D9", "Apple"),
    ("44:2A:60", "Apple"),
    ("48:60:BC", "Apple"),
    ("4C:32:75", "Apple"),
    ("4C:57:CA", "Apple"),
    ("50:32:37", "Apple"),
    ("54:26:96", "Apple"),
    ("54:72:4F", "Apple"),
    ("58:55:CA", "Apple"),
    ("5C:59:48", "Apple"),
    ("5C:F7:E6", "Apple"),
    ("60:03:08", "Apple"),
    ("60:69:44", "Apple"),
    ("60:FA:CD", "Apple"),
    ("64:A3:CB", "Apple"),
    ("68:5B:35", "Apple"),
    ("6C:40:08", "Apple"),
    ("6C:70:9F", "Apple"),
    ("6C:94:66", "Apple"),
    ("70:3E:AC", "Apple"),
    ("70:DE:E2", "Apple"),
    ("74:E1:B6", "Apple"),
    ("78:31:C1", "Apple"),
    ("78:CA:39", "Apple"),
    ("7C:6D:62", "Apple"),
    ("80:49:71", "Apple"),
    ("80:E6:50", "Apple"),
    ("84:38:35", "Apple"),
    ("84:78:8B", "Apple"),
    ("84:85:06", "Apple"),
    ("84:FC:FE", "Apple"),
    ("88:53:95", "Apple"),
    ("88:66:A5", "Apple"),
    ("8C:85:90", "Apple"),
    ("90:27:E4", "Apple"),
    ("90:72:40", "Apple"),
    ("90:8D:6C", "Apple"),
    ("90:B9:31", "Apple"),
    ("94:94:26", "Apple"),
    ("98:01:A7", "Apple"),
    ("98:D6:BB", "Apple"),
    ("98:E0:D9", "Apple"),
    ("9C:20:7B", "Apple"),
    ("9C:35:EB", "Apple"),
    ("A0:99:9B", "Apple"),
    ("A4:5E:60", "Apple"),
    ("A4:B1:97", "Apple"),
    ("A4:C3:61", "Apple"),
    ("A4:D1:8C", "Apple"),
    ("A8:20:66", "Apple"),
    ("A8:5C:2C", "Apple"),
    ("A8:86:DD", "Apple"),
    ("A8:96:8A", "Apple"),
    ("A8:BB:CF", "Apple"),
    ("AC:29:3A", "Apple"),
    ("AC:3C:0B", "Apple"),
    ("AC:BC:32", "Apple"),
    ("AC:CF:5C", "Apple"),
    ("AC:FD:EC", "Apple"),
    ("B0:19:C6", "Apple"),
    ("B0:34:95", "Apple"),
    ("B0:65:BD", "Apple"),
    ("B4:18:D1", "Apple"),
    ("B4:F0:AB", "Apple"),
    ("B8:09:8A", "Apple"),
    ("B8:17:C2", "Apple"),
    ("B8:41:A4", "Apple"),
    ("B8:63:4D", "Apple"),
    ("B8:C1:11", "Apple"),
    ("B8:E8:56", "Apple"),
    ("B8:F6:B1", "Apple"),
    ("BC:3A:EA", "Apple"),
    ("BC:52:B7", "Apple"),
    ("BC:67:78", "Apple"),
    ("BC:92:6B", "Apple"),
    ("C0:63:94", "Apple"),
    ("C0:9F:42", "Apple"),
    ("C0:CC:F8", "Apple"),
    ("C0:D0:12", "Apple"),
    ("C4:2C:03", "Apple"),
    ("C8:1E:E7", "Apple"),
    ("C8:2A:14", "Apple"),
    ("C8:33:4B", "Apple"),
    ("C8:69:CD", "Apple"),
    ("C8:B5:B7", "Apple"),
    ("C8:E0:EB", "Apple"),
    ("CC:08:E0", "Apple"),
    ("CC:20:E8", "Apple"),
    ("CC:29:F5", "Apple"),
    ("D0:03:4B", "Apple"),
    ("D0:23:DB", "Apple"),
    ("D0:25:98", "Apple"),
    ("D0:33:11", "Apple"),
    ("D0:4F:7E", "Apple"),
    ("D4:61:9D", "Apple"),
    ("D4:F4:6F", "Apple"),
    ("D8:00:4D", "Apple"),
    ("D8:1D:72", "Apple"),
    ("D8:30:62", "Apple"),
    ("D8:96:95", "Apple"),
    ("D8:9E:3F", "Apple"),
    ("D8:A2:5E", "Apple"),
    ("D8:BB:2C", "Apple"),
    ("DC:2B:2A", "Apple"),
    ("DC:37:14", "Apple"),
    ("DC:86:D8", "Apple"),
    ("DC:A4:CA", "Apple"),
    ("E0:5F:45", "Apple"),
    ("E0:66:78", "Apple"),
    ("E0:B5:2D", "Apple"),
    ("E0:C7:67", "Apple"),
    ("E0:F5:C6", "Apple"),
    ("E4:25:E7", "Apple"),
    ("E4:8B:7F", "Apple"),
    ("E4:C6:3D", "Apple"),
    ("E4:CE:8F", "Apple"),
    ("E8:04:0B", "Apple"),
    ("E8:06:88", "Apple"),
    ("E8:80:2E", "Apple"),
    ("F0:18:98", "Apple"),
    ("F0:72:EA", "Apple"),
    ("F0:99:BF", "Apple"),
    ("F0:B4:79", "Apple"),
    ("F0:C1:F1", "Apple"),
    ("F0:CB:A1", "Apple"),
    ("F0:D1:A9", "Apple"),
    ("F0:DB:E2", "Apple"),
    ("F0:DC:E2", "Apple"),
    ("F4:1B:A1", "Apple"),
    ("F4:37:B7", "Apple"),
    ("F4:F1:5A", "Apple"),
    ("F4:F9:51", "Apple"),
    ("F8:1E:DF", "Apple"),
    ("F8:27:93", "Apple"),
    ("F8:62:14", "Apple"),
    ("FC:25:3F", "Apple"),
    ("FC:FC:48", "Apple"),
    // Samsung
    ("00:07:AB", "Samsung"),
    ("00:12:FB", "Samsung"),
    ("00:13:77", "Samsung"),
    ("00:15:99", "Samsung"),
    ("00:16:32", "Samsung"),
    ("00:16:6B", "Samsung"),
    ("00:17:D5", "Samsung"),
    ("00:18:AF", "Samsung"),
    ("00:1A:8A", "Samsung"),
    ("00:1B:98", "Samsung"),
    ("00:1C:43", "Samsung"),
    ("00:1D:25", "Samsung"),
    ("00:1D:F6", "Samsung"),
    ("00:1E:E1", "Samsung"),
    ("00:1E:E2", "Samsung"),
    ("00:21:19", "Samsung"),
    ("00:21:D1", "Samsung"),
    ("00:23:39", "Samsung"),
    ("00:23:99", "Samsung"),
    ("00:23:D6", "Samsung"),
    ("00:24:54", "Samsung"),
    ("00:24:90", "Samsung"),
    ("00:24:91", "Samsung"),
    ("00:25:66", "Samsung"),
    ("00:26:37", "Samsung"),
    ("00:E0:64", "Samsung"),
    ("08:08:C2", "Samsung"),
    ("08:D4:2B", "Samsung"),
    ("08:EE:8B", "Samsung"),
    ("08:FC:88", "Samsung"),
    ("0C:DF:A4", "Samsung"),
    ("10:1D:C0", "Samsung"),
    ("10:D5:42", "Samsung"),
    ("14:49:E0", "Samsung"),
    ("14:89:FD", "Samsung"),
    ("18:22:7E", "Samsung"),
    ("18:3A:2D", "Samsung"),
    ("1C:62:B8", "Samsung"),
    ("1C:AF:05", "Samsung"),
    ("20:13:E0", "Samsung"),
    ("24:4B:81", "Samsung"),
    ("28:98:7B", "Samsung"),
    ("2C:AE:2B", "Samsung"),
    ("30:CB:F8", "Samsung"),
    ("34:23:BA", "Samsung"),
    ("38:01:97", "Samsung"),
    ("38:0A:94", "Samsung"),
    ("3C:5A:37", "Samsung"),
    ("3C:62:00", "Samsung"),
    ("40:0E:85", "Samsung"),
    ("44:6D:6C", "Samsung"),
    ("44:78:3E", "Samsung"),
    ("48:44:F7", "Samsung"),
    ("4C:3C:16", "Samsung"),
    ("50:01:BB", "Samsung"),
    ("50:A4:C8", "Samsung"),
    ("50:F5:20", "Samsung"),
    ("54:40:AD", "Samsung"),
    ("54:92:BE", "Samsung"),
    ("58:C3:8B", "Samsung"),
    ("5C:3C:27", "Samsung"),
    ("5C:A3:9D", "Samsung"),
    ("60:6B:BD", "Samsung"),
    ("60:AF:6D", "Samsung"),
    ("64:77:91", "Samsung"),
    ("64:B8:53", "Samsung"),
    ("68:27:37", "Samsung"),
    ("68:48:98", "Samsung"),
    ("6C:B7:49", "Samsung"),
    ("70:F9:27", "Samsung"),
    ("74:45:CE", "Samsung"),
    ("78:1F:DB", "Samsung"),
    ("78:40:E4", "Samsung"),
    ("78:47:1D", "Samsung"),
    ("78:52:1A", "Samsung"),
    ("78:9E:D0", "Samsung"),
    ("78:BD:BC", "Samsung"),
    ("7C:0B:C6", "Samsung"),
    ("80:18:A7", "Samsung"),
    ("80:65:6D", "Samsung"),
    ("84:11:9E", "Samsung"),
    ("84:25:DB", "Samsung"),
    ("84:2E:27", "Samsung"),
    ("84:38:38", "Samsung"),
    ("84:55:A5", "Samsung"),
    ("88:32:9B", "Samsung"),
    ("8C:71:F8", "Samsung"),
    ("8C:F5:A3", "Samsung"),
    ("90:18:7C", "Samsung"),
    ("90:F1:AA", "Samsung"),
    ("94:01:C2", "Samsung"),
    ("94:35:0A", "Samsung"),
    ("94:51:03", "Samsung"),
    ("94:63:D1", "Samsung"),
    ("94:B8:6D", "Samsung"),
    ("98:0C:82", "Samsung"),
    ("98:52:B1", "Samsung"),
    ("9C:02:98", "Samsung"),
    ("9C:3A:AF", "Samsung"),
    ("A0:07:98", "Samsung"),
    ("A0:0B:BA", "Samsung"),
    ("A0:82:1F", "Samsung"),
    ("A4:EB:D3", "Samsung"),
    ("A8:06:00", "Samsung"),
    ("A8:F2:74", "Samsung"),
    ("AC:36:13", "Samsung"),
    ("AC:5F:3E", "Samsung"),
    ("B0:47:BF", "Samsung"),
    ("B0:72:BF", "Samsung"),
    ("B0:EC:71", "Samsung"),
    ("B4:07:F9", "Samsung"),
    ("B4:3A:28", "Samsung"),
    ("B4:79:A7", "Samsung"),
    ("B8:57:D8", "Samsung"),
    ("B8:D7:AF", "Samsung"),
    ("BC:14:EF", "Samsung"),
    ("BC:44:86", "Samsung"),
    ("BC:72:B1", "Samsung"),
    ("BC:76:70", "Samsung"),
    ("BC:8C:CD", "Samsung"),
    ("C0:97:27", "Samsung"),
    ("C0:BD:D1", "Samsung"),
    ("C4:42:02", "Samsung"),
    ("C4:73:1E", "Samsung"),
    ("C8:BA:94", "Samsung"),
    ("CC:07:AB", "Samsung"),
    ("CC:3A:61", "Samsung"),
    ("D0:22:BE", "Samsung"),
    ("D0:59:E4", "Samsung"),
    ("D0:66:7B", "Samsung"),
    ("D0:87:E2", "Samsung"),
    ("D4:88:90", "Samsung"),
    ("D8:57:EF", "Samsung"),
    ("D8:90:E8", "Samsung"),
    ("D8:C4:E9", "Samsung"),
    ("DC:71:44", "Samsung"),
    ("E4:7C:F9", "Samsung"),
    ("E4:E0:C5", "Samsung"),
    ("E8:3A:12", "Samsung"),
    ("E8:50:8B", "Samsung"),
    ("EC:1F:72", "Samsung"),
    ("EC:9B:F3", "Samsung"),
    ("F0:25:B7", "Samsung"),
    ("F0:5A:09", "Samsung"),
    ("F4:42:8F", "Samsung"),
    ("F4:7B:5E", "Samsung"),
    ("F8:04:2E", "Samsung"),
    ("FC:F1:36", "Samsung"),
    // Google / Nest
    ("08:9E:08", "Google"),
    ("18:D6:C7", "Google"),
    ("1C:F2:9A", "Google"),
    ("20:DF:B9", "Google"),
    ("30:FD:38", "Google"),
    ("3C:5A:B4", "Google"),
    ("54:60:09", "Google"),
    ("58:CB:52", "Google"),
    ("5C:E9:31", "Google"),
    ("94:EB:2C", "Google"),
    ("A4:77:33", "Google"),
    ("D4:F5:47", "Google"),
    ("F4:F5:D8", "Google"),
    ("F4:F5:E8", "Google"),
    ("F8:8F:CA", "Google"),
    // Intel
    ("00:02:B3", "Intel"),
    ("00:03:47", "Intel"),
    ("00:04:23", "Intel"),
    ("00:07:E9", "Intel"),
    ("00:0C:F1", "Intel"),
    ("00:0E:0C", "Intel"),
    ("00:11:11", "Intel"),
    ("00:13:02", "Intel"),
    ("00:13:20", "Intel"),
    ("00:13:CE", "Intel"),
    ("00:13:E8", "Intel"),
    ("00:15:00", "Intel"),
    ("00:15:17", "Intel"),
    ("00:16:6F", "Intel"),
    ("00:16:76", "Intel"),
    ("00:16:EA", "Intel"),
    ("00:16:EB", "Intel"),
    ("00:18:DE", "Intel"),
    ("00:19:D1", "Intel"),
    ("00:19:D2", "Intel"),
    ("00:1B:21", "Intel"),
    ("00:1B:77", "Intel"),
    ("00:1C:BF", "Intel"),
    ("00:1D:E0", "Intel"),
    ("00:1D:E1", "Intel"),
    ("00:1E:64", "Intel"),
    ("00:1E:65", "Intel"),
    ("00:1F:3B", "Intel"),
    ("00:1F:3C", "Intel"),
    ("00:21:5C", "Intel"),
    ("00:21:5D", "Intel"),
    ("00:21:6A", "Intel"),
    ("00:21:6B", "Intel"),
    ("00:22:FA", "Intel"),
    ("00:22:FB", "Intel"),
    ("00:24:D6", "Intel"),
    ("00:24:D7", "Intel"),
    ("00:27:10", "Intel"),
    ("34:02:86", "Intel"),
    ("58:94:6B", "Intel"),
    ("5C:51:4F", "Intel"),
    ("68:05:CA", "Intel"),
    ("78:92:9C", "Intel"),
    ("7C:5C:F8", "Intel"),
    ("80:86:F2", "Intel"),
    ("84:3A:4B", "Intel"),
    ("8C:EC:4B", "Intel"),
    ("9C:DA:3E", "Intel"),
    ("A4:34:D9", "Intel"),
    ("A4:C4:94", "Intel"),
    ("B4:D5:BD", "Intel"),
    ("DC:1B:A1", "Intel"),
    ("E8:B1:FC", "Intel"),
    ("F4:8C:50", "Intel"),
    // Realtek (common in PCs)
    ("00:E0:4C", "Realtek"),
    ("52:54:00", "QEMU/KVM"),
    // Microsoft (Hyper-V)
    ("00:15:5D", "Microsoft Hyper-V"),
    // Amazon (Echo, Kindle, Ring)
    ("00:FC:8B", "Amazon"),
    ("0C:47:C9", "Amazon"),
    ("10:CE:A9", "Amazon"),
    ("14:91:82", "Amazon"),
    ("18:74:2E", "Amazon"),
    ("34:D2:70", "Amazon"),
    ("38:F7:3D", "Amazon"),
    ("40:B4:CD", "Amazon"),
    ("44:65:0D", "Amazon"),
    ("48:A1:95", "Amazon"),
    ("4C:EF:C0", "Amazon"),
    ("50:DC:E7", "Amazon"),
    ("58:4D:2E", "Amazon"),
    ("68:37:E9", "Amazon"),
    ("68:54:FD", "Amazon"),
    ("6C:56:97", "Amazon"),
    ("74:C2:46", "Amazon"),
    ("78:E1:03", "Amazon"),
    ("84:D6:D0", "Amazon"),
    ("8C:49:62", "Amazon"),
    ("A0:02:DC", "Amazon"),
    ("AC:63:BE", "Amazon"),
    ("B0:FC:0D", "Amazon"),
    ("B4:7C:9C", "Amazon"),
    ("CC:9E:A2", "Amazon"),
    ("F0:27:2D", "Amazon"),
    ("F0:F0:A4", "Amazon"),
    ("FC:65:DE", "Amazon"),
    // TP-Link
    ("00:31:92", "TP-Link"),
    ("14:CC:20", "TP-Link"),
    ("14:EB:B6", "TP-Link"),
    ("18:A6:F7", "TP-Link"),
    ("30:DE:4B", "TP-Link"),
    ("50:C7:BF", "TP-Link"),
    ("54:C8:0F", "TP-Link"),
    ("60:32:B1", "TP-Link"),
    ("64:6E:97", "TP-Link"),
    ("6C:5A:B0", "TP-Link"),
    ("78:8C:B5", "TP-Link"),
    ("84:16:F9", "TP-Link"),
    ("90:F6:52", "TP-Link"),
    ("98:DA:C4", "TP-Link"),
    ("A4:2B:B0", "TP-Link"),
    ("B0:4E:26", "TP-Link"),
    ("B0:95:75", "TP-Link"),
    ("C0:06:C3", "TP-Link"),
    ("C0:25:E9", "TP-Link"),
    ("C0:4A:00", "TP-Link"),
    ("D4:6E:0E", "TP-Link"),
    ("D8:07:B6", "TP-Link"),
    ("D8:47:32", "TP-Link"),
    ("E4:C3:2A", "TP-Link"),
    ("E8:DE:27", "TP-Link"),
    ("EC:08:6B", "TP-Link"),
    ("F4:F2:6D", "TP-Link"),
    // Netgear
    ("00:14:6C", "Netgear"),
    ("00:1B:2F", "Netgear"),
    ("00:1E:2A", "Netgear"),
    ("00:1F:33", "Netgear"),
    ("00:22:3F", "Netgear"),
    ("00:24:B2", "Netgear"),
    ("00:26:F2", "Netgear"),
    ("04:A1:51", "Netgear"),
    ("08:02:8E", "Netgear"),
    ("08:36:C9", "Netgear"),
    ("08:BD:43", "Netgear"),
    ("10:0C:6B", "Netgear"),
    ("10:0D:7F", "Netgear"),
    ("20:0C:C8", "Netgear"),
    ("20:4E:7F", "Netgear"),
    ("28:80:88", "Netgear"),
    ("2C:B0:5D", "Netgear"),
    ("30:46:9A", "Netgear"),
    ("38:94:ED", "Netgear"),
    ("3C:37:86", "Netgear"),
    ("44:94:FC", "Netgear"),
    ("4C:60:DE", "Netgear"),
    ("6C:B0:CE", "Netgear"),
    ("84:1B:5E", "Netgear"),
    ("A0:04:60", "Netgear"),
    ("A0:21:B7", "Netgear"),
    ("A0:40:A0", "Netgear"),
    ("A4:2B:8C", "Netgear"),
    ("B0:39:56", "Netgear"),
    ("B0:7F:B9", "Netgear"),
    ("C0:3F:0E", "Netgear"),
    ("C4:04:15", "Netgear"),
    ("C4:3D:C7", "Netgear"),
    ("CC:40:D0", "Netgear"),
    ("DC:EF:09", "Netgear"),
    ("E0:46:9A", "Netgear"),
    ("E0:91:F5", "Netgear"),
    ("E4:F4:C6", "Netgear"),
    ("E8:FC:AF", "Netgear"),
    ("F8:73:94", "Netgear"),
    // Raspberry Pi
    ("28:CD:C1", "Raspberry Pi"),
    ("B8:27:EB", "Raspberry Pi"),
    ("D8:3A:DD", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    // Espressif (ESP8266, ESP32 - IoT)
    ("10:52:1C", "Espressif"),
    ("18:FE:34", "Espressif"),
    ("24:0A:C4", "Espressif"),
    ("24:62:AB", "Espressif"),
    ("24:6F:28", "Espressif"),
    ("24:B2:DE", "Espressif"),
    ("2C:F4:32", "Espressif"),
    ("30:AE:A4", "Espressif"),
    ("3C:61:05", "Espressif"),
    ("3C:71:BF", "Espressif"),
    ("40:91:51", "Espressif"),
    ("48:3F:DA", "Espressif"),
    ("4C:11:AE", "Espressif"),
    ("4C:75:25", "Espressif"),
    ("54:5A:A6", "Espressif"),
    ("5C:CF:7F", "Espressif"),
    ("60:01:94", "Espressif"),
    ("68:C6:3A", "Espressif"),
    ("7C:9E:BD", "Espressif"),
    ("80:7D:3A", "Espressif"),
    ("84:0D:8E", "Espressif"),
    ("84:CC:A8", "Espressif"),
    ("84:F3:EB", "Espressif"),
    ("8C:AA:B5", "Espressif"),
    ("90:97:D5", "Espressif"),
    ("94:B5:55", "Espressif"),
    ("94:B9:7E", "Espressif"),
    ("98:CD:AC", "Espressif"),
    ("A0:20:A6", "Espressif"),
    ("A4:7B:9D", "Espressif"),
    ("A4:CF:12", "Espressif"),
    ("AC:67:B2", "Espressif"),
    ("B4:E6:2D", "Espressif"),
    ("BC:DD:C2", "Espressif"),
    ("BC:FF:4D", "Espressif"),
    ("C4:4F:33", "Espressif"),
    ("C4:5B:BE", "Espressif"),
    ("CC:50:E3", "Espressif"),
    ("D8:A0:1D", "Espressif"),
    ("D8:BF:C0", "Espressif"),
    ("E0:98:06", "Espressif"),
    ("E8:68:E7", "Espressif"),
    ("EC:FA:BC", "Espressif"),
    ("F0:08:D1", "Espressif"),
    ("F4:CF:A2", "Espressif"),
    // Xiaomi
    ("04:CF:8C", "Xiaomi"),
    ("0C:1D:AF", "Xiaomi"),
    ("10:2A:B3", "Xiaomi"),
    ("14:F6:5A", "Xiaomi"),
    ("18:59:36", "Xiaomi"),
    ("20:47:DA", "Xiaomi"),
    ("28:6C:07", "Xiaomi"),
    ("34:CE:00", "Xiaomi"),
    ("38:A4:ED", "Xiaomi"),
    ("3C:BD:3E", "Xiaomi"),
    ("50:64:2B", "Xiaomi"),
    ("58:44:98", "Xiaomi"),
    ("64:09:80", "Xiaomi"),
    ("64:CC:2E", "Xiaomi"),
    ("68:AB:BC", "Xiaomi"),
    ("74:23:44", "Xiaomi"),
    ("78:02:F8", "Xiaomi"),
    ("78:11:DC", "Xiaomi"),
    ("7C:1D:D9", "Xiaomi"),
    ("8C:DE:F9", "Xiaomi"),
    ("9C:99:A0", "Xiaomi"),
    ("A4:77:58", "Xiaomi"),
    ("B0:E2:35", "Xiaomi"),
    ("C4:0B:CB", "Xiaomi"),
    ("D4:97:0B", "Xiaomi"),
    ("F0:B4:29", "Xiaomi"),
    ("F8:A4:5F", "Xiaomi"),
    ("FC:64:BA", "Xiaomi"),
    // Huawei
    ("00:1E:10", "Huawei"),
    ("00:25:9E", "Huawei"),
    ("00:46:4B", "Huawei"),
    ("00:E0:FC", "Huawei"),
    ("04:02:1F", "Huawei"),
    ("04:C0:6F", "Huawei"),
    ("04:F9:38", "Huawei"),
    ("08:19:A6", "Huawei"),
    ("0C:45:BA", "Huawei"),
    ("10:1B:54", "Huawei"),
    ("14:B9:68", "Huawei"),
    ("20:08:ED", "Huawei"),
    ("20:A6:80", "Huawei"),
    ("24:09:95", "Huawei"),
    ("28:3C:E4", "Huawei"),
    ("34:CD:BE", "Huawei"),
    ("48:00:31", "Huawei"),
    ("48:46:FB", "Huawei"),
    ("4C:1F:CC", "Huawei"),
    ("5C:09:79", "Huawei"),
    ("60:DE:44", "Huawei"),
    ("70:72:3C", "Huawei"),
    ("80:41:26", "Huawei"),
    ("80:B6:86", "Huawei"),
    ("80:D0:9B", "Huawei"),
    ("88:28:B3", "Huawei"),
    ("88:3F:D3", "Huawei"),
    ("88:44:77", "Huawei"),
    ("88:53:D4", "Huawei"),
    ("8C:34:FD", "Huawei"),
    ("94:04:9C", "Huawei"),
    ("A4:BA:76", "Huawei"),
    ("B4:CD:27", "Huawei"),
    ("C4:07:2F", "Huawei"),
    ("CC:A2:23", "Huawei"),
    ("D0:7A:B5", "Huawei"),
    ("D4:6A:A8", "Huawei"),
    ("D4:B1:10", "Huawei"),
    ("D8:C7:71", "Huawei"),
    ("E0:24:7F", "Huawei"),
    ("E4:68:A3", "Huawei"),
    ("E8:CD:2D", "Huawei"),
    ("EC:23:3D", "Huawei"),
    ("F4:63:49", "Huawei"),
    ("F4:C7:14", "Huawei"),
    ("F8:01:13", "Huawei"),
    ("FC:48:EF", "Huawei"),
    // Dell
    ("00:06:5B", "Dell"),
    ("00:08:74", "Dell"),
    ("00:0B:DB", "Dell"),
    ("00:0D:56", "Dell"),
    ("00:0F:1F", "Dell"),
    ("00:11:43", "Dell"),
    ("00:12:3F", "Dell"),
    ("00:13:72", "Dell"),
    ("00:14:22", "Dell"),
    ("00:15:C5", "Dell"),
    ("00:18:8B", "Dell"),
    ("00:19:B9", "Dell"),
    ("00:1A:A0", "Dell"),
    ("00:1D:09", "Dell"),
    ("00:1E:4F", "Dell"),
    ("00:21:70", "Dell"),
    ("00:21:9B", "Dell"),
    ("00:22:19", "Dell"),
    ("00:23:AE", "Dell"),
    ("00:24:E8", "Dell"),
    ("00:25:64", "Dell"),
    ("00:26:B9", "Dell"),
    ("14:18:77", "Dell"),
    ("14:FE:B5", "Dell"),
    ("18:03:73", "Dell"),
    ("18:66:DA", "Dell"),
    ("18:A9:9B", "Dell"),
    ("18:DB:F2", "Dell"),
    ("1C:40:24", "Dell"),
    ("24:6E:96", "Dell"),
    ("24:B6:FD", "Dell"),
    ("28:F1:0E", "Dell"),
    ("34:17:EB", "Dell"),
    ("34:E6:D7", "Dell"),
    ("44:A8:42", "Dell"),
    ("48:4D:7E", "Dell"),
    ("4C:76:25", "Dell"),
    ("50:9A:4C", "Dell"),
    ("54:9F:35", "Dell"),
    ("5C:26:0A", "Dell"),
    ("64:00:6A", "Dell"),
    ("74:86:7A", "Dell"),
    ("74:E6:E2", "Dell"),
    ("78:45:C4", "Dell"),
    ("80:18:44", "Dell"),
    ("84:7B:EB", "Dell"),
    ("8C:EC:4B", "Dell"),
    ("90:B1:1C", "Dell"),
    ("98:90:96", "Dell"),
    ("A4:1F:72", "Dell"),
    ("A4:BA:DB", "Dell"),
    ("B0:83:FE", "Dell"),
    ("B4:E1:0F", "Dell"),
    ("B8:2A:72", "Dell"),
    ("B8:AC:6F", "Dell"),
    ("B8:CA:3A", "Dell"),
    ("BC:30:5B", "Dell"),
    ("C8:1F:66", "Dell"),
    ("D0:43:1E", "Dell"),
    ("D0:67:E5", "Dell"),
    ("D4:81:D7", "Dell"),
    ("D4:BE:D9", "Dell"),
    ("E4:43:4B", "Dell"),
    ("F0:1F:AF", "Dell"),
    ("F4:8E:38", "Dell"),
    ("F8:B1:56", "Dell"),
    ("F8:BC:12", "Dell"),
    // VMware
    ("00:0C:29", "VMware"),
    ("00:50:56", "VMware"),
    // Sonos
    ("00:0E:58", "Sonos"),
    ("34:7E:5C", "Sonos"),
    ("48:A6:B8", "Sonos"),
    ("54:2A:1B", "Sonos"),
    ("5C:AA:FD", "Sonos"),
    ("78:28:CA", "Sonos"),
    ("94:9F:3E", "Sonos"),
    ("B8:E9:37", "Sonos"),
];
