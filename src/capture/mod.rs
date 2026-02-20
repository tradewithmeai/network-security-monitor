pub mod device;
pub mod packet;
pub mod pcap_writer;

use chrono::Utc;
use etherparse::SlicedPacket;
use packet::{ParsedPacket, Protocol, TcpFlags};
use pcap::{Capture, Active};
use std::net::IpAddr;
use thiserror::Error;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use crate::config::CaptureConfig;

#[derive(Error, Debug)]
pub enum CaptureError {
    #[error("pcap error: {0}")]
    Pcap(#[from] pcap::Error),
    #[error("device error: {0}")]
    Device(#[from] device::DeviceError),
}

/// Open a capture handle on the specified device.
pub fn open_capture(config: &CaptureConfig) -> Result<Capture<Active>, CaptureError> {
    let device = device::find_device(&config.device)?;
    info!(device = %device.name, "opening capture device");

    let mut cap = Capture::from_device(device)?
        .promisc(config.promiscuous)
        .snaplen(config.snaplen)
        .buffer_size(config.buffer_size)
        .timeout(1000)
        .open()?;

    if !config.bpf_filter.is_empty() {
        info!(filter = %config.bpf_filter, "applying BPF filter");
        cap.filter(&config.bpf_filter, true)?;
    }

    Ok(cap)
}

/// Parse a raw packet into a ParsedPacket using etherparse.
pub fn parse_packet(data: &[u8]) -> Option<ParsedPacket> {
    let sliced = match SlicedPacket::from_ethernet(data) {
        Ok(s) => s,
        Err(e) => {
            debug!("packet parse error: {}", e);
            return None;
        }
    };

    let mut pkt = ParsedPacket {
        timestamp: Utc::now(),
        src_mac: None,
        dst_mac: None,
        eth_type: 0,
        src_ip: None,
        dst_ip: None,
        protocol: Protocol::Other(0),
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        payload_len: 0,
        total_len: data.len(),
        ttl: None,
        raw_data: Vec::new(),
        payload_data: Vec::new(),
    };

    // Extract link layer info
    if let Some(ref link) = sliced.link {
        match link {
            etherparse::LinkSlice::Ethernet2(eth) => {
                pkt.src_mac = Some(format_mac(eth.source()));
                pkt.dst_mac = Some(format_mac(eth.destination()));
                pkt.eth_type = eth.ether_type().0;
            }
            _ => {}
        }
    }

    // Extract IP layer info
    match &sliced.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => {
            let header = ipv4.header();
            pkt.src_ip = Some(IpAddr::V4(header.source_addr()));
            pkt.dst_ip = Some(IpAddr::V4(header.destination_addr()));
            pkt.ttl = Some(header.ttl());
            pkt.protocol = match header.protocol().0 {
                6 => Protocol::Tcp,
                17 => Protocol::Udp,
                1 => Protocol::Icmp,
                n => Protocol::Other(n),
            };
            pkt.payload_len = ipv4.payload().payload.len();
        }
        Some(etherparse::NetSlice::Ipv6(ipv6)) => {
            let header = ipv6.header();
            pkt.src_ip = Some(IpAddr::V6(header.source_addr()));
            pkt.dst_ip = Some(IpAddr::V6(header.destination_addr()));
            pkt.ttl = Some(header.hop_limit());
            pkt.protocol = match header.next_header().0 {
                6 => Protocol::Tcp,
                17 => Protocol::Udp,
                58 => Protocol::Icmpv6,
                n => Protocol::Other(n),
            };
            pkt.payload_len = ipv6.payload().payload.len();
        }
        None => {}
    }

    // Extract transport layer info and payload
    match &sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            pkt.src_port = Some(tcp.source_port());
            pkt.dst_port = Some(tcp.destination_port());
            pkt.tcp_flags = Some(TcpFlags {
                syn: tcp.syn(),
                ack: tcp.ack(),
                fin: tcp.fin(),
                rst: tcp.rst(),
                psh: tcp.psh(),
                urg: tcp.urg(),
            });
            pkt.payload_data = tcp.payload().to_vec();
        }
        Some(etherparse::TransportSlice::Udp(udp)) => {
            pkt.src_port = Some(udp.source_port());
            pkt.dst_port = Some(udp.destination_port());
            pkt.payload_data = udp.payload().to_vec();
        }
        Some(etherparse::TransportSlice::Icmpv4(_)) => {
            pkt.protocol = Protocol::Icmp;
        }
        Some(etherparse::TransportSlice::Icmpv6(_)) => {
            pkt.protocol = Protocol::Icmpv6;
        }
        None => {}
    }

    Some(pkt)
}

/// Run the capture loop, sending parsed packets to the broadcast channel.
/// Returns when the shutdown signal is received.
pub async fn run_capture_loop(
    config: &CaptureConfig,
    tx: broadcast::Sender<ParsedPacket>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), CaptureError> {
    let mut cap = open_capture(config)?;
    let mut packet_count: u64 = 0;
    let mut error_count: u64 = 0;

    // Optional pcap file writer
    let mut pcap_writer = if config.pcap_export {
        info!(dir = %config.pcap_dir, "pcap export enabled");
        Some(pcap_writer::PcapWriter::new(
            &config.pcap_dir,
            config.pcap_max_file_size_mb,
            config.pcap_max_files,
            config.snaplen,
        ))
    } else {
        None
    };

    info!("capture loop started");

    loop {
        // Check for shutdown
        if *shutdown.borrow() {
            if let Some(ref mut writer) = pcap_writer {
                writer.flush();
            }
            info!(packets = packet_count, errors = error_count, "capture loop stopping");
            break;
        }

        // Use tokio::task::spawn_blocking for the blocking pcap read
        let packet_result = cap.next_packet();

        match packet_result {
            Ok(packet) => {
                // Write raw packet to pcap file before parsing
                if let Some(ref mut writer) = pcap_writer {
                    writer.write_packet(packet.data);
                }

                if let Some(parsed) = parse_packet(packet.data) {
                    packet_count += 1;
                    // broadcast::send only fails if there are no receivers, which is fine
                    let _ = tx.send(parsed);
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Normal timeout, flush pcap writer and check shutdown
                if let Some(ref mut writer) = pcap_writer {
                    writer.flush();
                }
                tokio::task::yield_now().await;
                continue;
            }
            Err(e) => {
                error_count += 1;
                if error_count % 100 == 1 {
                    warn!(error = %e, count = error_count, "packet capture error");
                }
            }
        }

        // Yield to tokio periodically
        if packet_count % 1000 == 0 {
            tokio::task::yield_now().await;
        }
    }

    Ok(())
}

fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}
