use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
pub struct ParsedPacket {
    pub timestamp: DateTime<Utc>,
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub eth_type: u16,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub payload_len: usize,
    pub total_len: usize,
    pub ttl: Option<u8>,
    #[serde(skip)]
    pub raw_data: Vec<u8>,
    #[serde(skip)]
    pub payload_data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
            Protocol::Icmp => write!(f, "ICMP"),
            Protocol::Icmpv6 => write!(f, "ICMPv6"),
            Protocol::Other(n) => write!(f, "Proto({})", n),
        }
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut flags = String::new();
        if self.syn { flags.push('S'); }
        if self.ack { flags.push('A'); }
        if self.fin { flags.push('F'); }
        if self.rst { flags.push('R'); }
        if self.psh { flags.push('P'); }
        if self.urg { flags.push('U'); }
        if flags.is_empty() {
            write!(f, "------")
        } else {
            write!(f, "{}", flags)
        }
    }
}

impl TcpFlags {
    pub fn is_syn_only(&self) -> bool {
        self.syn && !self.ack && !self.fin && !self.rst
    }
}

impl fmt::Display for ParsedPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let src = match (self.src_ip, self.src_port) {
            (Some(ip), Some(port)) => format!("{}:{}", ip, port),
            (Some(ip), None) => format!("{}", ip),
            _ => "??".into(),
        };
        let dst = match (self.dst_ip, self.dst_port) {
            (Some(ip), Some(port)) => format!("{}:{}", ip, port),
            (Some(ip), None) => format!("{}", ip),
            _ => "??".into(),
        };
        let flags_str = match &self.tcp_flags {
            Some(flags) => format!(" [{}]", flags),
            None => String::new(),
        };
        write!(
            f,
            "{} {} {} -> {} {} bytes{}",
            self.timestamp.format("%H:%M:%S%.3f"),
            self.protocol,
            src,
            dst,
            self.total_len,
            flags_str,
        )
    }
}
