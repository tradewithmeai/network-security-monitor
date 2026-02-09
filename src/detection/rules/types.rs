use std::fmt;
use std::net::IpAddr;

/// Action to take when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Alert,
    Pass,
    Log,
}

/// Protocol specification in the rule header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleProtocol {
    Tcp,
    Udp,
    Icmp,
    Ip, // matches any IP protocol
}

/// IP address specification.
#[derive(Debug, Clone)]
pub enum AddrSpec {
    Any,
    Single(IpAddr),
    Cidr(IpAddr, u8),
    Group(Vec<AddrSpec>),
    Negated(Box<AddrSpec>),
}

/// Port specification.
#[derive(Debug, Clone)]
pub enum PortSpec {
    Any,
    Single(u16),
    Range(u16, u16),
    Group(Vec<PortSpec>),
    Negated(Box<PortSpec>),
}

/// Direction of the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Forward, // ->
    Both,    // <>
}

/// Content match pattern with modifiers.
#[derive(Debug, Clone)]
pub struct ContentMatch {
    pub pattern: Vec<u8>,
    pub negated: bool,
    pub nocase: bool,
    pub depth: Option<usize>,
    pub offset: Option<usize>,
    pub distance: Option<isize>,
    pub within: Option<usize>,
}

/// TCP flags specification.
#[derive(Debug, Clone)]
pub struct FlagsSpec {
    /// Flags that must be set (e.g. "SA")
    pub must_set: String,
    /// Flags that must not be set (e.g. "R")
    pub must_unset: String,
}

/// Flow direction option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowOption {
    ToServer,
    ToClient,
    Established,
    Stateless,
}

/// Threshold type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdType {
    Limit,
    Threshold,
    Both,
}

/// Threshold tracking scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackBy {
    BySrc,
    ByDst,
}

/// Threshold specification.
#[derive(Debug, Clone)]
pub struct ThresholdSpec {
    pub threshold_type: ThresholdType,
    pub track: TrackBy,
    pub count: u32,
    pub seconds: u64,
}

/// Comparison operator for dsize, ttl, etc.
#[derive(Debug, Clone)]
pub enum CompareOp {
    Eq(u32),
    Lt(u32),
    Gt(u32),
    Range(u32, u32),
    Neq(u32),
}

/// A parsed Suricata-format rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub action: RuleAction,
    pub protocol: RuleProtocol,
    pub src_addr: AddrSpec,
    pub src_port: PortSpec,
    pub direction: Direction,
    pub dst_addr: AddrSpec,
    pub dst_port: PortSpec,

    pub sid: u32,
    pub rev: u32,
    pub msg: String,
    pub classtype: Option<String>,
    pub priority: Option<u8>,

    pub content_matches: Vec<ContentMatch>,
    pub flow: Vec<FlowOption>,
    pub flags: Option<FlagsSpec>,
    pub dsize: Option<CompareOp>,
    pub ttl: Option<CompareOp>,
    pub threshold: Option<ThresholdSpec>,

    pub unknown_options: Vec<(String, Option<String>)>,
    pub enabled: bool,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[SID:{}] {}", self.sid, self.msg)
    }
}

impl AddrSpec {
    pub fn matches(&self, addr: IpAddr) -> bool {
        match self {
            AddrSpec::Any => true,
            AddrSpec::Single(ip) => addr == *ip,
            AddrSpec::Cidr(network, prefix_len) => cidr_contains(*network, *prefix_len, addr),
            AddrSpec::Group(specs) => specs.iter().any(|s| s.matches(addr)),
            AddrSpec::Negated(spec) => !spec.matches(addr),
        }
    }
}

impl PortSpec {
    pub fn matches(&self, port: u16) -> bool {
        match self {
            PortSpec::Any => true,
            PortSpec::Single(p) => port == *p,
            PortSpec::Range(low, high) => port >= *low && port <= *high,
            PortSpec::Group(specs) => specs.iter().any(|s| s.matches(port)),
            PortSpec::Negated(spec) => !spec.matches(port),
        }
    }
}

fn cidr_contains(network: IpAddr, prefix_len: u8, addr: IpAddr) -> bool {
    match (network, addr) {
        (IpAddr::V4(net), IpAddr::V4(a)) => {
            if prefix_len >= 32 {
                return net == a;
            }
            let net_bits = u32::from(net);
            let addr_bits = u32::from(a);
            let mask = !0u32 << (32 - prefix_len);
            (net_bits & mask) == (addr_bits & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(a)) => {
            if prefix_len >= 128 {
                return net == a;
            }
            let net_bits = u128::from(net);
            let addr_bits = u128::from(a);
            let mask = !0u128 << (128 - prefix_len);
            (net_bits & mask) == (addr_bits & mask)
        }
        _ => false,
    }
}
