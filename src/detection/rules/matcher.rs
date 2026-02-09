use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use crate::capture::packet::{ParsedPacket, Protocol};

use super::types::*;

/// A rule match result.
pub struct RuleMatch {
    pub rule: Rule,
}

/// The rule matching engine with indexing and threshold tracking.
pub struct RuleEngine {
    rules: Vec<Rule>,
    /// Index: (protocol, dst_port) -> rule indices for quick lookup
    proto_port_index: HashMap<(RuleProtocol, u16), Vec<usize>>,
    /// Rules matching any port for a given protocol
    proto_any_port: HashMap<RuleProtocol, Vec<usize>>,
    /// Rules matching any protocol (ip)
    any_proto_rules: Vec<usize>,
    /// Threshold state: (sid, tracking_ip) -> state
    threshold_state: HashMap<(u32, IpAddr), ThresholdState>,
}

struct ThresholdState {
    count: u32,
    window_start: Instant,
    alerted_in_window: bool,
}

impl RuleEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut proto_port_index: HashMap<(RuleProtocol, u16), Vec<usize>> = HashMap::new();
        let mut proto_any_port: HashMap<RuleProtocol, Vec<usize>> = HashMap::new();
        let mut any_proto_rules: Vec<usize> = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }

            if rule.protocol == RuleProtocol::Ip {
                any_proto_rules.push(idx);
                continue;
            }

            match &rule.dst_port {
                PortSpec::Single(port) => {
                    proto_port_index
                        .entry((rule.protocol, *port))
                        .or_default()
                        .push(idx);
                }
                PortSpec::Any => {
                    proto_any_port.entry(rule.protocol).or_default().push(idx);
                }
                _ => {
                    // Complex port specs go in the any-port bucket for their protocol
                    proto_any_port.entry(rule.protocol).or_default().push(idx);
                }
            }
        }

        Self {
            rules,
            proto_port_index,
            proto_any_port,
            any_proto_rules,
            threshold_state: HashMap::new(),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.iter().filter(|r| r.enabled).count()
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Process a packet against all applicable rules, returning matches.
    pub fn process_packet(&mut self, pkt: &ParsedPacket) -> Vec<RuleMatch> {
        let mut matches = Vec::new();

        let rule_proto = match pkt.protocol {
            Protocol::Tcp => RuleProtocol::Tcp,
            Protocol::Udp => RuleProtocol::Udp,
            Protocol::Icmp => RuleProtocol::Icmp,
            _ => return matches,
        };

        // Collect candidate rule indices from the index
        let mut candidates: Vec<usize> = Vec::new();

        if let Some(dst_port) = pkt.dst_port {
            if let Some(indices) = self.proto_port_index.get(&(rule_proto, dst_port)) {
                candidates.extend(indices);
            }
        }

        if let Some(indices) = self.proto_any_port.get(&rule_proto) {
            candidates.extend(indices);
        }

        candidates.extend(&self.any_proto_rules);

        // Collect indices of rules that pass evaluation (avoids borrow conflict
        // between immutable self.rules access and mutable threshold check)
        let matched_indices: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&idx| {
                let rule = &self.rules[idx];
                rule.action != RuleAction::Pass && self.evaluate_rule(rule, pkt)
            })
            .collect();

        for idx in matched_indices {
            let rule = self.rules[idx].clone();
            if self.check_threshold(&rule, pkt) {
                matches.push(RuleMatch { rule });
            }
        }

        matches
    }

    fn evaluate_rule(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        if !self.header_matches(rule, pkt) {
            return false;
        }

        if !rule.flow.is_empty() && !self.flow_matches(rule, pkt) {
            return false;
        }

        if let Some(ref flags_spec) = rule.flags {
            if !self.flags_match(flags_spec, pkt) {
                return false;
            }
        }

        if let Some(ref dsize) = rule.dsize {
            if !compare_op_matches(dsize, pkt.payload_len as u32) {
                return false;
            }
        }

        if let Some(ref ttl_spec) = rule.ttl {
            if let Some(ttl) = pkt.ttl {
                if !compare_op_matches(ttl_spec, ttl as u32) {
                    return false;
                }
            } else {
                return false;
            }
        }

        if !rule.content_matches.is_empty() && !self.content_matches(rule, pkt) {
            return false;
        }

        true
    }

    fn header_matches(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        if rule.direction == Direction::Both {
            return self.header_matches_directional(rule, pkt)
                || self.header_matches_reverse(rule, pkt);
        }

        // Forward direction only
        if let Some(src_ip) = pkt.src_ip {
            if !rule.src_addr.matches(src_ip) {
                return false;
            }
        }
        if let Some(dst_ip) = pkt.dst_ip {
            if !rule.dst_addr.matches(dst_ip) {
                return false;
            }
        }
        if let Some(src_port) = pkt.src_port {
            if !rule.src_port.matches(src_port) {
                return false;
            }
        }
        if let Some(dst_port) = pkt.dst_port {
            if !rule.dst_port.matches(dst_port) {
                return false;
            }
        }

        true
    }

    fn header_matches_directional(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        let src_ok = pkt.src_ip.map_or(true, |ip| rule.src_addr.matches(ip));
        let dst_ok = pkt.dst_ip.map_or(true, |ip| rule.dst_addr.matches(ip));
        let sp_ok = pkt.src_port.map_or(true, |p| rule.src_port.matches(p));
        let dp_ok = pkt.dst_port.map_or(true, |p| rule.dst_port.matches(p));
        src_ok && dst_ok && sp_ok && dp_ok
    }

    fn header_matches_reverse(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        let src_ok = pkt.src_ip.map_or(true, |ip| rule.dst_addr.matches(ip));
        let dst_ok = pkt.dst_ip.map_or(true, |ip| rule.src_addr.matches(ip));
        let sp_ok = pkt.src_port.map_or(true, |p| rule.dst_port.matches(p));
        let dp_ok = pkt.dst_port.map_or(true, |p| rule.src_port.matches(p));
        src_ok && dst_ok && sp_ok && dp_ok
    }

    fn flow_matches(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        for flow_opt in &rule.flow {
            match flow_opt {
                FlowOption::ToServer => {
                    // Heuristic: to_server if SYN-only or dst_port <= src_port
                    if let Some(ref flags) = pkt.tcp_flags {
                        if flags.syn && !flags.ack {
                            continue; // SYN packet = to_server
                        }
                    }
                    if let (Some(sp), Some(dp)) = (pkt.src_port, pkt.dst_port) {
                        if dp > sp {
                            return false; // likely response traffic
                        }
                    }
                }
                FlowOption::ToClient => {
                    if let (Some(sp), Some(dp)) = (pkt.src_port, pkt.dst_port) {
                        if sp > dp {
                            return false;
                        }
                    }
                }
                FlowOption::Established | FlowOption::Stateless => {
                    // No connection tracking, accept all
                }
            }
        }
        true
    }

    fn flags_match(&self, spec: &FlagsSpec, pkt: &ParsedPacket) -> bool {
        let flags = match &pkt.tcp_flags {
            Some(f) => f,
            None => return false,
        };

        for ch in spec.must_set.chars() {
            match ch.to_ascii_uppercase() {
                'S' => {
                    if !flags.syn {
                        return false;
                    }
                }
                'A' => {
                    if !flags.ack {
                        return false;
                    }
                }
                'F' => {
                    if !flags.fin {
                        return false;
                    }
                }
                'R' => {
                    if !flags.rst {
                        return false;
                    }
                }
                'P' => {
                    if !flags.psh {
                        return false;
                    }
                }
                'U' => {
                    if !flags.urg {
                        return false;
                    }
                }
                _ => {}
            }
        }

        for ch in spec.must_unset.chars() {
            match ch.to_ascii_uppercase() {
                'S' => {
                    if flags.syn {
                        return false;
                    }
                }
                'A' => {
                    if flags.ack {
                        return false;
                    }
                }
                'F' => {
                    if flags.fin {
                        return false;
                    }
                }
                'R' => {
                    if flags.rst {
                        return false;
                    }
                }
                'P' => {
                    if flags.psh {
                        return false;
                    }
                }
                'U' => {
                    if flags.urg {
                        return false;
                    }
                }
                _ => {}
            }
        }

        true
    }

    fn content_matches(&self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        let payload = &pkt.payload_data;
        if payload.is_empty() {
            // Empty payload can only match if all content matches are negated
            return rule.content_matches.iter().all(|cm| cm.negated);
        }

        let mut last_match_end: usize = 0;

        for cm in &rule.content_matches {
            let search_start = if let Some(distance) = cm.distance {
                (last_match_end as isize + distance).max(0) as usize
            } else if let Some(offset) = cm.offset {
                offset
            } else {
                0
            };

            let search_end = if let Some(within) = cm.within {
                (search_start + within).min(payload.len())
            } else if let Some(depth) = cm.depth {
                let base = cm.offset.unwrap_or(0);
                (base + depth).min(payload.len())
            } else {
                payload.len()
            };

            if search_start >= payload.len() {
                if cm.negated {
                    continue;
                }
                return false;
            }

            let search_region = &payload[search_start..search_end.min(payload.len())];

            let found = if cm.nocase {
                find_bytes_nocase(search_region, &cm.pattern)
            } else {
                find_bytes(search_region, &cm.pattern)
            };

            match found {
                Some(pos) => {
                    if cm.negated {
                        return false;
                    }
                    last_match_end = search_start + pos + cm.pattern.len();
                }
                None => {
                    if !cm.negated {
                        return false;
                    }
                }
            }
        }

        true
    }

    fn check_threshold(&mut self, rule: &Rule, pkt: &ParsedPacket) -> bool {
        let threshold = match &rule.threshold {
            Some(t) => t,
            None => return true,
        };

        let tracking_ip = match threshold.track {
            TrackBy::BySrc => match pkt.src_ip {
                Some(ip) => ip,
                None => return true,
            },
            TrackBy::ByDst => match pkt.dst_ip {
                Some(ip) => ip,
                None => return true,
            },
        };

        let now = Instant::now();
        let key = (rule.sid, tracking_ip);
        let window_duration = std::time::Duration::from_secs(threshold.seconds);

        let state = self
            .threshold_state
            .entry(key)
            .or_insert_with(|| ThresholdState {
                count: 0,
                window_start: now,
                alerted_in_window: false,
            });

        // Reset window if expired
        if now.duration_since(state.window_start) > window_duration {
            state.count = 0;
            state.window_start = now;
            state.alerted_in_window = false;
        }

        state.count += 1;

        match threshold.threshold_type {
            ThresholdType::Threshold => {
                if state.count >= threshold.count {
                    state.count = 0;
                    true
                } else {
                    false
                }
            }
            ThresholdType::Limit | ThresholdType::Both => {
                if state.count >= threshold.count && !state.alerted_in_window {
                    state.alerted_in_window = true;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Purge stale threshold state entries.
    pub fn cleanup_threshold_state(&mut self) {
        let now = Instant::now();
        let cutoff = std::time::Duration::from_secs(300);
        self.threshold_state
            .retain(|_, state| now.duration_since(state.window_start) < cutoff);
    }
}

fn compare_op_matches(op: &CompareOp, value: u32) -> bool {
    match op {
        CompareOp::Eq(v) => value == *v,
        CompareOp::Lt(v) => value < *v,
        CompareOp::Gt(v) => value > *v,
        CompareOp::Range(low, high) => value >= *low && value <= *high,
        CompareOp::Neq(v) => value != *v,
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_bytes_nocase(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let needle_lower: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    haystack
        .windows(needle.len())
        .position(|w| w.iter().zip(needle_lower.iter()).all(|(a, b)| a.to_ascii_lowercase() == *b))
}
