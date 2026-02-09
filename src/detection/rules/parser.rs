use std::collections::HashMap;
use std::path::Path;
use tracing::{info, warn};

use super::types::*;

/// Load and parse all rules from a file, substituting variables.
pub fn load_rules_from_file(path: &Path, vars: &HashMap<String, String>) -> Vec<Rule> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            warn!(path = %path.display(), error = %e, "failed to read rule file");
            return Vec::new();
        }
    };

    let mut rules = Vec::new();
    for (line_num, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        match parse_rule(line, vars) {
            Ok(rule) => {
                rules.push(rule);
            }
            Err(e) => {
                warn!(
                    file = %path.display(),
                    line = line_num + 1,
                    error = %e,
                    "failed to parse rule"
                );
            }
        }
    }

    info!(path = %path.display(), count = rules.len(), "loaded rules from file");
    rules
}

/// Parse a single Suricata-format rule line.
pub fn parse_rule(line: &str, vars: &HashMap<String, String>) -> Result<Rule, String> {
    let options_start = line.find('(').ok_or("no options section found")?;
    let options_end = line.rfind(')').ok_or("no closing parenthesis")?;

    let header = line[..options_start].trim();
    let options_str = &line[options_start + 1..options_end];

    // Parse header tokens
    let tokens: Vec<&str> = header.split_whitespace().collect();
    if tokens.len() < 7 {
        return Err(format!(
            "expected at least 7 header tokens, got {}",
            tokens.len()
        ));
    }

    let action = parse_action(tokens[0])?;
    let protocol = parse_protocol(tokens[1])?;
    let src_addr = parse_addr_spec(tokens[2], vars)?;
    let src_port = parse_port_spec(tokens[3], vars)?;
    let direction = parse_direction(tokens[4])?;
    let dst_addr = parse_addr_spec(tokens[5], vars)?;
    let dst_port = parse_port_spec(tokens[6], vars)?;

    // Parse options
    let options = parse_options(options_str)?;

    // Extract metadata and detection options from the parsed option list
    let mut sid = 0u32;
    let mut rev = 1u32;
    let mut msg = String::new();
    let mut classtype = None;
    let mut priority = None;
    let mut content_matches = Vec::new();
    let mut current_content: Option<ContentMatch> = None;
    let mut flow = Vec::new();
    let mut flags = None;
    let mut dsize = None;
    let mut ttl = None;
    let mut threshold = None;
    let mut unknown_options = Vec::new();

    for (key, value) in &options {
        match key.as_str() {
            "msg" => {
                msg = unquote(value.as_deref().unwrap_or(""));
            }
            "sid" => {
                sid = value
                    .as_deref()
                    .unwrap_or("0")
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid sid: {}", e))?;
            }
            "rev" => {
                rev = value
                    .as_deref()
                    .unwrap_or("1")
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid rev: {}", e))?;
            }
            "classtype" => {
                classtype = value.as_ref().map(|v| v.trim().to_string());
            }
            "priority" => {
                priority = value.as_deref().and_then(|v| v.trim().parse::<u8>().ok());
            }
            "content" => {
                // Finalize previous content match
                if let Some(cm) = current_content.take() {
                    content_matches.push(cm);
                }
                let val = value.as_deref().unwrap_or("");
                let (negated, pattern) = parse_content_value(val)?;
                current_content = Some(ContentMatch {
                    pattern,
                    negated,
                    nocase: false,
                    depth: None,
                    offset: None,
                    distance: None,
                    within: None,
                });
            }
            "nocase" => {
                if let Some(ref mut cm) = current_content {
                    cm.nocase = true;
                }
            }
            "depth" => {
                if let Some(ref mut cm) = current_content {
                    cm.depth = value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "offset" => {
                if let Some(ref mut cm) = current_content {
                    cm.offset = value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "distance" => {
                if let Some(ref mut cm) = current_content {
                    cm.distance = value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "within" => {
                if let Some(ref mut cm) = current_content {
                    cm.within = value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "flow" => {
                if let Some(val) = value.as_deref() {
                    flow = parse_flow(val);
                }
            }
            "flags" | "tcp.flags" => {
                if let Some(val) = value.as_deref() {
                    flags = Some(parse_flags(val));
                }
            }
            "dsize" => {
                if let Some(val) = value.as_deref() {
                    dsize = Some(parse_compare_op(val)?);
                }
            }
            "ttl" => {
                if let Some(val) = value.as_deref() {
                    ttl = Some(parse_compare_op(val)?);
                }
            }
            "threshold" => {
                if let Some(val) = value.as_deref() {
                    threshold = Some(parse_threshold(val)?);
                }
            }
            _ => {
                unknown_options.push((key.clone(), value.clone()));
            }
        }
    }

    // Finalize last content match
    if let Some(cm) = current_content.take() {
        content_matches.push(cm);
    }

    if sid == 0 {
        return Err("rule missing sid".into());
    }

    Ok(Rule {
        action,
        protocol,
        src_addr,
        src_port,
        direction,
        dst_addr,
        dst_port,
        sid,
        rev,
        msg,
        classtype,
        priority,
        content_matches,
        flow,
        flags,
        dsize,
        ttl,
        threshold,
        unknown_options,
        enabled: true,
    })
}

fn parse_action(s: &str) -> Result<RuleAction, String> {
    match s.to_lowercase().as_str() {
        "alert" => Ok(RuleAction::Alert),
        "pass" => Ok(RuleAction::Pass),
        "log" => Ok(RuleAction::Log),
        "drop" | "reject" => Ok(RuleAction::Alert), // passive monitor treats as alert
        _ => Err(format!("unknown action: {}", s)),
    }
}

fn parse_protocol(s: &str) -> Result<RuleProtocol, String> {
    match s.to_lowercase().as_str() {
        "tcp" => Ok(RuleProtocol::Tcp),
        "udp" => Ok(RuleProtocol::Udp),
        "icmp" => Ok(RuleProtocol::Icmp),
        "ip" => Ok(RuleProtocol::Ip),
        _ => Err(format!("unknown protocol: {}", s)),
    }
}

fn parse_addr_spec(s: &str, vars: &HashMap<String, String>) -> Result<AddrSpec, String> {
    let s = s.trim();

    if s == "any" {
        return Ok(AddrSpec::Any);
    }

    if let Some(inner) = s.strip_prefix('!') {
        let spec = parse_addr_spec(inner, vars)?;
        return Ok(AddrSpec::Negated(Box::new(spec)));
    }

    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let specs: Result<Vec<_>, _> = split_group(inner)
            .iter()
            .map(|item| parse_addr_spec(item, vars))
            .collect();
        return Ok(AddrSpec::Group(specs?));
    }

    if let Some(var_name) = s.strip_prefix('$') {
        if let Some(val) = vars.get(var_name) {
            return parse_addr_spec(val, vars);
        }
        return Ok(AddrSpec::Any);
    }

    // Bare comma-separated list (e.g. from variable: "192.168.0.0/16,10.0.0.0/8")
    // Treat as an implicit group
    if s.contains(',') && !s.starts_with('[') {
        let specs: Result<Vec<_>, _> = split_group(s)
            .iter()
            .map(|item| parse_addr_spec(item, vars))
            .collect();
        return Ok(AddrSpec::Group(specs?));
    }

    if let Some((ip_str, prefix_str)) = s.split_once('/') {
        let ip: std::net::IpAddr = ip_str
            .parse()
            .map_err(|e| format!("invalid IP in CIDR: {}", e))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|e| format!("invalid prefix: {}", e))?;
        return Ok(AddrSpec::Cidr(ip, prefix));
    }

    let ip: std::net::IpAddr = s
        .parse()
        .map_err(|e| format!("invalid IP address '{}': {}", s, e))?;
    Ok(AddrSpec::Single(ip))
}

fn parse_port_spec(s: &str, vars: &HashMap<String, String>) -> Result<PortSpec, String> {
    let s = s.trim();

    if s == "any" {
        return Ok(PortSpec::Any);
    }

    if let Some(inner) = s.strip_prefix('!') {
        let spec = parse_port_spec(inner, vars)?;
        return Ok(PortSpec::Negated(Box::new(spec)));
    }

    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let specs: Result<Vec<_>, _> = split_group(inner)
            .iter()
            .map(|item| parse_port_spec(item, vars))
            .collect();
        return Ok(PortSpec::Group(specs?));
    }

    if let Some(var_name) = s.strip_prefix('$') {
        if let Some(val) = vars.get(var_name) {
            return parse_port_spec(val, vars);
        }
        return Ok(PortSpec::Any);
    }

    // Bare comma-separated list (e.g. from variable: "80,8080,443")
    if s.contains(',') && !s.starts_with('[') {
        let specs: Result<Vec<_>, _> = split_group(s)
            .iter()
            .map(|item| parse_port_spec(item, vars))
            .collect();
        return Ok(PortSpec::Group(specs?));
    }

    // Range: 1024:65535 or :1024 or 1024:
    if s.contains(':') {
        let (low_str, high_str) = s.split_once(':').unwrap();
        let low: u16 = if low_str.is_empty() {
            0
        } else {
            low_str
                .parse()
                .map_err(|e| format!("invalid port range low: {}", e))?
        };
        let high: u16 = if high_str.is_empty() {
            65535
        } else {
            high_str
                .parse()
                .map_err(|e| format!("invalid port range high: {}", e))?
        };
        return Ok(PortSpec::Range(low, high));
    }

    let port: u16 = s
        .parse()
        .map_err(|e| format!("invalid port '{}': {}", s, e))?;
    Ok(PortSpec::Single(port))
}

fn parse_direction(s: &str) -> Result<Direction, String> {
    match s {
        "->" => Ok(Direction::Forward),
        "<>" => Ok(Direction::Both),
        _ => Err(format!("invalid direction: {}", s)),
    }
}

/// Split options string by semicolons, respecting quoted strings.
fn parse_options(s: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            current.push(ch);
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            continue;
        }
        if ch == ';' && !in_quotes {
            let trimmed = current.trim().to_string();
            if !trimmed.is_empty() {
                result.push(parse_single_option(&trimmed));
            }
            current.clear();
            continue;
        }
        current.push(ch);
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        result.push(parse_single_option(&trimmed));
    }

    Ok(result)
}

fn parse_single_option(s: &str) -> (String, Option<String>) {
    if let Some(pos) = s.find(':') {
        let key = s[..pos].trim().to_string();
        let value = s[pos + 1..].trim().to_string();
        if value.is_empty() {
            (key, None)
        } else {
            (key, Some(value))
        }
    } else {
        (s.trim().to_string(), None)
    }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Parse content value, handling hex (|XX XX|) and literal text, and optional negation.
fn parse_content_value(s: &str) -> Result<(bool, Vec<u8>), String> {
    let s = s.trim();

    let (negated, content_str) = if let Some(rest) = s.strip_prefix('!') {
        (true, rest.trim())
    } else {
        (false, s)
    };

    let inner = if content_str.starts_with('"') && content_str.ends_with('"') {
        &content_str[1..content_str.len() - 1]
    } else {
        content_str
    };

    let mut bytes = Vec::new();
    let mut in_hex = false;
    let mut hex_buf = String::new();

    for ch in inner.chars() {
        if ch == '|' {
            if in_hex {
                for hex_byte in hex_buf.split_whitespace() {
                    let b = u8::from_str_radix(hex_byte, 16)
                        .map_err(|e| format!("invalid hex byte '{}': {}", hex_byte, e))?;
                    bytes.push(b);
                }
                hex_buf.clear();
                in_hex = false;
            } else {
                in_hex = true;
            }
        } else if in_hex {
            hex_buf.push(ch);
        } else {
            bytes.push(ch as u8);
        }
    }

    Ok((negated, bytes))
}

fn parse_flow(s: &str) -> Vec<FlowOption> {
    s.split(',')
        .filter_map(|part| match part.trim() {
            "to_server" | "from_client" => Some(FlowOption::ToServer),
            "to_client" | "from_server" => Some(FlowOption::ToClient),
            "established" => Some(FlowOption::Established),
            "stateless" => Some(FlowOption::Stateless),
            _ => None,
        })
        .collect()
}

fn parse_flags(s: &str) -> FlagsSpec {
    let s = s.trim();
    // Handle mask syntax: flags:S,CE - we ignore the mask
    let flag_part = s.split(',').next().unwrap_or(s);

    let mut must_set = String::new();
    let mut must_unset = String::new();
    let mut negating = false;

    for ch in flag_part.chars() {
        if ch == '!' {
            negating = true;
        } else if negating {
            must_unset.push(ch);
            negating = false;
        } else {
            must_set.push(ch);
        }
    }

    FlagsSpec {
        must_set,
        must_unset,
    }
}

fn parse_compare_op(s: &str) -> Result<CompareOp, String> {
    let s = s.trim();

    if let Some(rest) = s.strip_prefix("!=") {
        let val: u32 = rest
            .trim()
            .parse()
            .map_err(|e| format!("invalid value: {}", e))?;
        return Ok(CompareOp::Neq(val));
    }
    if let Some(rest) = s.strip_prefix(">=") {
        let val: u32 = rest
            .trim()
            .parse()
            .map_err(|e| format!("invalid value: {}", e))?;
        return Ok(CompareOp::Gt(val.saturating_sub(1)));
    }
    if let Some(rest) = s.strip_prefix("<=") {
        let val: u32 = rest
            .trim()
            .parse()
            .map_err(|e| format!("invalid value: {}", e))?;
        return Ok(CompareOp::Lt(val + 1));
    }
    if let Some(rest) = s.strip_prefix('<') {
        let val: u32 = rest
            .trim()
            .parse()
            .map_err(|e| format!("invalid value: {}", e))?;
        return Ok(CompareOp::Lt(val));
    }
    if let Some(rest) = s.strip_prefix('>') {
        let val: u32 = rest
            .trim()
            .parse()
            .map_err(|e| format!("invalid value: {}", e))?;
        return Ok(CompareOp::Gt(val));
    }

    // Range: "100<>200"
    if let Some(pos) = s.find("<>") {
        let low: u32 = s[..pos]
            .trim()
            .parse()
            .map_err(|e| format!("invalid range low: {}", e))?;
        let high: u32 = s[pos + 2..]
            .trim()
            .parse()
            .map_err(|e| format!("invalid range high: {}", e))?;
        return Ok(CompareOp::Range(low, high));
    }

    let val: u32 = s
        .parse()
        .map_err(|e| format!("invalid value '{}': {}", s, e))?;
    Ok(CompareOp::Eq(val))
}

fn parse_threshold(s: &str) -> Result<ThresholdSpec, String> {
    let mut threshold_type = ThresholdType::Both;
    let mut track = TrackBy::BySrc;
    let mut count = 1u32;
    let mut seconds = 60u64;

    for part in s.split(',') {
        let part = part.trim();
        if let Some(val) = part
            .strip_prefix("type ")
            .or_else(|| part.strip_prefix("type:"))
        {
            threshold_type = match val.trim() {
                "limit" => ThresholdType::Limit,
                "threshold" => ThresholdType::Threshold,
                "both" => ThresholdType::Both,
                _ => ThresholdType::Both,
            };
        } else if let Some(val) = part
            .strip_prefix("track ")
            .or_else(|| part.strip_prefix("track:"))
        {
            track = match val.trim() {
                "by_src" => TrackBy::BySrc,
                "by_dst" => TrackBy::ByDst,
                _ => TrackBy::BySrc,
            };
        } else if let Some(val) = part
            .strip_prefix("count ")
            .or_else(|| part.strip_prefix("count:"))
        {
            count = val.trim().parse().unwrap_or(1);
        } else if let Some(val) = part
            .strip_prefix("seconds ")
            .or_else(|| part.strip_prefix("seconds:"))
        {
            seconds = val.trim().parse().unwrap_or(60);
        }
    }

    Ok(ThresholdSpec {
        threshold_type,
        track,
        count,
        seconds,
    })
}

/// Split a comma-separated group, respecting nested brackets.
fn split_group(s: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut depth = 0;

    for ch in s.chars() {
        if ch == '[' {
            depth += 1;
        }
        if ch == ']' {
            depth -= 1;
        }
        if ch == ',' && depth == 0 {
            let trimmed = current.trim().to_string();
            if !trimmed.is_empty() {
                result.push(trimmed);
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        result.push(trimmed);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_content_hex() {
        let (neg, bytes) = parse_content_value(r#""|00 fc|""#).unwrap();
        assert!(!neg);
        assert_eq!(bytes, vec![0x00, 0xfc]);
    }

    #[test]
    fn test_parse_content_text() {
        let (neg, bytes) = parse_content_value(r#""HTTP/1""#).unwrap();
        assert!(!neg);
        assert_eq!(bytes, b"HTTP/1".to_vec());
    }

    #[test]
    fn test_parse_content_mixed() {
        // "GET|20|/" = literal "GET" + hex 0x20 + literal "/"
        let (neg, bytes) = parse_content_value(r#""GET|20|/""#).unwrap();
        assert!(!neg);
        assert_eq!(bytes, vec![b'G', b'E', b'T', 0x20, b'/']);
    }

    #[test]
    fn test_parse_port_negated() {
        let vars = HashMap::new();
        let spec = parse_port_spec("!80", &vars).unwrap();
        assert!(matches!(spec, PortSpec::Negated(_)));
        assert!(!spec.matches(80));
        assert!(spec.matches(443));
    }

    #[test]
    fn test_parse_threshold() {
        let t =
            parse_threshold(" type both, track by_src, count 5, seconds 60").unwrap();
        assert_eq!(t.threshold_type, ThresholdType::Both);
        assert_eq!(t.track, TrackBy::BySrc);
        assert_eq!(t.count, 5);
        assert_eq!(t.seconds, 60);
    }

    #[test]
    fn test_parse_full_rule() {
        let vars = HashMap::new();
        let rule = parse_rule(
            r#"alert tcp any any -> any 22 (msg:"SSH test"; flags:S; sid:999; rev:1;)"#,
            &vars,
        )
        .unwrap();
        assert_eq!(rule.sid, 999);
        assert_eq!(rule.msg, "SSH test");
        assert!(rule.flags.is_some());
        let f = rule.flags.unwrap();
        assert_eq!(f.must_set, "S");
    }
}
