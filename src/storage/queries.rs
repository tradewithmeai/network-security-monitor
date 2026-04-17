use std::collections::HashMap;

use rusqlite::{params, Connection};

use crate::alert::types::Alert;
use crate::detection::connection_tracker::ConnectionRecord;
use super::models::{TrafficStats, AppEvent, DnsQueryRecord, DeviceRecord, ProtocolEventRecord};

pub fn insert_alert(conn: &Connection, alert: &Alert) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO alerts (id, timestamp, severity, source, msg, src_ip, src_port, dst_ip, dst_port, protocol, rule_sid, rule_classtype, rule_priority, packet_data, metadata)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            alert.id,
            alert.timestamp.to_rfc3339(),
            alert.severity.to_string(),
            alert.source.to_string(),
            alert.msg,
            alert.src_ip.map(|ip| ip.to_string()),
            alert.src_port,
            alert.dst_ip.map(|ip| ip.to_string()),
            alert.dst_port,
            alert.protocol,
            alert.rule_sid,
            alert.rule_classtype,
            alert.rule_priority,
            alert.packet_data,
            alert.metadata.as_ref().map(|m| m.to_string()),
        ],
    )?;
    Ok(())
}

pub fn insert_traffic_stats(conn: &Connection, stats: &TrafficStats) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO traffic_stats (interval_start, interval_seconds, total_packets, total_bytes, tcp_packets, udp_packets, icmp_packets, other_packets, tcp_bytes, udp_bytes, icmp_bytes, other_bytes, unique_src_ips, unique_dst_ips, syn_count, rst_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            stats.interval_start.to_rfc3339(),
            stats.interval_seconds,
            stats.total_packets,
            stats.total_bytes,
            stats.tcp_packets,
            stats.udp_packets,
            stats.icmp_packets,
            stats.other_packets,
            stats.tcp_bytes,
            stats.udp_bytes,
            stats.icmp_bytes,
            stats.other_bytes,
            stats.unique_src_ips,
            stats.unique_dst_ips,
            stats.syn_count,
            stats.rst_count,
        ],
    )?;
    Ok(())
}

pub fn insert_event(conn: &Connection, event: &AppEvent) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO events (level, source, message, metadata) VALUES (?1, ?2, ?3, ?4)",
        params![
            event.level,
            event.source,
            event.message,
            event.metadata.as_ref().map(|m| m.to_string()),
        ],
    )?;
    Ok(())
}

pub fn acknowledge_alert(conn: &Connection, alert_id: &str) -> Result<bool, rusqlite::Error> {
    let rows = conn.execute(
        "UPDATE alerts SET acknowledged = 1, acknowledged_at = datetime('now') WHERE id = ?1 AND acknowledged = 0",
        params![alert_id],
    )?;
    Ok(rows > 0)
}

pub fn get_alerts(
    conn: &Connection,
    page: u32,
    per_page: u32,
    severity: Option<&str>,
    acknowledged: Option<bool>,
) -> Result<Vec<AlertRow>, rusqlite::Error> {
    let offset = (page.saturating_sub(1)) * per_page;
    let mut sql = String::from(
        "SELECT id, timestamp, severity, source, msg, src_ip, src_port, dst_ip, dst_port, protocol, rule_sid, rule_classtype, rule_priority, acknowledged, metadata FROM alerts WHERE 1=1"
    );
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    if let Some(sev) = severity {
        sql.push_str(" AND severity = ?");
        param_values.push(Box::new(sev.to_string()));
    }
    if let Some(ack) = acknowledged {
        sql.push_str(" AND acknowledged = ?");
        param_values.push(Box::new(ack as i32));
    }

    sql.push_str(" ORDER BY timestamp DESC LIMIT ? OFFSET ?");
    param_values.push(Box::new(per_page));
    param_values.push(Box::new(offset));

    let param_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(param_refs.as_slice(), |row| {
        Ok(AlertRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            severity: row.get(2)?,
            source: row.get(3)?,
            msg: row.get(4)?,
            src_ip: row.get(5)?,
            src_port: row.get(6)?,
            dst_ip: row.get(7)?,
            dst_port: row.get(8)?,
            protocol: row.get(9)?,
            rule_sid: row.get(10)?,
            rule_classtype: row.get(11)?,
            rule_priority: row.get(12)?,
            acknowledged: row.get::<_, i32>(13)? != 0,
            metadata: row.get(14)?,
        })
    })?;

    rows.collect()
}

pub fn get_alert_count(conn: &Connection) -> Result<u64, rusqlite::Error> {
    conn.query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))
}

pub fn get_unacknowledged_alert_count(conn: &Connection) -> Result<u64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0",
        [],
        |row| row.get(0),
    )
}

pub fn get_traffic_stats_range(
    conn: &Connection,
    since: &str,
    until: &str,
) -> Result<Vec<TrafficStatsRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT interval_start, interval_seconds, total_packets, total_bytes, tcp_packets, udp_packets, icmp_packets, other_packets, unique_src_ips, unique_dst_ips, syn_count, rst_count
         FROM traffic_stats WHERE interval_start >= ?1 AND interval_start <= ?2 ORDER BY interval_start",
    )?;
    let rows = stmt.query_map(params![since, until], |row| {
        Ok(TrafficStatsRow {
            interval_start: row.get(0)?,
            interval_seconds: row.get(1)?,
            total_packets: row.get(2)?,
            total_bytes: row.get(3)?,
            tcp_packets: row.get(4)?,
            udp_packets: row.get(5)?,
            icmp_packets: row.get(6)?,
            other_packets: row.get(7)?,
            unique_src_ips: row.get(8)?,
            unique_dst_ips: row.get(9)?,
            syn_count: row.get(10)?,
            rst_count: row.get(11)?,
        })
    })?;
    rows.collect()
}

pub fn prune_old_data(
    conn: &Connection,
    traffic_days: u32,
    alerts_days: u32,
    events_days: u32,
    connections_days: u32,
) -> Result<PruneResult, rusqlite::Error> {
    let mut result = PruneResult::default();

    if traffic_days > 0 {
        result.traffic_stats = conn.execute(
            &format!("DELETE FROM traffic_stats WHERE created_at < datetime('now', '-{} days')", traffic_days),
            [],
        )?;
        conn.execute(
            &format!("DELETE FROM top_talkers WHERE interval_start < datetime('now', '-{} days')", traffic_days),
            [],
        )?;
    }
    if alerts_days > 0 {
        result.alerts = conn.execute(
            &format!("DELETE FROM alerts WHERE created_at < datetime('now', '-{} days')", alerts_days),
            [],
        )?;
    }
    if events_days > 0 {
        result.events = conn.execute(
            &format!("DELETE FROM events WHERE timestamp < datetime('now', '-{} days')", events_days),
            [],
        )?;
    }
    if connections_days > 0 {
        result.connections = conn.execute(
            &format!("DELETE FROM connections WHERE last_seen < datetime('now', '-{} days')", connections_days),
            [],
        )?;
    }

    Ok(result)
}

// Row types for query results

#[derive(Debug, serde::Serialize)]
pub struct AlertRow {
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub source: String,
    pub msg: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i32>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i32>,
    pub protocol: Option<String>,
    pub rule_sid: Option<i32>,
    pub rule_classtype: Option<String>,
    pub rule_priority: Option<i32>,
    pub acknowledged: bool,
    pub metadata: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct TrafficStatsRow {
    pub interval_start: String,
    pub interval_seconds: i32,
    pub total_packets: i64,
    pub total_bytes: i64,
    pub tcp_packets: i64,
    pub udp_packets: i64,
    pub icmp_packets: i64,
    pub other_packets: i64,
    pub unique_src_ips: i32,
    pub unique_dst_ips: i32,
    pub syn_count: i64,
    pub rst_count: i64,
}

#[derive(Debug, Default)]
pub struct PruneResult {
    pub traffic_stats: usize,
    pub alerts: usize,
    pub events: usize,
    pub connections: usize,
}

pub fn get_connections_recent(
    conn: &Connection,
    limit: u32,
) -> Result<Vec<ConnectionRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, src_ip, src_port, dst_ip, dst_port, protocol, state, first_seen, last_seen,
                packets_to_dst, packets_to_src, bytes_to_dst, bytes_to_src
         FROM connections ORDER BY last_seen DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |row| {
        Ok(ConnectionRow {
            id: row.get(0)?,
            src_ip: row.get(1)?,
            src_port: row.get(2)?,
            dst_ip: row.get(3)?,
            dst_port: row.get(4)?,
            protocol: row.get(5)?,
            state: row.get(6)?,
            first_seen: row.get(7)?,
            last_seen: row.get(8)?,
            packets_to_dst: row.get(9)?,
            packets_to_src: row.get(10)?,
            bytes_to_dst: row.get(11)?,
            bytes_to_src: row.get(12)?,
        })
    })?;
    rows.collect()
}

pub fn get_events_recent(
    conn: &Connection,
    limit: u32,
) -> Result<Vec<EventRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, level, source, message, metadata
         FROM events ORDER BY timestamp DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |row| {
        Ok(EventRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            level: row.get(2)?,
            source: row.get(3)?,
            message: row.get(4)?,
            metadata: row.get(5)?,
        })
    })?;
    rows.collect()
}

#[derive(Debug, serde::Serialize)]
pub struct ConnectionRow {
    pub id: i64,
    pub src_ip: String,
    pub src_port: i32,
    pub dst_ip: String,
    pub dst_port: i32,
    pub protocol: String,
    pub state: String,
    pub first_seen: String,
    pub last_seen: String,
    pub packets_to_dst: i64,
    pub packets_to_src: i64,
    pub bytes_to_dst: i64,
    pub bytes_to_src: i64,
}

#[derive(Debug, serde::Serialize)]
pub struct EventRow {
    pub id: i64,
    pub timestamp: String,
    pub level: String,
    pub source: String,
    pub message: String,
    pub metadata: Option<String>,
}

// --- Automation API queries ---

pub fn search_alerts(
    conn: &Connection,
    ip: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    message: Option<&str>,
    severity: Option<&str>,
    page: u32,
    per_page: u32,
) -> Result<(Vec<AlertRow>, u64), rusqlite::Error> {
    let offset = (page.saturating_sub(1)) * per_page;
    let mut where_clauses = Vec::new();
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    if let Some(ip_val) = ip {
        where_clauses.push("(src_ip = ? OR dst_ip = ?)");
        param_values.push(Box::new(ip_val.to_string()));
        param_values.push(Box::new(ip_val.to_string()));
    }
    if let Some(s) = since {
        where_clauses.push("timestamp >= ?");
        param_values.push(Box::new(s.to_string()));
    }
    if let Some(u) = until {
        where_clauses.push("timestamp <= ?");
        param_values.push(Box::new(u.to_string()));
    }
    if let Some(msg) = message {
        where_clauses.push("msg LIKE ?");
        param_values.push(Box::new(format!("%{}%", msg)));
    }
    if let Some(sev) = severity {
        where_clauses.push("severity = ?");
        param_values.push(Box::new(sev.to_string()));
    }

    let where_sql = if where_clauses.is_empty() {
        String::from("WHERE 1=1")
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    // Count query
    let count_sql = format!("SELECT COUNT(*) FROM alerts {}", where_sql);
    let param_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
    let total: u64 = conn.query_row(&count_sql, param_refs.as_slice(), |row| row.get(0))?;

    // Data query
    let data_sql = format!(
        "SELECT id, timestamp, severity, source, msg, src_ip, src_port, dst_ip, dst_port, protocol, rule_sid, rule_classtype, rule_priority, acknowledged, metadata FROM alerts {} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        where_sql
    );
    let mut data_params = param_values;
    data_params.push(Box::new(per_page));
    data_params.push(Box::new(offset));
    let data_refs: Vec<&dyn rusqlite::types::ToSql> = data_params.iter().map(|p| p.as_ref()).collect();

    let mut stmt = conn.prepare(&data_sql)?;
    let rows = stmt.query_map(data_refs.as_slice(), |row| {
        Ok(AlertRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            severity: row.get(2)?,
            source: row.get(3)?,
            msg: row.get(4)?,
            src_ip: row.get(5)?,
            src_port: row.get(6)?,
            dst_ip: row.get(7)?,
            dst_port: row.get(8)?,
            protocol: row.get(9)?,
            rule_sid: row.get(10)?,
            rule_classtype: row.get(11)?,
            rule_priority: row.get(12)?,
            acknowledged: row.get::<_, i32>(13)? != 0,
            metadata: row.get(14)?,
        })
    })?;

    let alerts: Vec<AlertRow> = rows.collect::<Result<_, _>>()?;
    Ok((alerts, total))
}

#[derive(Debug, serde::Serialize)]
pub struct AlertSummary {
    pub total: u64,
    pub unacknowledged: u64,
    pub by_severity: HashMap<String, u64>,
    pub by_hour: Vec<HourCount>,
}

#[derive(Debug, serde::Serialize)]
pub struct HourCount {
    pub hour: String,
    pub count: u64,
}

pub fn get_alert_summary(
    conn: &Connection,
    since: &str,
    until: &str,
) -> Result<AlertSummary, rusqlite::Error> {
    let total: u64 = conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE timestamp >= ?1 AND timestamp <= ?2",
        params![since, until],
        |row| row.get(0),
    )?;

    let unacknowledged: u64 = conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE timestamp >= ?1 AND timestamp <= ?2 AND acknowledged = 0",
        params![since, until],
        |row| row.get(0),
    )?;

    let mut by_severity = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT severity, COUNT(*) FROM alerts WHERE timestamp >= ?1 AND timestamp <= ?2 GROUP BY severity",
    )?;
    let sev_rows = stmt.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
    })?;
    for row in sev_rows {
        let (sev, count) = row?;
        by_severity.insert(sev, count);
    }

    let mut by_hour = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT strftime('%Y-%m-%dT%H:00:00Z', timestamp) as hour, COUNT(*) FROM alerts WHERE timestamp >= ?1 AND timestamp <= ?2 GROUP BY hour ORDER BY hour",
    )?;
    let hour_rows = stmt.query_map(params![since, until], |row| {
        Ok(HourCount {
            hour: row.get(0)?,
            count: row.get(1)?,
        })
    })?;
    for row in hour_rows {
        by_hour.push(row?);
    }

    Ok(AlertSummary {
        total,
        unacknowledged,
        by_severity,
        by_hour,
    })
}

pub fn bulk_acknowledge_alerts(
    conn: &Connection,
    severity: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    src_ip: Option<&str>,
) -> Result<usize, rusqlite::Error> {
    let mut where_clauses = vec!["acknowledged = 0".to_string()];
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    if let Some(sev) = severity {
        where_clauses.push("severity = ?".into());
        param_values.push(Box::new(sev.to_string()));
    }
    if let Some(s) = since {
        where_clauses.push("timestamp >= ?".into());
        param_values.push(Box::new(s.to_string()));
    }
    if let Some(u) = until {
        where_clauses.push("timestamp <= ?".into());
        param_values.push(Box::new(u.to_string()));
    }
    if let Some(ip) = src_ip {
        where_clauses.push("src_ip = ?".into());
        param_values.push(Box::new(ip.to_string()));
    }

    let sql = format!(
        "UPDATE alerts SET acknowledged = 1, acknowledged_at = datetime('now') WHERE {}",
        where_clauses.join(" AND ")
    );
    let param_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
    conn.execute(&sql, param_refs.as_slice())
}

#[derive(Debug, serde::Serialize)]
pub struct TopTalkerRow {
    pub ip_address: String,
    pub direction: String,
    pub total_packets: i64,
    pub total_bytes: i64,
}

pub fn get_top_talkers(
    conn: &Connection,
    since: &str,
    limit: u32,
    direction: Option<&str>,
) -> Result<Vec<TopTalkerRow>, rusqlite::Error> {
    let sql = match direction {
        Some("src") => {
            "SELECT src_ip as ip_address, 'src' as direction, SUM(packets_to_dst) as total_packets, SUM(bytes_to_dst) as total_bytes
             FROM connections WHERE last_seen >= ?1 GROUP BY src_ip ORDER BY total_bytes DESC LIMIT ?2"
        }
        Some("dst") => {
            "SELECT dst_ip as ip_address, 'dst' as direction, SUM(packets_to_src) as total_packets, SUM(bytes_to_src) as total_bytes
             FROM connections WHERE last_seen >= ?1 GROUP BY dst_ip ORDER BY total_bytes DESC LIMIT ?2"
        }
        _ => {
            "SELECT ip_address, direction, total_packets, total_bytes FROM (
                SELECT src_ip as ip_address, 'src' as direction, SUM(packets_to_dst) as total_packets, SUM(bytes_to_dst) as total_bytes
                FROM connections WHERE last_seen >= ?1 GROUP BY src_ip
                UNION ALL
                SELECT dst_ip, 'dst', SUM(packets_to_src), SUM(bytes_to_src)
                FROM connections WHERE last_seen >= ?1 GROUP BY dst_ip
             ) ORDER BY total_bytes DESC LIMIT ?2"
        }
    };

    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![since, limit], |row| {
        Ok(TopTalkerRow {
            ip_address: row.get(0)?,
            direction: row.get(1)?,
            total_packets: row.get(2)?,
            total_bytes: row.get(3)?,
        })
    })?;
    rows.collect()
}

pub fn bulk_delete_data(
    conn: &Connection,
    table: &str,
    before: &str,
) -> Result<usize, String> {
    let (valid_table, ts_col) = match table {
        "alerts" => ("alerts", "timestamp"),
        "traffic_stats" => ("traffic_stats", "interval_start"),
        "events" => ("events", "timestamp"),
        "connections" => ("connections", "last_seen"),
        "top_talkers" => ("top_talkers", "interval_start"),
        "dns_queries" => ("dns_queries", "timestamp"),
        "devices" => ("devices", "last_seen"),
        "protocol_events" => ("protocol_events", "timestamp"),
        _ => return Err(format!("invalid table: {}", table)),
    };

    let sql = format!("DELETE FROM {} WHERE {} < ?1", valid_table, ts_col);
    conn.execute(&sql, params![before])
        .map_err(|e| e.to_string())
}

// --- Device Security insert queries ---

pub fn insert_dns_query(conn: &Connection, r: &DnsQueryRecord) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO dns_queries (timestamp, device_mac, device_ip, query_name, query_type, response_ips, response_code, dns_server_ip, is_plaintext, is_external_dns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            r.timestamp,
            r.device_mac,
            r.device_ip,
            r.query_name,
            r.query_type,
            r.response_ips,
            r.response_code,
            r.dns_server_ip,
            r.is_plaintext as i32,
            r.is_external_dns as i32,
        ],
    )?;
    Ok(())
}

pub fn upsert_device(conn: &Connection, r: &DeviceRecord) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO devices (mac_address, last_ipv4, last_ipv6, hostname, vendor, first_seen, last_seen, total_packets, total_bytes, dns_query_count, alert_count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(mac_address) DO UPDATE SET
           last_ipv4 = COALESCE(excluded.last_ipv4, devices.last_ipv4),
           last_ipv6 = COALESCE(excluded.last_ipv6, devices.last_ipv6),
           hostname = COALESCE(excluded.hostname, devices.hostname),
           vendor = COALESCE(excluded.vendor, devices.vendor),
           last_seen = excluded.last_seen,
           total_packets = devices.total_packets + excluded.total_packets,
           total_bytes = devices.total_bytes + excluded.total_bytes,
           dns_query_count = devices.dns_query_count + excluded.dns_query_count,
           alert_count = devices.alert_count + excluded.alert_count",
        params![
            r.mac_address,
            r.last_ipv4,
            r.last_ipv6,
            r.hostname,
            r.vendor,
            r.first_seen,
            r.last_seen,
            r.total_packets as i64,
            r.total_bytes as i64,
            r.dns_query_count as i64,
            r.alert_count as i64,
        ],
    )?;
    Ok(())
}

pub fn insert_protocol_event(conn: &Connection, r: &ProtocolEventRecord) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO protocol_events (timestamp, device_mac, device_ip, dst_ip, dst_port, protocol, event_type, detail, severity)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            r.timestamp,
            r.device_mac,
            r.device_ip,
            r.dst_ip,
            r.dst_port.map(|p| p as i32),
            r.protocol,
            r.event_type,
            r.detail.as_ref().map(|d| d.to_string()),
            r.severity,
        ],
    )?;
    Ok(())
}

pub fn upsert_connection(conn: &Connection, r: &ConnectionRecord) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO connections (src_ip, src_port, dst_ip, dst_port, protocol, state, first_seen, last_seen, packets_to_dst, packets_to_src, bytes_to_dst, bytes_to_src)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(src_ip, src_port, dst_ip, dst_port, protocol) DO UPDATE SET
           state = excluded.state,
           last_seen = excluded.last_seen,
           packets_to_dst = excluded.packets_to_dst,
           packets_to_src = excluded.packets_to_src,
           bytes_to_dst = excluded.bytes_to_dst,
           bytes_to_src = excluded.bytes_to_src",
        params![
            r.src_ip,
            r.src_port as i32,
            r.dst_ip,
            r.dst_port as i32,
            r.protocol,
            r.state,
            r.first_seen,
            r.last_seen,
            r.packets_to_dst as i64,
            r.packets_to_src as i64,
            r.bytes_to_dst as i64,
            r.bytes_to_src as i64,
        ],
    )?;
    Ok(())
}

// --- Device Security read queries ---

#[derive(Debug, serde::Serialize)]
pub struct DeviceRow {
    pub mac_address: String,
    pub last_ipv4: Option<String>,
    pub last_ipv6: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub total_packets: i64,
    pub total_bytes: i64,
    pub dns_query_count: i64,
    pub alert_count: i64,
    pub notes: Option<String>,
}

pub fn get_devices(conn: &Connection, limit: u32) -> Result<Vec<DeviceRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT mac_address, last_ipv4, last_ipv6, hostname, vendor, first_seen, last_seen,
                total_packets, total_bytes, dns_query_count, alert_count, notes
         FROM devices ORDER BY last_seen DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |row| {
        Ok(DeviceRow {
            mac_address: row.get(0)?,
            last_ipv4: row.get(1)?,
            last_ipv6: row.get(2)?,
            hostname: row.get(3)?,
            vendor: row.get(4)?,
            first_seen: row.get(5)?,
            last_seen: row.get(6)?,
            total_packets: row.get(7)?,
            total_bytes: row.get(8)?,
            dns_query_count: row.get(9)?,
            alert_count: row.get(10)?,
            notes: row.get(11)?,
        })
    })?;
    rows.collect()
}

pub fn get_device_by_mac(conn: &Connection, mac: &str) -> Result<Option<DeviceRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT mac_address, last_ipv4, last_ipv6, hostname, vendor, first_seen, last_seen,
                total_packets, total_bytes, dns_query_count, alert_count, notes
         FROM devices WHERE mac_address = ?1",
    )?;
    let mut rows = stmt.query_map(params![mac], |row| {
        Ok(DeviceRow {
            mac_address: row.get(0)?,
            last_ipv4: row.get(1)?,
            last_ipv6: row.get(2)?,
            hostname: row.get(3)?,
            vendor: row.get(4)?,
            first_seen: row.get(5)?,
            last_seen: row.get(6)?,
            total_packets: row.get(7)?,
            total_bytes: row.get(8)?,
            dns_query_count: row.get(9)?,
            alert_count: row.get(10)?,
            notes: row.get(11)?,
        })
    })?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

#[derive(Debug, serde::Serialize)]
pub struct DnsQueryRow {
    pub id: i64,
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

pub fn get_dns_queries(
    conn: &Connection,
    device_mac: Option<&str>,
    domain: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    plaintext_only: bool,
    page: u32,
    per_page: u32,
) -> Result<(Vec<DnsQueryRow>, u64), rusqlite::Error> {
    let offset = (page.saturating_sub(1)) * per_page;
    let mut where_clauses = Vec::new();
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    if let Some(mac) = device_mac {
        where_clauses.push("device_mac = ?");
        param_values.push(Box::new(mac.to_string()));
    }
    if let Some(d) = domain {
        where_clauses.push("query_name LIKE ?");
        param_values.push(Box::new(format!("%{}%", d)));
    }
    if let Some(s) = since {
        where_clauses.push("timestamp >= ?");
        param_values.push(Box::new(s.to_string()));
    }
    if let Some(u) = until {
        where_clauses.push("timestamp <= ?");
        param_values.push(Box::new(u.to_string()));
    }
    if plaintext_only {
        where_clauses.push("is_plaintext = 1");
    }

    let where_sql = if where_clauses.is_empty() {
        "WHERE 1=1".to_string()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM dns_queries {}", where_sql);
    let param_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
    let total: u64 = conn.query_row(&count_sql, param_refs.as_slice(), |row| row.get(0))?;

    let data_sql = format!(
        "SELECT id, timestamp, device_mac, device_ip, query_name, query_type, response_ips, response_code, dns_server_ip, is_plaintext, is_external_dns
         FROM dns_queries {} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        where_sql
    );
    let mut data_params = param_values;
    data_params.push(Box::new(per_page));
    data_params.push(Box::new(offset));
    let data_refs: Vec<&dyn rusqlite::types::ToSql> = data_params.iter().map(|p| p.as_ref()).collect();

    let mut stmt = conn.prepare(&data_sql)?;
    let rows = stmt.query_map(data_refs.as_slice(), |row| {
        Ok(DnsQueryRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            device_mac: row.get(2)?,
            device_ip: row.get(3)?,
            query_name: row.get(4)?,
            query_type: row.get(5)?,
            response_ips: row.get(6)?,
            response_code: row.get(7)?,
            dns_server_ip: row.get(8)?,
            is_plaintext: row.get::<_, i32>(9)? != 0,
            is_external_dns: row.get::<_, i32>(10)? != 0,
        })
    })?;
    let queries: Vec<DnsQueryRow> = rows.collect::<Result<_, _>>()?;
    Ok((queries, total))
}

#[derive(Debug, serde::Serialize)]
pub struct DnsSummary {
    pub total_queries: u64,
    pub plaintext_count: u64,
    pub external_dns_count: u64,
    pub top_domains: Vec<(String, u64)>,
    pub top_devices: Vec<(String, u64)>,
}

pub fn get_dns_summary(
    conn: &Connection,
    since: &str,
    until: &str,
) -> Result<DnsSummary, rusqlite::Error> {
    let total: u64 = conn.query_row(
        "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2",
        params![since, until], |row| row.get(0),
    )?;
    let plaintext: u64 = conn.query_row(
        "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2 AND is_plaintext = 1",
        params![since, until], |row| row.get(0),
    )?;
    let external: u64 = conn.query_row(
        "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2 AND is_external_dns = 1",
        params![since, until], |row| row.get(0),
    )?;

    let mut top_domains = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT query_name, COUNT(*) as cnt FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2 GROUP BY query_name ORDER BY cnt DESC LIMIT 20",
    )?;
    let domain_rows = stmt.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
    })?;
    for row in domain_rows {
        top_domains.push(row?);
    }

    let mut top_devices = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT device_mac, COUNT(*) as cnt FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2 AND device_mac IS NOT NULL GROUP BY device_mac ORDER BY cnt DESC LIMIT 20",
    )?;
    let device_rows = stmt.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
    })?;
    for row in device_rows {
        top_devices.push(row?);
    }

    Ok(DnsSummary {
        total_queries: total,
        plaintext_count: plaintext,
        external_dns_count: external,
        top_domains,
        top_devices,
    })
}

#[derive(Debug, serde::Serialize)]
pub struct ProtocolEventRow {
    pub id: i64,
    pub timestamp: String,
    pub device_mac: Option<String>,
    pub device_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i32>,
    pub protocol: Option<String>,
    pub event_type: String,
    pub detail: Option<String>,
    pub severity: String,
}

pub fn get_protocol_events(
    conn: &Connection,
    device_mac: Option<&str>,
    event_type: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
    page: u32,
    per_page: u32,
) -> Result<(Vec<ProtocolEventRow>, u64), rusqlite::Error> {
    let offset = (page.saturating_sub(1)) * per_page;
    let mut where_clauses = Vec::new();
    let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    if let Some(mac) = device_mac {
        where_clauses.push("device_mac = ?");
        param_values.push(Box::new(mac.to_string()));
    }
    if let Some(et) = event_type {
        where_clauses.push("event_type = ?");
        param_values.push(Box::new(et.to_string()));
    }
    if let Some(s) = since {
        where_clauses.push("timestamp >= ?");
        param_values.push(Box::new(s.to_string()));
    }
    if let Some(u) = until {
        where_clauses.push("timestamp <= ?");
        param_values.push(Box::new(u.to_string()));
    }

    let where_sql = if where_clauses.is_empty() {
        "WHERE 1=1".to_string()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM protocol_events {}", where_sql);
    let param_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
    let total: u64 = conn.query_row(&count_sql, param_refs.as_slice(), |row| row.get(0))?;

    let data_sql = format!(
        "SELECT id, timestamp, device_mac, device_ip, dst_ip, dst_port, protocol, event_type, detail, severity
         FROM protocol_events {} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        where_sql
    );
    let mut data_params = param_values;
    data_params.push(Box::new(per_page));
    data_params.push(Box::new(offset));
    let data_refs: Vec<&dyn rusqlite::types::ToSql> = data_params.iter().map(|p| p.as_ref()).collect();

    let mut stmt = conn.prepare(&data_sql)?;
    let rows = stmt.query_map(data_refs.as_slice(), |row| {
        Ok(ProtocolEventRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            device_mac: row.get(2)?,
            device_ip: row.get(3)?,
            dst_ip: row.get(4)?,
            dst_port: row.get(5)?,
            protocol: row.get(6)?,
            event_type: row.get(7)?,
            detail: row.get(8)?,
            severity: row.get(9)?,
        })
    })?;
    let events: Vec<ProtocolEventRow> = rows.collect::<Result<_, _>>()?;
    Ok((events, total))
}

pub fn get_security_summary(
    conn: &Connection,
    since: &str,
    until: &str,
) -> Result<SecuritySummary, rusqlite::Error> {
    let mut by_type = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT event_type, COUNT(*) FROM protocol_events WHERE timestamp >= ?1 AND timestamp <= ?2 GROUP BY event_type",
    )?;
    let rows = stmt.query_map(params![since, until], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, u64>(1)?))
    })?;
    for row in rows {
        let (et, count) = row?;
        by_type.insert(et, count);
    }

    let affected_devices: u64 = conn.query_row(
        "SELECT COUNT(DISTINCT device_mac) FROM protocol_events WHERE timestamp >= ?1 AND timestamp <= ?2 AND device_mac IS NOT NULL",
        params![since, until], |row| row.get(0),
    )?;

    let dns_leaks: u64 = conn.query_row(
        "SELECT COUNT(*) FROM dns_queries WHERE timestamp >= ?1 AND timestamp <= ?2 AND is_plaintext = 1",
        params![since, until], |row| row.get(0),
    )?;

    Ok(SecuritySummary {
        protocol_events_by_type: by_type,
        affected_devices,
        dns_leaks,
    })
}

#[derive(Debug, serde::Serialize)]
pub struct SecuritySummary {
    pub protocol_events_by_type: HashMap<String, u64>,
    pub affected_devices: u64,
    pub dns_leaks: u64,
}

// --- AI Analysis ---

pub fn get_alert_by_id(conn: &Connection, id: &str) -> Result<Option<AlertRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, severity, source, msg, src_ip, src_port, dst_ip, dst_port, protocol, rule_sid, rule_classtype, rule_priority, acknowledged, metadata
         FROM alerts WHERE id = ?1 LIMIT 1",
    )?;
    let mut rows = stmt.query_map(params![id], |row| {
        Ok(AlertRow {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            severity: row.get(2)?,
            source: row.get(3)?,
            msg: row.get(4)?,
            src_ip: row.get(5)?,
            src_port: row.get(6)?,
            dst_ip: row.get(7)?,
            dst_port: row.get(8)?,
            protocol: row.get(9)?,
            rule_sid: row.get(10)?,
            rule_classtype: row.get(11)?,
            rule_priority: row.get(12)?,
            acknowledged: row.get::<_, i32>(13)? != 0,
            metadata: row.get(14)?,
        })
    })?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

pub fn get_recent_similar_count(
    conn: &Connection,
    src_ip: &str,
    rule_sid: Option<i32>,
    days: i64,
) -> Result<u64, rusqlite::Error> {
    if let Some(sid) = rule_sid {
        conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE src_ip = ?1 AND rule_sid = ?2 AND timestamp >= datetime('now', ?3)",
            params![src_ip, sid, format!("-{} days", days)],
            |row| row.get(0),
        )
    } else {
        conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE src_ip = ?1 AND timestamp >= datetime('now', ?2)",
            params![src_ip, format!("-{} days", days)],
            |row| row.get(0),
        )
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AlertAnalysisRow {
    pub id: String,
    pub alert_id: String,
    pub analyzed_at: String,
    pub model: String,
    pub description: String,
    pub likely_cause: Option<String>,
    pub suggested_action: Option<String>,
    pub requires_attention: bool,
    pub lb_context: Option<String>,
    pub human_reviewed: bool,
    pub human_notes: Option<String>,
}

pub fn insert_analysis(conn: &Connection, a: &AlertAnalysisRow) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR REPLACE INTO alert_analyses
         (id, alert_id, analyzed_at, model, description, likely_cause, suggested_action, requires_attention, lb_context, raw_response, human_reviewed, human_notes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            a.id,
            a.alert_id,
            a.analyzed_at,
            a.model,
            a.description,
            a.likely_cause,
            a.suggested_action,
            a.requires_attention as i32,
            a.lb_context,
            Option::<String>::None, // raw_response stored separately if needed
            a.human_reviewed as i32,
            a.human_notes,
        ],
    )?;
    Ok(())
}

pub fn get_analysis_by_alert(
    conn: &Connection,
    alert_id: &str,
) -> Result<Option<AlertAnalysisRow>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT id, alert_id, analyzed_at, model, description, likely_cause, suggested_action, requires_attention, lb_context, human_reviewed, human_notes
         FROM alert_analyses WHERE alert_id = ?1 LIMIT 1",
    )?;
    let mut rows = stmt.query_map(params![alert_id], |row| {
        Ok(AlertAnalysisRow {
            id: row.get(0)?,
            alert_id: row.get(1)?,
            analyzed_at: row.get(2)?,
            model: row.get(3)?,
            description: row.get(4)?,
            likely_cause: row.get(5)?,
            suggested_action: row.get(6)?,
            requires_attention: row.get::<_, i32>(7)? != 0,
            lb_context: row.get(8)?,
            human_reviewed: row.get::<_, i32>(9)? != 0,
            human_notes: row.get(10)?,
        })
    })?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}
