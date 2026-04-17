use rusqlite::Connection;
use tracing::info;

const SCHEMA_VERSION: i32 = 2;

pub fn initialize(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
    conn.execute_batch("PRAGMA foreign_keys=ON;")?;

    create_tables(conn)?;
    migrate(conn)?;
    set_version(conn, SCHEMA_VERSION)?;

    info!(version = SCHEMA_VERSION, "database schema initialized");
    Ok(())
}

fn create_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL,
            msg TEXT NOT NULL,
            src_ip TEXT,
            src_port INTEGER,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            rule_sid INTEGER,
            rule_classtype TEXT,
            rule_priority INTEGER,
            packet_data BLOB,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            acknowledged_at TEXT,
            metadata TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
        CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
        CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);
        CREATE INDEX IF NOT EXISTS idx_alerts_rule_sid ON alerts(rule_sid);

        CREATE TABLE IF NOT EXISTS traffic_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            interval_start TEXT NOT NULL,
            interval_seconds INTEGER NOT NULL,
            total_packets INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            tcp_packets INTEGER NOT NULL DEFAULT 0,
            udp_packets INTEGER NOT NULL DEFAULT 0,
            icmp_packets INTEGER NOT NULL DEFAULT 0,
            other_packets INTEGER NOT NULL DEFAULT 0,
            tcp_bytes INTEGER NOT NULL DEFAULT 0,
            udp_bytes INTEGER NOT NULL DEFAULT 0,
            icmp_bytes INTEGER NOT NULL DEFAULT 0,
            other_bytes INTEGER NOT NULL DEFAULT 0,
            unique_src_ips INTEGER NOT NULL DEFAULT 0,
            unique_dst_ips INTEGER NOT NULL DEFAULT 0,
            syn_count INTEGER NOT NULL DEFAULT 0,
            rst_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_traffic_stats_interval ON traffic_stats(interval_start);

        CREATE TABLE IF NOT EXISTS top_talkers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            interval_start TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            direction TEXT NOT NULL,
            packet_count INTEGER NOT NULL,
            byte_count INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_top_talkers_interval ON top_talkers(interval_start);

        CREATE TABLE IF NOT EXISTS connections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            state TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            packets_to_dst INTEGER NOT NULL DEFAULT 0,
            packets_to_src INTEGER NOT NULL DEFAULT 0,
            bytes_to_dst INTEGER NOT NULL DEFAULT 0,
            bytes_to_src INTEGER NOT NULL DEFAULT 0
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_connections_flow
            ON connections(src_ip, src_port, dst_ip, dst_port, protocol);
        CREATE INDEX IF NOT EXISTS idx_connections_state ON connections(state);
        CREATE INDEX IF NOT EXISTS idx_connections_last_seen ON connections(last_seen);

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now')),
            level TEXT NOT NULL,
            source TEXT NOT NULL,
            message TEXT NOT NULL,
            metadata TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_level ON events(level);

        CREATE TABLE IF NOT EXISTS alert_analyses (
            id                 TEXT PRIMARY KEY,
            alert_id           TEXT NOT NULL UNIQUE,
            analyzed_at        TEXT NOT NULL,
            model              TEXT NOT NULL,
            description        TEXT NOT NULL,
            likely_cause       TEXT,
            suggested_action   TEXT,
            requires_attention INTEGER NOT NULL DEFAULT 0,
            lb_context         TEXT,
            raw_response       TEXT,
            human_reviewed     INTEGER NOT NULL DEFAULT 0,
            human_notes        TEXT,
            FOREIGN KEY (alert_id) REFERENCES alerts(id)
        );

        CREATE INDEX IF NOT EXISTS idx_analyses_alert_id ON alert_analyses(alert_id);
        ",
    )?;
    Ok(())
}

/// Run schema migrations for v2 (device security tables).
fn migrate(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS dns_queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            device_mac TEXT,
            device_ip TEXT,
            query_name TEXT NOT NULL,
            query_type TEXT NOT NULL,
            response_ips TEXT,
            response_code TEXT,
            dns_server_ip TEXT,
            is_plaintext INTEGER NOT NULL DEFAULT 1,
            is_external_dns INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_queries(timestamp);
        CREATE INDEX IF NOT EXISTS idx_dns_device_mac ON dns_queries(device_mac);
        CREATE INDEX IF NOT EXISTS idx_dns_query_name ON dns_queries(query_name);

        CREATE TABLE IF NOT EXISTS devices (
            mac_address TEXT PRIMARY KEY,
            last_ipv4 TEXT,
            last_ipv6 TEXT,
            hostname TEXT,
            vendor TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            total_packets INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            dns_query_count INTEGER NOT NULL DEFAULT 0,
            alert_count INTEGER NOT NULL DEFAULT 0,
            notes TEXT
        );

        CREATE TABLE IF NOT EXISTS protocol_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            device_mac TEXT,
            device_ip TEXT,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            event_type TEXT NOT NULL,
            detail TEXT,
            severity TEXT NOT NULL DEFAULT 'medium'
        );

        CREATE INDEX IF NOT EXISTS idx_proto_timestamp ON protocol_events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_proto_device_mac ON protocol_events(device_mac);
        CREATE INDEX IF NOT EXISTS idx_proto_event_type ON protocol_events(event_type);
        ",
    )?;
    Ok(())
}

fn set_version(conn: &Connection, version: i32) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR REPLACE INTO schema_version (version) VALUES (?1)",
        [version],
    )?;
    Ok(())
}
