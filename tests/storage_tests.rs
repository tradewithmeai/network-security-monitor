use network_security_monitor::alert::types::{Alert, Severity, AlertSource};
use chrono;
use network_security_monitor::detection::connection_tracker::ConnectionRecord;
use network_security_monitor::storage::{queries, schema};
use rusqlite::Connection;

fn setup_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    schema::initialize(&conn).unwrap();
    conn
}

fn make_alert(id: &str, severity: Severity, msg: &str, src_ip: Option<&str>) -> Alert {
    Alert {
        id: id.to_string(),
        timestamp: chrono::Utc::now(),
        severity,
        source: AlertSource::RuleEngine,
        msg: msg.to_string(),
        src_ip: src_ip.map(|s| s.parse().unwrap()),
        src_port: Some(12345),
        dst_ip: Some("10.0.0.2".parse().unwrap()),
        dst_port: Some(80),
        protocol: Some("TCP".to_string()),
        rule_sid: Some(1001),
        rule_classtype: Some("web-application-attack".to_string()),
        rule_priority: Some(1),
        packet_data: None,
        acknowledged: false,
        metadata: None,
    }
}

#[test]
fn test_insert_and_count_alerts() {
    let conn = setup_db();
    queries::insert_alert(&conn, &make_alert("a1", Severity::High, "test", None)).unwrap();
    queries::insert_alert(&conn, &make_alert("a2", Severity::Low, "test2", None)).unwrap();

    let count = queries::get_alert_count(&conn).unwrap();
    assert_eq!(count, 2);
}

#[test]
fn test_unacknowledged_alert_count() {
    let conn = setup_db();
    queries::insert_alert(&conn, &make_alert("a1", Severity::High, "test", None)).unwrap();
    queries::insert_alert(&conn, &make_alert("a2", Severity::Low, "test2", None)).unwrap();

    assert_eq!(queries::get_unacknowledged_alert_count(&conn).unwrap(), 2);

    queries::acknowledge_alert(&conn, "a1").unwrap();
    assert_eq!(queries::get_unacknowledged_alert_count(&conn).unwrap(), 1);
}

#[test]
fn test_acknowledge_alert() {
    let conn = setup_db();
    queries::insert_alert(&conn, &make_alert("a1", Severity::High, "test", None)).unwrap();

    let result = queries::acknowledge_alert(&conn, "a1").unwrap();
    assert!(result);

    // Acknowledging again should return false
    let result = queries::acknowledge_alert(&conn, "a1").unwrap();
    assert!(!result);

    // Non-existent alert
    let result = queries::acknowledge_alert(&conn, "nonexistent").unwrap();
    assert!(!result);
}

#[test]
fn test_get_alerts_pagination() {
    let conn = setup_db();
    for i in 0..10 {
        queries::insert_alert(
            &conn,
            &make_alert(&format!("a{}", i), Severity::Medium, &format!("alert {}", i), None),
        )
        .unwrap();
    }

    let alerts = queries::get_alerts(&conn, 1, 5, None, None).unwrap();
    assert_eq!(alerts.len(), 5);

    let alerts = queries::get_alerts(&conn, 2, 5, None, None).unwrap();
    assert_eq!(alerts.len(), 5);

    let alerts = queries::get_alerts(&conn, 3, 5, None, None).unwrap();
    assert_eq!(alerts.len(), 0);
}

#[test]
fn test_get_alerts_severity_filter() {
    let conn = setup_db();
    queries::insert_alert(&conn, &make_alert("a1", Severity::High, "high1", None)).unwrap();
    queries::insert_alert(&conn, &make_alert("a2", Severity::Low, "low1", None)).unwrap();
    queries::insert_alert(&conn, &make_alert("a3", Severity::High, "high2", None)).unwrap();

    let alerts = queries::get_alerts(&conn, 1, 100, Some("high"), None).unwrap();
    assert_eq!(alerts.len(), 2);
}

#[test]
fn test_upsert_connection() {
    let conn = setup_db();
    let record = ConnectionRecord {
        src_ip: "10.0.0.1".to_string(),
        src_port: 12345,
        dst_ip: "10.0.0.2".to_string(),
        dst_port: 80,
        protocol: "TCP".to_string(),
        state: "established".to_string(),
        first_seen: chrono::Utc::now().to_rfc3339(),
        last_seen: chrono::Utc::now().to_rfc3339(),
        packets_to_dst: 10,
        packets_to_src: 8,
        bytes_to_dst: 1500,
        bytes_to_src: 1200,
    };

    queries::upsert_connection(&conn, &record).unwrap();

    let conns = queries::get_connections_recent(&conn, 10).unwrap();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].src_ip, "10.0.0.1");
    assert_eq!(conns[0].packets_to_dst, 10);

    // Upsert with updated values
    let updated = ConnectionRecord {
        packets_to_dst: 20,
        bytes_to_dst: 3000,
        state: "closing".to_string(),
        ..record
    };
    queries::upsert_connection(&conn, &updated).unwrap();

    let conns = queries::get_connections_recent(&conn, 10).unwrap();
    assert_eq!(conns.len(), 1); // Still just one connection
    assert_eq!(conns[0].packets_to_dst, 20); // Updated value
    assert_eq!(conns[0].state, "closing");
}

#[test]
fn test_search_alerts() {
    let conn = setup_db();
    queries::insert_alert(
        &conn,
        &make_alert("a1", Severity::High, "SQL injection attempt", Some("192.168.1.50")),
    )
    .unwrap();
    queries::insert_alert(
        &conn,
        &make_alert("a2", Severity::Low, "Port scan detected", Some("10.0.0.1")),
    )
    .unwrap();

    // Search by IP
    let (results, total) = queries::search_alerts(&conn, Some("192.168.1.50"), None, None, None, None, 1, 100).unwrap();
    assert_eq!(total, 1);
    assert_eq!(results[0].id, "a1");

    // Search by message
    let (results, total) = queries::search_alerts(&conn, None, None, None, Some("injection"), None, 1, 100).unwrap();
    assert_eq!(total, 1);
    assert_eq!(results[0].id, "a1");

    // Search by severity
    let (results, total) = queries::search_alerts(&conn, None, None, None, None, Some("low"), 1, 100).unwrap();
    assert_eq!(total, 1);
    assert_eq!(results[0].id, "a2");
}

#[test]
fn test_bulk_acknowledge() {
    let conn = setup_db();
    for i in 0..5 {
        let sev = if i < 3 { Severity::High } else { Severity::Low };
        queries::insert_alert(&conn, &make_alert(&format!("a{}", i), sev, "test", None)).unwrap();
    }

    let count = queries::bulk_acknowledge_alerts(&conn, Some("high"), None, None, None).unwrap();
    assert_eq!(count, 3);

    assert_eq!(queries::get_unacknowledged_alert_count(&conn).unwrap(), 2);
}

#[test]
fn test_bulk_delete_invalid_table() {
    let conn = setup_db();
    let result = queries::bulk_delete_data(&conn, "users", "2024-01-01T00:00:00Z");
    assert!(result.is_err());
}
