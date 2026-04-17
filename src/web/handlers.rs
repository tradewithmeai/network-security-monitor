use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use super::AppState;
use crate::ai;
use crate::detection::geoip::GeoInfo;
use crate::storage::queries;

// --- Status ---

#[derive(Serialize)]
struct StatusResponse {
    started_at: String,
    uptime_seconds: i64,
    total_alerts: u64,
    unacknowledged_alerts: u64,
    rules_loaded: usize,
    capture_device: String,
    geoip_enabled: bool,
}

pub async fn get_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (total_alerts, unacked) = {
        let db = state.db.lock().unwrap();
        let total = queries::get_alert_count(&db).unwrap_or(0);
        let unacked = queries::get_unacknowledged_alert_count(&db).unwrap_or(0);
        (total, unacked)
    };

    Json(StatusResponse {
        started_at: state.start_time.to_rfc3339(),
        uptime_seconds: (Utc::now() - state.start_time).num_seconds(),
        total_alerts,
        unacknowledged_alerts: unacked,
        rules_loaded: state.rule_count.load(Ordering::Relaxed),
        capture_device: state.device_name.clone(),
        geoip_enabled: state.geoip.is_available(),
    })
}

// --- Alerts ---

#[derive(Deserialize)]
pub struct AlertsQuery {
    page: Option<u32>,
    per_page: Option<u32>,
    severity: Option<String>,
    acknowledged: Option<bool>,
}

#[derive(Serialize)]
struct AlertsResponse {
    alerts: Vec<queries::AlertRow>,
    total: u64,
    page: u32,
    per_page: u32,
}

pub async fn get_alerts(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AlertsQuery>,
) -> impl IntoResponse {
    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(25).min(100);

    let db = state.db.lock().unwrap();
    let alerts =
        queries::get_alerts(&db, page, per_page, params.severity.as_deref(), params.acknowledged);
    let total = queries::get_alert_count(&db).unwrap_or(0);
    drop(db);

    match alerts {
        Ok(alerts) => Json(AlertsResponse {
            alerts,
            total,
            page,
            per_page,
        })
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub async fn acknowledge_alert(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let db = state.db.lock().unwrap();
    match queries::acknowledge_alert(&db, &id) {
        Ok(true) => Json(serde_json::json!({"success": true})).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "alert not found or already acknowledged"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Traffic Stats ---

#[derive(Deserialize)]
pub struct TrafficStatsQuery {
    since: Option<String>,
    until: Option<String>,
    hours: Option<u32>,
}

pub async fn get_traffic_stats(
    State(state): State<Arc<AppState>>,
    Query(params): Query<TrafficStatsQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::get_traffic_stats_range(&db, &since, &until) {
        Ok(stats) => Json(serde_json::json!({"stats": stats})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Connections ---

#[derive(Deserialize)]
pub struct PaginationQuery {
    limit: Option<u32>,
}

pub async fn get_connections(
    State(state): State<Arc<AppState>>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(100).min(500);
    let db = state.db.lock().unwrap();
    match queries::get_connections_recent(&db, limit) {
        Ok(conns) => {
            let enriched: Vec<serde_json::Value> = conns
                .iter()
                .map(|c| {
                    let src_geo = c
                        .src_ip
                        .parse()
                        .ok()
                        .and_then(|ip| state.geoip.lookup(ip));
                    let dst_geo = c
                        .dst_ip
                        .parse()
                        .ok()
                        .and_then(|ip| state.geoip.lookup(ip));
                    let mut val = serde_json::json!({
                        "id": c.id,
                        "src_ip": c.src_ip,
                        "src_port": c.src_port,
                        "dst_ip": c.dst_ip,
                        "dst_port": c.dst_port,
                        "protocol": c.protocol,
                        "state": c.state,
                        "first_seen": c.first_seen,
                        "last_seen": c.last_seen,
                        "packets_to_dst": c.packets_to_dst,
                        "packets_to_src": c.packets_to_src,
                        "bytes_to_dst": c.bytes_to_dst,
                        "bytes_to_src": c.bytes_to_src,
                    });
                    if let Some(g) = src_geo {
                        val["src_geo"] = geo_to_json(&g);
                    }
                    if let Some(g) = dst_geo {
                        val["dst_geo"] = geo_to_json(&g);
                    }
                    val
                })
                .collect();
            Json(serde_json::json!({"connections": enriched})).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Rules ---

pub async fn get_rules(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let info = state.rules_info.read().unwrap().clone();
    Json(serde_json::json!({
        "rules_loaded": state.rule_count.load(Ordering::Relaxed),
        "rules": info,
    }))
}

// --- Events ---

pub async fn get_events(
    State(state): State<Arc<AppState>>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(100).min(500);
    let db = state.db.lock().unwrap();
    match queries::get_events_recent(&db, limit) {
        Ok(events) => Json(serde_json::json!({"events": events})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Alert Search ---

#[derive(Deserialize)]
pub struct SearchAlertsQuery {
    ip: Option<String>,
    since: Option<String>,
    until: Option<String>,
    hours: Option<u32>,
    message: Option<String>,
    severity: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
}

pub async fn search_alerts(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SearchAlertsQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());
    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(25).min(100);

    let db = state.db.lock().unwrap();
    match queries::search_alerts(
        &db,
        params.ip.as_deref(),
        Some(&since),
        Some(&until),
        params.message.as_deref(),
        params.severity.as_deref(),
        page,
        per_page,
    ) {
        Ok((alerts, total)) => Json(serde_json::json!({
            "alerts": alerts,
            "total": total,
            "page": page,
            "per_page": per_page,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Alert Summary ---

#[derive(Deserialize)]
pub struct SummaryQuery {
    since: Option<String>,
    until: Option<String>,
    hours: Option<u32>,
}

pub async fn get_alert_summary(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SummaryQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::get_alert_summary(&db, &since, &until) {
        Ok(summary) => Json(summary).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Bulk Acknowledge ---

#[derive(Deserialize)]
pub struct BulkAckRequest {
    severity: Option<String>,
    since: Option<String>,
    until: Option<String>,
    src_ip: Option<String>,
}

pub async fn bulk_acknowledge_alerts(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BulkAckRequest>,
) -> impl IntoResponse {
    // Require at least one filter for safety
    if body.severity.is_none()
        && body.since.is_none()
        && body.until.is_none()
        && body.src_ip.is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "at least one filter is required (severity, since, until, src_ip)"})),
        )
            .into_response();
    }

    let db = state.db.lock().unwrap();
    match queries::bulk_acknowledge_alerts(
        &db,
        body.severity.as_deref(),
        body.since.as_deref(),
        body.until.as_deref(),
        body.src_ip.as_deref(),
    ) {
        Ok(count) => Json(serde_json::json!({"acknowledged": count})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Export Alerts ---

pub async fn export_alerts(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SearchAlertsQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(168) as i64; // Default 1 week
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::search_alerts(
        &db,
        params.ip.as_deref(),
        Some(&since),
        Some(&until),
        params.message.as_deref(),
        params.severity.as_deref(),
        1,
        10_000,
    ) {
        Ok((alerts, total)) => {
            let exported = alerts.len();
            Json(serde_json::json!({
                "alerts": alerts,
                "total": total,
                "exported": exported,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Top Talkers ---

#[derive(Deserialize)]
pub struct TopTalkersQuery {
    hours: Option<u32>,
    limit: Option<u32>,
    direction: Option<String>,
}

pub async fn get_top_talkers(
    State(state): State<Arc<AppState>>,
    Query(params): Query<TopTalkersQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = (now - chrono::Duration::hours(hours)).to_rfc3339();
    let limit = params.limit.unwrap_or(20).min(100);

    let db = state.db.lock().unwrap();
    match queries::get_top_talkers(&db, &since, limit, params.direction.as_deref()) {
        Ok(talkers) => {
            let enriched: Vec<serde_json::Value> = talkers
                .iter()
                .map(|t| {
                    let geo = t
                        .ip_address
                        .parse()
                        .ok()
                        .and_then(|ip| state.geoip.lookup(ip));
                    let mut val = serde_json::json!({
                        "ip_address": t.ip_address,
                        "direction": t.direction,
                        "total_packets": t.total_packets,
                        "total_bytes": t.total_bytes,
                    });
                    if let Some(g) = geo {
                        val["geo"] = serde_json::json!({
                            "country_code": g.country_code,
                            "country_name": g.country_name,
                            "city": g.city,
                            "latitude": g.latitude,
                            "longitude": g.longitude,
                        });
                    }
                    val
                })
                .collect();
            Json(serde_json::json!({"top_talkers": enriched})).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Automation API: Prune Data ---

#[derive(Deserialize)]
pub struct PruneRequest {
    table: String,
    before: String,
}

pub async fn prune_data(
    State(state): State<Arc<AppState>>,
    Json(body): Json<PruneRequest>,
) -> impl IntoResponse {
    let db = state.db.lock().unwrap();
    match queries::bulk_delete_data(&db, &body.table, &body.before) {
        Ok(count) => {
            Json(serde_json::json!({"deleted": count, "table": body.table})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

// --- Automation API: Export Traffic Stats ---

pub async fn export_traffic_stats(
    State(state): State<Arc<AppState>>,
    Query(params): Query<TrafficStatsQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(168) as i64; // Default 1 week
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::get_traffic_stats_range(&db, &since, &until) {
        Ok(stats) => {
            let count = stats.len();
            Json(serde_json::json!({"stats": stats, "count": count})).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Device Security: Devices ---

pub async fn get_devices(
    State(state): State<Arc<AppState>>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(100).min(500);
    let db = state.db.lock().unwrap();
    match queries::get_devices(&db, limit) {
        Ok(devices) => Json(serde_json::json!({"devices": devices})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub async fn get_device(
    State(state): State<Arc<AppState>>,
    Path(mac): Path<String>,
) -> impl IntoResponse {
    let db = state.db.lock().unwrap();
    match queries::get_device_by_mac(&db, &mac) {
        Ok(Some(device)) => Json(serde_json::json!({"device": device})).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "device not found"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Device Security: DNS ---

#[derive(Deserialize)]
pub struct DnsQueryParams {
    device_mac: Option<String>,
    domain: Option<String>,
    since: Option<String>,
    until: Option<String>,
    hours: Option<u32>,
    plaintext_only: Option<bool>,
    page: Option<u32>,
    per_page: Option<u32>,
}

pub async fn get_dns_queries(
    State(state): State<Arc<AppState>>,
    Query(params): Query<DnsQueryParams>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());
    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(50).min(200);
    let plaintext_only = params.plaintext_only.unwrap_or(false);

    let db = state.db.lock().unwrap();
    match queries::get_dns_queries(
        &db,
        params.device_mac.as_deref(),
        params.domain.as_deref(),
        Some(&since),
        Some(&until),
        plaintext_only,
        page,
        per_page,
    ) {
        Ok((queries_list, total)) => Json(serde_json::json!({
            "queries": queries_list,
            "total": total,
            "page": page,
            "per_page": per_page,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub async fn get_dns_summary(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SummaryQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::get_dns_summary(&db, &since, &until) {
        Ok(summary) => Json(serde_json::json!({"dns": summary})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Device Security: Protocol Events ---

#[derive(Deserialize)]
pub struct ProtocolEventParams {
    device_mac: Option<String>,
    event_type: Option<String>,
    since: Option<String>,
    until: Option<String>,
    hours: Option<u32>,
    page: Option<u32>,
    per_page: Option<u32>,
}

pub async fn get_protocol_events(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ProtocolEventParams>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());
    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(50).min(200);

    let db = state.db.lock().unwrap();
    match queries::get_protocol_events(
        &db,
        params.device_mac.as_deref(),
        params.event_type.as_deref(),
        Some(&since),
        Some(&until),
        page,
        per_page,
    ) {
        Ok((events, total)) => Json(serde_json::json!({
            "events": events,
            "total": total,
            "page": page,
            "per_page": per_page,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- Device Security: Security Summary ---

pub async fn get_security_summary(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SummaryQuery>,
) -> impl IntoResponse {
    let now = Utc::now();
    let hours = params.hours.unwrap_or(24) as i64;
    let since = params
        .since
        .unwrap_or_else(|| (now - chrono::Duration::hours(hours)).to_rfc3339());
    let until = params.until.unwrap_or_else(|| now.to_rfc3339());

    let db = state.db.lock().unwrap();
    match queries::get_security_summary(&db, &since, &until) {
        Ok(summary) => Json(serde_json::json!({"security": summary})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

// --- GeoIP Lookup ---

fn geo_to_json(g: &GeoInfo) -> serde_json::Value {
    serde_json::json!({
        "country_code": g.country_code,
        "country_name": g.country_name,
        "city": g.city,
        "latitude": g.latitude,
        "longitude": g.longitude,
    })
}

pub async fn geoip_lookup(
    State(state): State<Arc<AppState>>,
    Path(ip): Path<String>,
) -> impl IntoResponse {
    if !state.geoip.is_available() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "GeoIP database not loaded"})),
        )
            .into_response();
    }

    let addr: std::net::IpAddr = match ip.parse() {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid IP address"})),
            )
                .into_response();
        }
    };

    match state.geoip.lookup(addr) {
        Some(info) => Json(serde_json::json!({
            "ip": ip,
            "geo": geo_to_json(&info),
        }))
        .into_response(),
        None => Json(serde_json::json!({
            "ip": ip,
            "geo": null,
            "reason": "private/internal IP or not in database",
        }))
        .into_response(),
    }
}

// --- PCAP Files ---

#[derive(Serialize)]
struct PcapFileInfo {
    filename: String,
    size_bytes: u64,
    modified: String,
}

pub async fn list_pcap_files(State(_state): State<Arc<AppState>>) -> impl IntoResponse {
    let dir = std::path::Path::new("captures");
    if !dir.exists() {
        return Json(serde_json::json!({"files": [], "total": 0})).into_response();
    }

    let mut files: Vec<PcapFileInfo> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map_or(false, |ext| ext == "pcap"))
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| {
                    let duration = t.duration_since(std::time::UNIX_EPOCH).ok()?;
                    Some(
                        chrono::DateTime::from_timestamp(duration.as_secs() as i64, 0)?
                            .to_rfc3339(),
                    )
                })
                .unwrap_or_default();
            Some(PcapFileInfo {
                filename: e.file_name().to_string_lossy().to_string(),
                size_bytes: meta.len(),
                modified,
            })
        })
        .collect();

    files.sort_by(|a, b| b.modified.cmp(&a.modified));
    let total = files.len();

    Json(serde_json::json!({"files": files, "total": total})).into_response()
}

pub async fn download_pcap(Path(filename): Path<String>) -> impl IntoResponse {
    // Sanitize filename to prevent directory traversal
    let clean = std::path::Path::new(&filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    if clean.is_empty() || !clean.ends_with(".pcap") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid filename"})),
        )
            .into_response();
    }

    let path = std::path::Path::new("captures").join(clean);
    match std::fs::read(&path) {
        Ok(data) => {
            let headers = [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/vnd.tcpdump.pcap",
                ),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    &format!("attachment; filename=\"{}\"", clean),
                ),
            ];
            (headers, data).into_response()
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "file not found"})),
        )
            .into_response(),
    }
}

// --- Automation API: Reload Rules ---

async fn do_rules_reload(state: &AppState) -> Result<usize, (StatusCode, String)> {
    let reload_tx = state.rule_reload_tx.as_ref().ok_or_else(|| {
        (StatusCode::SERVICE_UNAVAILABLE, "rule engine not enabled".to_string())
    })?;

    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if reload_tx.send(reply_tx).await.is_err() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "detection engine not running".to_string(),
        ));
    }

    match tokio::time::timeout(std::time::Duration::from_secs(10), reply_rx).await {
        Ok(Ok(result)) => {
            state
                .rule_count
                .store(result.rule_count, Ordering::Relaxed);
            if let Ok(mut info) = state.rules_info.write() {
                *info = result.rules_info;
            }
            Ok(result.rule_count)
        }
        Ok(Err(_)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "reload channel dropped".to_string(),
        )),
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT,
            "rule reload timed out".to_string(),
        )),
    }
}

pub async fn reload_rules(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match do_rules_reload(&state).await {
        Ok(count) => Json(serde_json::json!({
            "success": true,
            "rules_loaded": count,
        }))
        .into_response(),
        Err((status, msg)) => {
            (status, Json(serde_json::json!({"error": msg}))).into_response()
        }
    }
}

// --- AI Alert Analysis ---

pub async fn analyze_alert(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !state.ai_config.enabled {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "AI analysis is disabled"})),
        )
            .into_response();
    }

    let alert = {
        let conn = state.db.lock().unwrap();
        match queries::get_alert_by_id(&conn, &id) {
            Ok(Some(a)) => a,
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "alert not found"})),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        }
    };

    // Return cached analysis if already done
    {
        let conn = state.db.lock().unwrap();
        if let Ok(Some(existing)) = queries::get_analysis_by_alert(&conn, &id) {
            return Json(serde_json::json!({"analysis": existing, "cached": true})).into_response();
        }
    }

    match ai::analyze(&alert, &state.db, &state.ai_config, &state.http_client).await {
        Ok(analysis) => Json(serde_json::json!({"analysis": analysis, "cached": false})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

pub async fn get_alert_analysis(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let conn = state.db.lock().unwrap();
    match queries::get_analysis_by_alert(&conn, &id) {
        Ok(Some(analysis)) => Json(serde_json::json!({"analysis": analysis})).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "no analysis found for this alert"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub async fn health_check(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let checked_at = Utc::now().to_rfc3339();
    match do_rules_reload(&state).await {
        Ok(rules_loaded) => Json(serde_json::json!({
            "status": "ok",
            "action": "health_check",
            "rules_reloaded": true,
            "rules_loaded": rules_loaded,
            "uptime_seconds": (Utc::now() - state.start_time).num_seconds(),
            "checked_at": checked_at,
        }))
        .into_response(),
        Err((_code, msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "status": "error",
                "action": "health_check",
                "error": msg,
                "checked_at": checked_at,
            })),
        )
            .into_response(),
    }
}
