use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use super::AppState;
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
        Ok(conns) => Json(serde_json::json!({"connections": conns})).into_response(),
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
        Ok(talkers) => Json(serde_json::json!({"top_talkers": talkers})).into_response(),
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

// --- Automation API: Reload Rules ---

pub async fn reload_rules(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let reload_tx = match &state.rule_reload_tx {
        Some(tx) => tx,
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "rule engine not enabled"})),
            )
                .into_response();
        }
    };

    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    if reload_tx.send(reply_tx).await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "detection engine not running"})),
        )
            .into_response();
    }

    match tokio::time::timeout(std::time::Duration::from_secs(10), reply_rx).await {
        Ok(Ok(result)) => {
            state
                .rule_count
                .store(result.rule_count, Ordering::Relaxed);
            if let Ok(mut info) = state.rules_info.write() {
                *info = result.rules_info;
            }
            Json(serde_json::json!({
                "success": true,
                "rules_loaded": result.rule_count,
            }))
            .into_response()
        }
        Ok(Err(_)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "reload channel dropped"})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(serde_json::json!({"error": "rule reload timed out"})),
        )
            .into_response(),
    }
}
