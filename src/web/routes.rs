use std::sync::Arc;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use tower_http::cors::{Any, CorsLayer};

use super::{auth, handlers, static_files, websocket, AppState};

pub fn build_router(state: Arc<AppState>, cors_origins: &[String]) -> Router {
    let api = Router::new()
        // Existing routes
        .route("/status", get(handlers::get_status))
        .route("/alerts", get(handlers::get_alerts))
        .route(
            "/alerts/{id}/acknowledge",
            post(handlers::acknowledge_alert),
        )
        .route("/traffic/stats", get(handlers::get_traffic_stats))
        .route("/connections", get(handlers::get_connections))
        .route("/rules", get(handlers::get_rules))
        .route("/events", get(handlers::get_events))
        // Automation API routes
        .route("/alerts/search", get(handlers::search_alerts))
        .route("/alerts/summary", get(handlers::get_alert_summary))
        .route(
            "/alerts/bulk/acknowledge",
            post(handlers::bulk_acknowledge_alerts),
        )
        .route("/alerts/export", get(handlers::export_alerts))
        .route("/top-talkers", get(handlers::get_top_talkers))
        .route("/data/prune", post(handlers::prune_data))
        .route(
            "/traffic/stats/export",
            get(handlers::export_traffic_stats),
        )
        .route("/rules/reload", post(handlers::reload_rules))
        .route("/control/health-check", post(handlers::health_check))
        .route("/geoip/{ip}", get(handlers::geoip_lookup))
        .route("/pcap/files", get(handlers::list_pcap_files))
        .route("/pcap/download/{filename}", get(handlers::download_pcap))
        // Device security routes
        .route("/devices", get(handlers::get_devices))
        .route("/devices/{mac}", get(handlers::get_device))
        .route("/dns/queries", get(handlers::get_dns_queries))
        .route("/dns/summary", get(handlers::get_dns_summary))
        .route("/security/protocols", get(handlers::get_protocol_events))
        .route("/security/summary", get(handlers::get_security_summary))
        // AI analysis routes
        .route("/alerts/{id}/analyze", post(handlers::analyze_alert))
        .route("/alerts/{id}/analysis", get(handlers::get_alert_analysis))
        // API key auth middleware (skipped when no keys configured)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::api_key_auth,
        ));

    // CORS layer
    let cors = if cors_origins.is_empty() {
        CorsLayer::permissive()
    } else {
        let origins: Vec<_> = cors_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods(Any)
            .allow_headers(Any)
    };

    Router::new()
        .nest("/api/v1", api)
        .route("/ws", get(websocket::ws_handler))
        .fallback(static_files::serve_static)
        .layer(cors)
        .with_state(state)
}
