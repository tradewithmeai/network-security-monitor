pub mod auth;
pub mod handlers;
pub mod routes;
pub mod static_files;
pub mod webhooks;
pub mod websocket;

use std::collections::HashSet;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::info;

use crate::alert::types::Alert;
use crate::capture::packet::ParsedPacket;
use crate::config::{AiConfig, WebConfig};
use crate::detection::geoip::GeoIpResolver;
use crate::detection::RuleReloadResult;
use crate::storage::DbHandle;

/// Shared application state for the web server.
pub struct AppState {
    pub db: DbHandle,
    pub packet_tx: broadcast::Sender<ParsedPacket>,
    pub alert_tx: broadcast::Sender<Alert>,
    pub start_time: DateTime<Utc>,
    pub rule_count: AtomicUsize,
    pub device_name: String,
    pub ws_packets_per_sec: u32,
    pub rules_info: std::sync::RwLock<Vec<serde_json::Value>>,
    pub api_keys: HashSet<String>,
    pub rule_reload_tx: Option<mpsc::Sender<oneshot::Sender<RuleReloadResult>>>,
    pub geoip: GeoIpResolver,
    pub ai_config: AiConfig,
    pub http_client: reqwest::Client,
}

/// Start the web server. Returns a JoinHandle for the server task.
pub async fn start_server(
    config: &WebConfig,
    db: DbHandle,
    packet_tx: broadcast::Sender<ParsedPacket>,
    alert_tx: broadcast::Sender<Alert>,
    rule_count: usize,
    device_name: String,
    rules_info: Vec<serde_json::Value>,
    rule_reload_tx: Option<mpsc::Sender<oneshot::Sender<RuleReloadResult>>>,
    geoip: GeoIpResolver,
    ai_config: AiConfig,
) -> tokio::task::JoinHandle<()> {
    let api_keys: HashSet<String> = config.api_keys.iter().cloned().collect();
    let cors_origins = config.cors_allowed_origins.clone();

    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(ai_config.timeout_secs))
        .build()
        .expect("http client");

    let state = Arc::new(AppState {
        db,
        packet_tx,
        alert_tx,
        start_time: Utc::now(),
        rule_count: AtomicUsize::new(rule_count),
        device_name,
        ws_packets_per_sec: config.ws_packets_per_sec,
        rules_info: std::sync::RwLock::new(rules_info),
        api_keys,
        rule_reload_tx,
        geoip,
        ai_config,
        http_client,
    });

    let app = routes::build_router(state, &cors_origins);
    let addr = format!("{}:{}", config.listen_addr, config.listen_port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind web server");

    info!(addr = %addr, "web dashboard available at http://{}", addr);

    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("web server error: {}", e);
        }
    })
}
