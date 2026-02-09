use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use chrono::Utc;
use tokio::sync::broadcast;
use tracing::debug;

use super::AppState;
use crate::storage::queries;

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: Arc<AppState>) {
    debug!("WebSocket client connected");

    let mut alert_rx = state.alert_tx.subscribe();
    let mut packet_rx = state.packet_tx.subscribe();

    let interval_ms = 1000 / state.ws_packets_per_sec.max(1) as u64;
    let mut packet_ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    let mut stats_ticker = tokio::time::interval(Duration::from_secs(5));
    let mut latest_packet = None;

    // Consume initial ticks
    packet_ticker.tick().await;
    stats_ticker.tick().await;

    loop {
        tokio::select! {
            result = packet_rx.recv() => {
                match result {
                    Ok(pkt) => {
                        latest_packet = Some(pkt);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            _ = packet_ticker.tick() => {
                if let Some(pkt) = latest_packet.take() {
                    let json = serde_json::json!({"type": "packet", "data": pkt}).to_string();
                    if socket.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
            }
            result = alert_rx.recv() => {
                match result {
                    Ok(alert) => {
                        let json = serde_json::json!({"type": "alert", "data": alert}).to_string();
                        if socket.send(Message::Text(json.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            _ = stats_ticker.tick() => {
                let json = build_stats_snapshot(&state);
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
        }
    }

    debug!("WebSocket client disconnected");
}

fn build_stats_snapshot(state: &AppState) -> String {
    let uptime = (Utc::now() - state.start_time).num_seconds();
    let (total_alerts, unacked_alerts) = match state.db.lock() {
        Ok(db) => {
            let total = queries::get_alert_count(&db).unwrap_or(0);
            let unacked = queries::get_unacknowledged_alert_count(&db).unwrap_or(0);
            (total, unacked)
        }
        Err(_) => (0, 0),
    };

    serde_json::json!({
        "type": "stats",
        "data": {
            "uptime_seconds": uptime,
            "total_alerts": total_alerts,
            "unacknowledged_alerts": unacked_alerts,
            "rules_loaded": state.rule_count,
        }
    })
    .to_string()
}
