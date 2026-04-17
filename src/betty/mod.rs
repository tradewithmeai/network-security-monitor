use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::BettyConfig;
use crate::storage::{queries, DbHandle};

type HmacSha256 = Hmac<Sha256>;

struct BettyAgent {
    config: BettyConfig,
    client: reqwest::Client,
    secret: Vec<u8>,
    seq_file: PathBuf,
    seq: AtomicI64,
}

impl BettyAgent {
    fn new(config: BettyConfig, data_dir: &str) -> Self {
        let secret = hex::decode(&config.secret_hex).unwrap_or_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("betty http client");
        let seq_file = PathBuf::from(data_dir).join("betty_seq.json");
        let initial_seq = Self::load_seq(&seq_file);
        Self {
            config,
            client,
            secret,
            seq_file,
            seq: AtomicI64::new(initial_seq),
        }
    }

    fn load_seq(path: &PathBuf) -> i64 {
        if let Ok(data) = std::fs::read_to_string(path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(n) = v["seq"].as_i64() {
                    return n;
                }
            }
        }
        Utc::now().timestamp()
    }

    fn next_sequence(&self) -> i64 {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = std::fs::write(
            &self.seq_file,
            serde_json::json!({"seq": seq}).to_string(),
        );
        seq
    }

    fn ts_utc() -> String {
        Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }

    fn sign(&self, payload: serde_json::Value) -> serde_json::Value {
        let canonical = if let Some(obj) = payload.as_object() {
            let sorted: BTreeMap<_, _> = obj
                .iter()
                .filter(|(k, _)| k.as_str() != "signature")
                .collect();
            serde_json::to_string(&sorted).unwrap_or_default()
        } else {
            serde_json::to_string(&payload).unwrap_or_default()
        };

        let mut mac = HmacSha256::new_from_slice(&self.secret)
            .expect("HMAC accepts any key length");
        mac.update(canonical.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let mut out = payload;
        out["signature"] = serde_json::Value::String(sig);
        out
    }

    async fn post(&self, path: &str, payload: serde_json::Value) -> bool {
        let url = format!("{}{}", self.config.url, path);
        let body = match serde_json::to_string(&payload) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "betty: failed to serialize payload");
                return false;
            }
        };
        match self
            .client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
        {
            Ok(resp) if resp.status().as_u16() == 202 => true,
            Ok(resp) => {
                warn!(status = %resp.status(), path, "betty: unexpected response");
                false
            }
            Err(e) => {
                warn!(error = %e, path, "betty: POST failed");
                false
            }
        }
    }

    async fn send_heartbeat(&self) {
        let payload = self.sign(serde_json::json!({
            "event_type": "agent_heartbeat",
            "schema_version": "1.0",
            "agent_id": self.config.agent_id,
            "host_id": hostname(),
            "environment": "production",
            "bridge_version": "1.0.0",
            "ts_utc": Self::ts_utc(),
            "sequence_number": self.next_sequence(),
            "services_summary": {},
            "system_summary": {},
        }));
        self.post("/ingest/heartbeat", payload).await;
    }

    async fn send_service_state(&self, db: &DbHandle, start_time: &chrono::DateTime<Utc>, rule_count: usize) {
        let (total_alerts, unacked, last_ts) = {
            let conn = db.lock().unwrap();
            let total = queries::get_alert_count(&conn).unwrap_or(0);
            let unacked = queries::get_unacknowledged_alert_count(&conn).unwrap_or(0);
            let last_ts = latest_alert_ts(&conn)
                .unwrap_or_else(|| start_time.to_rfc3339());
            (total, unacked, last_ts)
        };

        let uptime = (Utc::now() - *start_time).num_seconds();

        let payload = self.sign(serde_json::json!({
            "event_type": "service_state",
            "schema_version": "1.0",
            "agent_id": self.config.agent_id,
            "service_name": "network-security-monitor",
            "status": "ok",
            "last_data_utc": last_ts,
            "metrics_summary": {
                "uptime_seconds": uptime,
                "total_alerts": total_alerts,
                "unacknowledged_alerts": unacked,
                "rules_loaded": rule_count,
            },
            "ts_utc": Self::ts_utc(),
            "sequence_number": self.next_sequence(),
        }));
        self.post("/ingest/service-state", payload).await;
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn latest_alert_ts(conn: &rusqlite::Connection) -> Option<String> {
    conn.query_row(
        "SELECT timestamp FROM alerts ORDER BY timestamp DESC LIMIT 1",
        [],
        |row| row.get::<_, String>(0),
    )
    .ok()
}

pub fn spawn(
    config: BettyConfig,
    db: DbHandle,
    device_name: String,
    data_dir: String,
    rule_count: usize,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !config.enabled || config.secret_hex.is_empty() {
            info!("betty agent disabled");
            return;
        }

        let agent = BettyAgent::new(config, &data_dir);
        let start_time = Utc::now();

        info!(
            url = %agent.config.url,
            agent_id = %agent.config.agent_id,
            device = %device_name,
            "betty agent started"
        );

        // Send immediately on start
        agent.send_heartbeat().await;
        agent.send_service_state(&db, &start_time, rule_count).await;

        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => {
                    agent.send_heartbeat().await;
                    agent.send_service_state(&db, &start_time, rule_count).await;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        info!("betty agent shutting down");
                        return;
                    }
                }
            }
        }
    })
}
