use std::time::Duration;

use tokio::sync::{broadcast, watch};
use tracing::{error, info, warn};

use crate::alert::types::{Alert, Severity};
use crate::config::{WebhookFormat, WebhookTarget};

pub struct WebhookManager {
    targets: Vec<WebhookTarget>,
    client: reqwest::Client,
}

fn severity_from_str(s: &str) -> Severity {
    Severity::from_str_loose(s)
}

impl WebhookManager {
    pub fn new(targets: Vec<WebhookTarget>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("failed to create HTTP client");
        Self { targets, client }
    }

    pub fn spawn(
        self,
        mut alert_rx: broadcast::Receiver<Alert>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            info!(targets = self.targets.len(), "webhook manager started");
            loop {
                tokio::select! {
                    result = alert_rx.recv() => {
                        match result {
                            Ok(alert) => {
                                self.deliver_alert(&alert).await;
                            }
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                warn!(missed = n, "webhook manager lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                info!("webhook manager shutting down (channel closed)");
                                return;
                            }
                        }
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            info!("webhook manager shutting down");
                            return;
                        }
                    }
                }
            }
        })
    }

    async fn deliver_alert(&self, alert: &Alert) {
        for target in &self.targets {
            // Check severity filter
            if let Some(ref min_sev) = target.min_severity {
                let min = severity_from_str(min_sev);
                if alert.severity < min {
                    continue;
                }
            }

            let client = self.client.clone();
            let url = target.url.clone();
            let timeout = Duration::from_secs(target.timeout_secs);
            let max_retries = target.max_retries;
            let payload = format_payload(alert, &target.format);
            let name = target.name.clone();

            tokio::spawn(async move {
                for attempt in 0..=max_retries {
                    match client
                        .post(&url)
                        .timeout(timeout)
                        .header("Content-Type", "application/json")
                        .body(payload.clone())
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            return;
                        }
                        Ok(resp) => {
                            warn!(
                                target = %name,
                                status = %resp.status(),
                                attempt = attempt + 1,
                                "webhook delivery failed"
                            );
                        }
                        Err(e) => {
                            warn!(
                                target = %name,
                                error = %e,
                                attempt = attempt + 1,
                                "webhook delivery error"
                            );
                        }
                    }
                    if attempt < max_retries {
                        tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
                    }
                }
                error!(target = %name, "webhook delivery exhausted retries");
            });
        }
    }
}

fn format_payload(alert: &Alert, format: &WebhookFormat) -> String {
    let src = alert
        .src_ip
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    let dst = alert
        .dst_ip
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    let proto = alert.protocol.as_deref().unwrap_or("unknown");
    let sev_str = alert.severity.to_string().to_uppercase();

    match format {
        WebhookFormat::Json => serde_json::to_string(&serde_json::json!({
            "id": alert.id,
            "timestamp": alert.timestamp.to_rfc3339(),
            "severity": alert.severity.to_string(),
            "source": alert.source.to_string(),
            "msg": alert.msg,
            "src_ip": src,
            "src_port": alert.src_port,
            "dst_ip": dst,
            "dst_port": alert.dst_port,
            "protocol": proto,
            "rule_sid": alert.rule_sid,
        }))
        .unwrap_or_default(),

        WebhookFormat::Slack => {
            let emoji = match alert.severity {
                Severity::Critical => ":rotating_light:",
                Severity::High => ":warning:",
                Severity::Medium => ":large_orange_diamond:",
                _ => ":information_source:",
            };
            let color = match alert.severity {
                Severity::Critical => "#FF0000",
                Severity::High => "#FF6600",
                Severity::Medium => "#FFCC00",
                _ => "#0066FF",
            };
            serde_json::to_string(&serde_json::json!({
                "text": format!("{} *{}* | {}", emoji, sev_str, alert.msg),
                "attachments": [{
                    "color": color,
                    "fields": [
                        {"title": "Source", "value": format!("{}:{}", src, alert.src_port.unwrap_or(0)), "short": true},
                        {"title": "Destination", "value": format!("{}:{}", dst, alert.dst_port.unwrap_or(0)), "short": true},
                        {"title": "Protocol", "value": proto, "short": true},
                        {"title": "Time", "value": alert.timestamp.to_rfc3339(), "short": true},
                    ]
                }]
            }))
            .unwrap_or_default()
        }

        WebhookFormat::Discord => {
            let color = match alert.severity {
                Severity::Critical => 0xFF0000u32,
                Severity::High => 0xFF6600,
                Severity::Medium => 0xFFCC00,
                _ => 0x0066FF,
            };
            serde_json::to_string(&serde_json::json!({
                "embeds": [{
                    "title": format!("[{}] NSM Alert", sev_str),
                    "description": &alert.msg,
                    "color": color,
                    "fields": [
                        {"name": "Source", "value": format!("{}:{}", src, alert.src_port.unwrap_or(0)), "inline": true},
                        {"name": "Destination", "value": format!("{}:{}", dst, alert.dst_port.unwrap_or(0)), "inline": true},
                        {"name": "Protocol", "value": proto, "inline": true},
                    ],
                    "timestamp": alert.timestamp.to_rfc3339(),
                }]
            }))
            .unwrap_or_default()
        }
    }
}
