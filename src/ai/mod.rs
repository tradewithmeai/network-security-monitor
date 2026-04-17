use chrono::Utc;
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::AiConfig;
use crate::storage::{queries, DbHandle};
use crate::storage::queries::{AlertAnalysisRow, AlertRow};

pub async fn analyze(
    alert: &AlertRow,
    db: &DbHandle,
    config: &AiConfig,
    client: &reqwest::Client,
) -> Result<AlertAnalysisRow, String> {
    if !config.enabled {
        return Err("AI analysis is disabled".into());
    }
    if config.api_key.is_empty() {
        return Err("AI API key not configured".into());
    }

    let similar_count = {
        let conn = db.lock().map_err(|e| e.to_string())?;
        queries::get_recent_similar_count(
            &conn,
            alert.src_ip.as_deref().unwrap_or(""),
            alert.rule_sid,
            7,
        )
        .unwrap_or(0)
    };

    let lb_context = gather_lb_context(&alert.timestamp, config, client).await;
    let prompt = build_prompt(alert, &lb_context, similar_count);

    info!(alert_id = %alert.id, lb_context_len = lb_context.len(), similar = similar_count, "calling AI for alert analysis");

    let raw = call_claude(&prompt, config, client).await?;

    let parsed = parse_response(&raw);
    let row = AlertAnalysisRow {
        id: Uuid::new_v4().to_string(),
        alert_id: alert.id.clone(),
        analyzed_at: Utc::now().to_rfc3339(),
        model: config.model.clone(),
        description: parsed.description,
        likely_cause: parsed.likely_cause,
        suggested_action: parsed.suggested_action,
        requires_attention: parsed.requires_attention,
        lb_context: if lb_context.is_empty() { None } else { Some(lb_context) },
        human_reviewed: false,
        human_notes: None,
    };

    {
        let conn = db.lock().map_err(|e| e.to_string())?;
        queries::insert_analysis(&conn, &row).map_err(|e| e.to_string())?;
    }

    Ok(row)
}

async fn gather_lb_context(alert_ts: &str, config: &AiConfig, client: &reqwest::Client) -> String {
    if config.little_brother_url.is_empty() {
        return String::new();
    }

    let base_url = format!(
        "{}/api/v1/context",
        config.little_brother_url.trim_end_matches('/'),
    );

    // Strip sub-seconds and timezone — LB expects plain YYYY-MM-DDTHH:MM:SS
    let ts_clean = alert_ts.get(..19).unwrap_or(alert_ts);

    let resp = match client
        .get(&base_url)
        .query(&[
            ("ts", ts_clean),
            ("window", &config.context_window_minutes.to_string()),
        ])
        .send()
        .await {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "could not reach Little Brother API");
            return String::new();
        }
    };

    if !resp.status().is_success() {
        warn!(status = %resp.status(), "Little Brother API returned error");
        return String::new();
    }

    let json: serde_json::Value = match resp.json().await {
        Ok(j) => j,
        Err(e) => {
            warn!(error = %e, "could not parse Little Brother response");
            return String::new();
        }
    };

    format_lb_context(&json)
}

fn format_lb_context(j: &serde_json::Value) -> String {
    let aw = &j["active_window"];
    let bt = &j["browser_tabs"];

    let aw_source = aw["source"].as_str().unwrap_or("unknown");
    let aw_secs = aw["seconds_ago"].as_i64().unwrap_or(0);

    let processes: Vec<&str> = aw["processes"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    let domains: Vec<&str> = bt["domains"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    let window_title = aw["window_title"].as_str().unwrap_or("");

    if processes.is_empty() && domains.is_empty() && window_title.is_empty() {
        return String::new();
    }

    let app_staleness = if aw_source == "last_known" {
        format!(" [last_known, {}s ago]", aw_secs)
    } else if aw_secs > 0 {
        format!(" ({}s ago)", aw_secs)
    } else {
        String::new()
    };

    let mut parts = Vec::new();
    if !processes.is_empty() {
        parts.push(format!("Active apps: {}{}", processes.join(", "), app_staleness));
    }
    if !domains.is_empty() {
        let bt_secs = bt["seconds_ago"].as_i64().unwrap_or(0);
        let bt_source = bt["source"].as_str().unwrap_or("unknown");
        let tab_staleness = if bt_source == "last_known" {
            format!(" [last_known, {}s ago]", bt_secs)
        } else {
            String::new()
        };
        parts.push(format!("Browser: {}{}", domains.join(", "), tab_staleness));
    }
    if !window_title.is_empty() {
        let title_staleness = if aw_source == "last_known" {
            format!(" [last_known, {}s ago]", aw_secs)
        } else {
            String::new()
        };
        parts.push(format!("Window: \"{}\"{}",  window_title, title_staleness));
    }
    parts.join("\n")
}

fn build_prompt(alert: &AlertRow, lb_context: &str, similar_count: u64) -> String {
    let ctx_section = if lb_context.is_empty() {
        String::new()
    } else {
        format!("\nUser activity at alert time: {}", lb_context)
    };

    let similar_note = if similar_count > 0 {
        format!("\nThis src IP has triggered {} similar alerts in the past 7 days.", similar_count)
    } else {
        String::new()
    };

    format!(
        r#"You are analyzing a network security alert from a developer workstation. The machine runs AI tools (Claude Code, ChatGPT), local monitoring apps, and multiple concurrent dev projects — most alerts are background noise.

Alert details:
- Message: {msg}
- Severity: {severity}
- Source: {source}
- Protocol: {protocol}
- Src: {src_ip}:{src_port}
- Dst: {dst_ip}:{dst_port}
- Rule SID: {rule_sid}
- Classtype: {classtype}
- Priority: {priority}{ctx}{similar}

Respond with a JSON object only (no markdown, no prose outside JSON):
{{
  "description": "Plain-English explanation of what this alert means (1-2 sentences)",
  "likely_cause": "Most probable cause in this context (1 sentence)",
  "suggested_action": "What the user should do, if anything (1 sentence)",
  "requires_attention": true or false
}}"#,
        msg = alert.msg,
        severity = alert.severity,
        source = alert.source,
        protocol = alert.protocol.as_deref().unwrap_or("unknown"),
        src_ip = alert.src_ip.as_deref().unwrap_or("?"),
        src_port = alert.src_port.map(|p| p.to_string()).unwrap_or_default(),
        dst_ip = alert.dst_ip.as_deref().unwrap_or("?"),
        dst_port = alert.dst_port.map(|p| p.to_string()).unwrap_or_default(),
        rule_sid = alert.rule_sid.map(|s| s.to_string()).unwrap_or_default(),
        classtype = alert.rule_classtype.as_deref().unwrap_or("none"),
        priority = alert.rule_priority.map(|p| p.to_string()).unwrap_or_default(),
        ctx = ctx_section,
        similar = similar_note,
    )
}

struct ParsedAnalysis {
    description: String,
    likely_cause: Option<String>,
    suggested_action: Option<String>,
    requires_attention: bool,
}

fn strip_markdown_fence(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("```json").unwrap_or(s);
    let s = s.strip_prefix("```").unwrap_or(s);
    let s = s.strip_suffix("```").unwrap_or(s);
    s.trim()
}

fn parse_response(raw: &str) -> ParsedAnalysis {
    let cleaned = strip_markdown_fence(raw);
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(cleaned) {
        return ParsedAnalysis {
            description: v["description"].as_str().unwrap_or(raw).to_string(),
            likely_cause: v["likely_cause"].as_str().map(str::to_string),
            suggested_action: v["suggested_action"].as_str().map(str::to_string),
            requires_attention: v["requires_attention"].as_bool().unwrap_or(false),
        };
    }
    ParsedAnalysis {
        description: raw.to_string(),
        likely_cause: None,
        suggested_action: None,
        requires_attention: false,
    }
}

async fn call_claude(
    prompt: &str,
    config: &AiConfig,
    client: &reqwest::Client,
) -> Result<String, String> {
    let body = serde_json::json!({
        "model": config.model,
        "max_tokens": 512,
        "system": "You are a network security analyst. Always respond with raw JSON only — no markdown, no code fences, no prose outside the JSON object.",
        "messages": [{"role": "user", "content": prompt}]
    });

    let resp = client
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", &config.api_key)
        .header("anthropic-version", "2023-06-01")
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("API error {}: {}", status, text));
    }

    let json: serde_json::Value = resp.json().await.map_err(|e| format!("parse error: {}", e))?;
    let text = json["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("unexpected response shape: {}", json))?
        .to_string();

    Ok(text.trim().to_string())
}
