use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub detection: DetectionConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub alerting: AlertingConfig,
    #[serde(default)]
    pub webhooks: Vec<WebhookTarget>,
    #[serde(default)]
    pub device_security: DeviceSecurityConfig,
    #[serde(default)]
    pub betty: BettyConfig,
    #[serde(default)]
    pub ai: AiConfig,
}

#[derive(Debug, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub log_file: Option<String>,
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaptureConfig {
    #[serde(default)]
    pub device: String,
    #[serde(default = "default_true")]
    pub promiscuous: bool,
    #[serde(default = "default_snaplen")]
    pub snaplen: i32,
    #[serde(default)]
    pub bpf_filter: String,
    #[serde(default = "default_buffer_size")]
    pub buffer_size: i32,
    /// Enable writing captured packets to pcap files
    #[serde(default)]
    pub pcap_export: bool,
    /// Directory for pcap files (relative to data_dir)
    #[serde(default = "default_pcap_dir")]
    pub pcap_dir: String,
    /// Maximum size of each pcap file in MB before rotating
    #[serde(default = "default_pcap_max_file_size")]
    pub pcap_max_file_size_mb: u32,
    /// Maximum number of pcap files to keep
    #[serde(default = "default_pcap_max_files")]
    pub pcap_max_files: u32,
}

#[derive(Debug, Deserialize)]
pub struct DetectionConfig {
    #[serde(default = "default_true")]
    pub port_scan_enabled: bool,
    #[serde(default = "default_port_scan_threshold")]
    pub port_scan_syn_threshold: u32,
    #[serde(default = "default_port_scan_connect_threshold")]
    pub port_scan_connect_threshold: u32,
    #[serde(default = "default_port_scan_threshold")]
    pub port_scan_udp_threshold: u32,
    #[serde(default = "default_port_scan_time_window")]
    pub port_scan_time_window_secs: u64,
    #[serde(default = "default_port_scan_cooldown")]
    pub port_scan_cooldown_secs: u64,
    #[serde(default = "default_true")]
    pub rule_engine_enabled: bool,
    #[serde(default)]
    pub rule_files: Vec<String>,
    #[serde(default)]
    pub rule_vars: HashMap<String, String>,
    /// Path to MaxMind GeoLite2-City.mmdb file (empty = disabled).
    #[serde(default)]
    pub geoip_database: String,
}

#[derive(Debug, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_ws_packets_per_sec")]
    pub ws_packets_per_sec: u32,
    #[serde(default)]
    pub api_keys: Vec<String>,
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookTarget {
    pub url: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub min_severity: Option<String>,
    #[serde(default)]
    pub format: WebhookFormat,
    #[serde(default = "default_webhook_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_webhook_retries")]
    pub max_retries: u32,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Json,
    Slack,
    Discord,
}

#[derive(Debug, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_db_filename")]
    pub db_filename: String,
    #[serde(default = "default_write_batch_size")]
    pub write_batch_size: usize,
    #[serde(default = "default_write_batch_timeout_ms")]
    pub write_batch_timeout_ms: u64,
    #[serde(default = "default_traffic_retention")]
    pub traffic_stats_retention_days: u32,
    #[serde(default = "default_alerts_retention")]
    pub alerts_retention_days: u32,
    #[serde(default = "default_events_retention")]
    pub events_retention_days: u32,
    #[serde(default = "default_connections_retention")]
    pub connections_retention_days: u32,
}

#[derive(Debug, Deserialize)]
pub struct AlertingConfig {
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    #[serde(default)]
    pub store_packet_data: bool,
    #[serde(default = "default_max_packet_store_size")]
    pub max_packet_store_size: usize,
    /// Seconds to suppress duplicate alerts with the same (source, classtype, IP).
    #[serde(default = "default_dedup_window")]
    pub dedup_window_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct DeviceSecurityConfig {
    #[serde(default = "default_true")]
    pub dns_analysis: bool,
    #[serde(default = "default_true")]
    pub device_profiling: bool,
    #[serde(default = "default_true")]
    pub protocol_analysis: bool,
    #[serde(default)]
    pub local_dns_servers: Vec<String>,
    #[serde(default)]
    pub monitored_devices: Vec<String>,
    #[serde(default = "default_internal_networks")]
    pub internal_networks: Vec<String>,
    /// Minimum seconds between IP-change alerts per device.
    #[serde(default = "default_ip_change_cooldown")]
    pub ip_change_cooldown_secs: u64,
    /// Unique IPs per MAC in 60s before classifying as gateway (suppresses IP-change alerts).
    #[serde(default = "default_gateway_threshold")]
    pub gateway_detection_threshold: usize,
}

impl Default for DeviceSecurityConfig {
    fn default() -> Self {
        Self {
            dns_analysis: true,
            device_profiling: true,
            protocol_analysis: true,
            local_dns_servers: vec![],
            monitored_devices: vec![],
            internal_networks: default_internal_networks(),
            ip_change_cooldown_secs: default_ip_change_cooldown(),
            gateway_detection_threshold: default_gateway_threshold(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BettyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_betty_agent_id")]
    pub agent_id: String,
    #[serde(default)]
    pub secret_hex: String,
}

impl Default for BettyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            agent_id: default_betty_agent_id(),
            secret_hex: String::new(),
        }
    }
}

fn default_betty_agent_id() -> String { "nsm-desktop".into() }

#[derive(Debug, Clone, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_ai_model")]
    pub model: String,
    #[serde(default = "default_ai_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub little_brother_db: String,
    #[serde(default = "default_lb_url")]
    pub little_brother_url: String,
    #[serde(default = "default_lb_context_minutes")]
    pub context_window_minutes: i64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key: String::new(),
            model: default_ai_model(),
            timeout_secs: default_ai_timeout(),
            little_brother_db: String::new(),
            little_brother_url: default_lb_url(),
            context_window_minutes: default_lb_context_minutes(),
        }
    }
}

fn default_ai_model() -> String { "claude-haiku-4-5-20251001".into() }
fn default_ai_timeout() -> u64 { 30 }
fn default_lb_url() -> String { "http://127.0.0.1:5000".into() }
fn default_lb_context_minutes() -> i64 { 3 }

fn default_internal_networks() -> Vec<String> {
    vec![
        "192.168.0.0/16".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
    ]
}

// Default value functions
fn default_log_level() -> String { "info".into() }
fn default_data_dir() -> String { ".".into() }
fn default_true() -> bool { true }
fn default_snaplen() -> i32 { 65535 }
fn default_buffer_size() -> i32 { 10_485_760 }
fn default_port_scan_threshold() -> u32 { 15 }
fn default_port_scan_connect_threshold() -> u32 { 20 }
fn default_port_scan_time_window() -> u64 { 60 }
fn default_port_scan_cooldown() -> u64 { 300 }
fn default_listen_addr() -> String { "127.0.0.1".into() }
fn default_listen_port() -> u16 { 8080 }
fn default_ws_packets_per_sec() -> u32 { 10 }
fn default_db_filename() -> String { "nsm.db".into() }
fn default_write_batch_size() -> usize { 100 }
fn default_write_batch_timeout_ms() -> u64 { 1000 }
fn default_traffic_retention() -> u32 { 30 }
fn default_alerts_retention() -> u32 { 90 }
fn default_events_retention() -> u32 { 30 }
fn default_connections_retention() -> u32 { 7 }
fn default_min_severity() -> String { "low".into() }
fn default_max_packet_store_size() -> usize { 1500 }
fn default_webhook_timeout() -> u64 { 10 }
fn default_webhook_retries() -> u32 { 2 }
fn default_dedup_window() -> u64 { 300 }
fn default_ip_change_cooldown() -> u64 { 600 }
fn default_gateway_threshold() -> usize { 10 }
fn default_pcap_dir() -> String { "captures".into() }
fn default_pcap_max_file_size() -> u32 { 100 }
fn default_pcap_max_files() -> u32 { 10 }

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            log_file: None,
            data_dir: default_data_dir(),
        }
    }
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            device: String::new(),
            promiscuous: true,
            snaplen: default_snaplen(),
            bpf_filter: String::new(),
            buffer_size: default_buffer_size(),
            pcap_export: false,
            pcap_dir: default_pcap_dir(),
            pcap_max_file_size_mb: default_pcap_max_file_size(),
            pcap_max_files: default_pcap_max_files(),
        }
    }
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            port_scan_enabled: true,
            port_scan_syn_threshold: default_port_scan_threshold(),
            port_scan_connect_threshold: default_port_scan_connect_threshold(),
            port_scan_udp_threshold: default_port_scan_threshold(),
            port_scan_time_window_secs: default_port_scan_time_window(),
            port_scan_cooldown_secs: default_port_scan_cooldown(),
            rule_engine_enabled: true,
            rule_files: vec!["rules/*.rules".into()],
            rule_vars: HashMap::new(),
            geoip_database: String::new(),
        }
    }
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_listen_addr(),
            listen_port: default_listen_port(),
            ws_packets_per_sec: default_ws_packets_per_sec(),
            api_keys: vec![],
            cors_allowed_origins: vec![],
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_filename: default_db_filename(),
            write_batch_size: default_write_batch_size(),
            write_batch_timeout_ms: default_write_batch_timeout_ms(),
            traffic_stats_retention_days: default_traffic_retention(),
            alerts_retention_days: default_alerts_retention(),
            events_retention_days: default_events_retention(),
            connections_retention_days: default_connections_retention(),
        }
    }
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            min_severity: default_min_severity(),
            store_packet_data: false,
            max_packet_store_size: default_max_packet_store_size(),
            dedup_window_secs: default_dedup_window(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&contents)?;
        Ok(config)
    }

    pub fn default_config() -> Self {
        Config {
            general: GeneralConfig::default(),
            capture: CaptureConfig::default(),
            detection: DetectionConfig::default(),
            web: WebConfig::default(),
            storage: StorageConfig::default(),
            alerting: AlertingConfig::default(),
            webhooks: vec![],
            device_security: DeviceSecurityConfig::default(),
            betty: BettyConfig::default(),
            ai: AiConfig::default(),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        Path::new(&self.general.data_dir).join(&self.storage.db_filename)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let cfg = Config::default_config();
        assert_eq!(cfg.general.log_level, "info");
        assert_eq!(cfg.web.listen_port, 8080);
        assert!(cfg.capture.promiscuous);
        assert_eq!(cfg.capture.snaplen, 65535);
        assert!(cfg.detection.port_scan_enabled);
        assert!(cfg.detection.rule_engine_enabled);
        assert_eq!(cfg.storage.alerts_retention_days, 90);
        assert!(cfg.webhooks.is_empty());
    }

    #[test]
    fn test_parse_minimal_toml() {
        let toml_str = r#"
[general]
log_level = "debug"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.general.log_level, "debug");
        // All other sections should use defaults
        assert_eq!(cfg.web.listen_port, 8080);
        assert!(cfg.capture.promiscuous);
    }

    #[test]
    fn test_parse_capture_config() {
        let toml_str = r#"
[capture]
device = "eth0"
promiscuous = false
snaplen = 1500
bpf_filter = "tcp port 80"
pcap_export = true
pcap_dir = "/tmp/pcaps"
pcap_max_file_size_mb = 50
pcap_max_files = 5
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.capture.device, "eth0");
        assert!(!cfg.capture.promiscuous);
        assert_eq!(cfg.capture.snaplen, 1500);
        assert_eq!(cfg.capture.bpf_filter, "tcp port 80");
        assert!(cfg.capture.pcap_export);
        assert_eq!(cfg.capture.pcap_dir, "/tmp/pcaps");
        assert_eq!(cfg.capture.pcap_max_file_size_mb, 50);
        assert_eq!(cfg.capture.pcap_max_files, 5);
    }

    #[test]
    fn test_parse_detection_config() {
        let toml_str = r#"
[detection]
port_scan_syn_threshold = 25
rule_engine_enabled = false
geoip_database = "/data/GeoLite2-City.mmdb"
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.detection.port_scan_syn_threshold, 25);
        assert!(!cfg.detection.rule_engine_enabled);
        assert_eq!(cfg.detection.geoip_database, "/data/GeoLite2-City.mmdb");
    }

    #[test]
    fn test_parse_webhooks() {
        let toml_str = r#"
[[webhooks]]
name = "slack"
url = "https://hooks.slack.com/test"
min_severity = "high"
format = "slack"
timeout_secs = 5
max_retries = 3
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.webhooks.len(), 1);
        assert_eq!(cfg.webhooks[0].name, "slack");
        assert_eq!(cfg.webhooks[0].timeout_secs, 5);
        assert_eq!(cfg.webhooks[0].max_retries, 3);
    }

    #[test]
    fn test_parse_web_api_keys() {
        let toml_str = r#"
[web]
api_keys = ["key1", "key2"]
cors_allowed_origins = ["http://localhost:3000"]
"#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.web.api_keys.len(), 2);
        assert_eq!(cfg.web.cors_allowed_origins.len(), 1);
    }

    #[test]
    fn test_db_path_construction() {
        let cfg = Config::default_config();
        assert_eq!(cfg.db_path(), PathBuf::from("./nsm.db"));
    }

    #[test]
    fn test_device_security_defaults() {
        let cfg = Config::default_config();
        assert!(cfg.device_security.dns_analysis);
        assert!(cfg.device_security.device_profiling);
        assert_eq!(cfg.device_security.internal_networks.len(), 3);
        assert_eq!(cfg.device_security.ip_change_cooldown_secs, 600);
        assert_eq!(cfg.device_security.gateway_detection_threshold, 10);
    }
}
