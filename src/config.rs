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
        }
    }
}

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
        }
    }

    pub fn db_path(&self) -> PathBuf {
        Path::new(&self.general.data_dir).join(&self.storage.db_filename)
    }
}
