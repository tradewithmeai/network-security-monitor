use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

mod ai;
mod alert;
mod betty;
mod capture;
mod config;
mod detection;
mod storage;
mod web;

#[cfg(windows)]
mod autostart;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod tray;

#[derive(Parser)]
#[command(name = "nsm", about = "Network Security Monitor")]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Run as a Windows service (internal, used by SCM)
    #[arg(long, hide = true)]
    service: bool,

    /// Install tray companion in Windows Startup folder
    #[arg(long, hide = false)]
    install_autostart: bool,

    /// Remove tray companion from Windows Startup folder
    #[arg(long, hide = false)]
    remove_autostart: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// List available capture devices
    Devices,
    /// Run the monitor (default)
    Run {
        /// Override the capture device
        #[arg(short, long)]
        device: Option<String>,
    },
    /// Install as a Windows service (requires Administrator)
    Install,
    /// Uninstall the Windows service (requires Administrator)
    Uninstall,
    /// Show system tray status companion (no console window)
    Tray {
        /// NSM dashboard URL to poll and open
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
    },
}

fn main() {
    let cli = Cli::parse();

    // Autostart flags: handle early before any other setup
    #[cfg(windows)]
    if cli.install_autostart {
        match autostart::install_autostart() {
            Ok(()) => println!("Tray autostart installed."),
            Err(e) => { eprintln!("Failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    #[cfg(windows)]
    if cli.remove_autostart {
        match autostart::remove_autostart() {
            Ok(()) => println!("Tray autostart removed."),
            Err(e) => { eprintln!("Failed: {}", e); std::process::exit(1); }
        }
        return;
    }

    // Service mode: dispatch to Windows SCM immediately (no console setup)
    #[cfg(windows)]
    if cli.service {
        service::dispatch().unwrap_or_else(|e| {
            eprintln!("Service dispatch failed: {}", e);
            std::process::exit(1);
        });
        return;
    }

    // Tray mode: detach console, run tray on main thread
    #[cfg(windows)]
    if let Some(Commands::Tray { url }) = cli.command {
        unsafe {
            extern "system" { fn FreeConsole() -> i32; }
            FreeConsole();
        }
        tray::run(url);
        return;
    }

    // Console mode: initialize console logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Handle subcommands
    match cli.command {
        Some(Commands::Devices) => {
            if let Err(e) = capture::device::print_devices() {
                error!("failed to list devices: {}", e);
                std::process::exit(1);
            }
        }
        Some(Commands::Install) => {
            #[cfg(windows)]
            {
                if let Err(e) = service::install() {
                    error!("failed to install service: {}", e);
                    eprintln!("Hint: run this command from an Administrator terminal.");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("Service commands are only available on Windows");
                std::process::exit(1);
            }
        }
        Some(Commands::Uninstall) => {
            #[cfg(windows)]
            {
                if let Err(e) = service::uninstall() {
                    error!("failed to uninstall service: {}", e);
                    eprintln!("Hint: run this command from an Administrator terminal.");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("Service commands are only available on Windows");
                std::process::exit(1);
            }
        }
        Some(Commands::Tray { .. }) => {
            // Already handled above for Windows; non-Windows fallthrough
            eprintln!("Tray is only available on Windows");
            std::process::exit(1);
        }
        cmd => {
            // Run the monitor (default or explicit `run` subcommand)
            let device = match cmd {
                Some(Commands::Run { device }) => device,
                _ => None,
            };

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime");

            rt.block_on(run_monitor(&cli.config, device, None));
        }
    }
}

/// Run the network security monitor.
///
/// `service_stop_rx`: If provided, the monitor will shut down when this
/// receiver gets a message (used by the Windows service control handler).
/// If None, Ctrl+C is used for shutdown (console mode).
pub(crate) async fn run_monitor(
    config_path: &PathBuf,
    device_override: Option<String>,
    service_stop_rx: Option<std::sync::mpsc::Receiver<()>>,
) {
    let is_service = service_stop_rx.is_some();

    // Load configuration
    let mut cfg = if config_path.exists() {
        match config::Config::load(config_path) {
            Ok(c) => {
                info!(path = %config_path.display(), "loaded configuration");
                c
            }
            Err(e) => {
                error!(path = %config_path.display(), error = %e, "failed to load config, using defaults");
                config::Config::default_config()
            }
        }
    } else {
        info!("no config file found, using defaults");
        config::Config::default_config()
    };

    // Apply device override from CLI
    if let Some(dev) = device_override {
        cfg.capture.device = dev;
    }

    // Initialize SQLite database
    let db_path = cfg.db_path();
    if let Some(parent) = db_path.parent() {
        if !parent.exists() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                error!(path = %parent.display(), error = %e, "failed to create data directory");
                return;
            }
        }
    }

    let db_conn = match storage::open_database(&db_path) {
        Ok(conn) => conn,
        Err(e) => {
            error!(path = %db_path.display(), error = %e, "failed to open database");
            return;
        }
    };
    let db: storage::DbHandle = Arc::new(Mutex::new(db_conn));
    info!(path = %db_path.display(), "database opened");

    // Create channels
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (packet_tx, _) = broadcast::channel::<capture::packet::ParsedPacket>(10_000);
    let (storage_tx, storage_rx) = mpsc::channel::<storage::StorageEvent>(1_000);

    // Spawn storage writer task
    let writer_handle = storage::spawn_writer_task(
        db.clone(),
        storage_rx,
        &cfg.storage,
        shutdown_rx.clone(),
    );

    // Spawn stats aggregation task
    let stats_handle = storage::spawn_stats_task(
        packet_tx.subscribe(),
        storage_tx.clone(),
        shutdown_rx.clone(),
    );

    // Spawn data retention pruning task
    let prune_handle = storage::spawn_prune_task(
        db.clone(),
        &cfg.storage,
        shutdown_rx.clone(),
    );

    // Create alert broadcast channel
    let (alert_tx, _) = broadcast::channel::<alert::types::Alert>(1_000);

    // Load rule engine (shared between detection and web dashboard)
    let (rule_engine, rule_count, rules_info) = if cfg.detection.rule_engine_enabled {
        let engine =
            detection::rules::load_rule_engine(&cfg.detection.rule_files, &cfg.detection.rule_vars);
        let count = engine.rule_count();
        let info: Vec<serde_json::Value> = engine
            .rules()
            .iter()
            .filter(|r| r.enabled)
            .map(|r| {
                serde_json::json!({
                    "sid": r.sid,
                    "rev": r.rev,
                    "msg": &r.msg,
                    "protocol": format!("{:?}", r.protocol).to_lowercase(),
                    "classtype": &r.classtype,
                    "priority": r.priority,
                    "enabled": r.enabled,
                })
            })
            .collect();
        info!(rules = count, "rule engine initialized");
        (Some(engine), count, info)
    } else {
        (None, 0, vec![])
    };

    // Create rule reload channel (if rule engine enabled)
    let (rule_reload_tx, rule_reload_rx) = if cfg.detection.rule_engine_enabled {
        let (tx, rx) =
            mpsc::channel::<oneshot::Sender<detection::RuleReloadResult>>(1);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    // Clone rule config for hot-reload in detection task
    let rule_files = cfg.detection.rule_files.clone();
    let rule_vars = cfg.detection.rule_vars.clone();

    // Spawn detection engine task
    let detection_handle = detection::spawn_detection_task(
        &cfg.detection,
        &cfg.device_security,
        &cfg.alerting,
        rule_engine,
        packet_tx.subscribe(),
        storage_tx.clone(),
        alert_tx.clone(),
        shutdown_rx.clone(),
        rule_reload_rx,
        rule_files,
        rule_vars,
    );

    // Spawn webhook manager (if any targets configured)
    let webhook_handle = if !cfg.webhooks.is_empty() {
        let manager = web::webhooks::WebhookManager::new(cfg.webhooks.clone());
        Some(manager.spawn(alert_tx.subscribe(), shutdown_rx.clone()))
    } else {
        None
    };

    // Spawn Betty Sentinel agent
    let betty_handle = betty::spawn(
        cfg.betty.clone(),
        db.clone(),
        cfg.capture.device.clone(),
        cfg.general.data_dir.clone(),
        rule_count,
        shutdown_rx.clone(),
    );

    // Initialize GeoIP resolver
    let geoip = detection::geoip::GeoIpResolver::new(&cfg.detection.geoip_database);

    // Start web dashboard
    let web_handle = if cfg.web.enabled {
        Some(
            web::start_server(
                &cfg.web,
                db.clone(),
                packet_tx.clone(),
                alert_tx.clone(),
                rule_count,
                cfg.capture.device.clone(),
                rules_info,
                rule_reload_tx,
                geoip,
                cfg.ai.clone(),
            )
            .await,
        )
    } else {
        None
    };

    // Console printer (only in console mode, throttled after first 100 packets)
    let printer_handle = if !is_service {
        let mut console_rx = packet_tx.subscribe();
        Some(tokio::spawn(async move {
            let mut count: u64 = 0;
            loop {
                match console_rx.recv().await {
                    Ok(pkt) => {
                        count += 1;
                        if count <= 100 || count % 1000 == 0 {
                            println!("[{:>8}] {}", count, pkt);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(missed = n, "console printer lagged");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }))
    } else {
        None
    };

    // Handle shutdown signal
    let shutdown_tx_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        match service_stop_rx {
            Some(rx) => {
                // Service mode: wait for stop signal from SCM
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = rx.recv();
                })
                .await;
            }
            None => {
                // Console mode: wait for Ctrl+C
                tokio::signal::ctrl_c()
                    .await
                    .expect("failed to listen for ctrl+c");
            }
        }
        info!("shutdown signal received");
        let _ = shutdown_tx_signal.send(true);
    });

    // Run the capture loop in a blocking task (pcap is synchronous)
    let capture_config = cfg.capture.clone();
    let packet_tx_capture = packet_tx.clone();
    let shutdown_rx_capture = shutdown_rx.clone();

    info!("starting network security monitor");

    let capture_handle = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            if let Err(e) =
                capture::run_capture_loop(&capture_config, packet_tx_capture, shutdown_rx_capture)
                    .await
            {
                error!("capture error: {}", e);
                // Non-zero exit so SCM failure actions (restart with delay) trigger
                std::process::exit(1);
            }
        });
    });

    // Wait for capture to finish
    let _ = capture_handle.await;

    // Signal shutdown and clean up
    let _ = shutdown_tx.send(true);
    drop(packet_tx);
    drop(storage_tx);

    if let Some(handle) = printer_handle {
        let _ = handle.await;
    }
    let _ = detection_handle.await;
    let _ = stats_handle.await;
    let _ = writer_handle.await;
    let _ = prune_handle.await;
    if let Some(handle) = webhook_handle {
        let _ = handle.await;
    }
    let _ = betty_handle.await;
    if let Some(handle) = web_handle {
        handle.abort();
    }

    info!("network security monitor stopped");
}
