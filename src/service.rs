// Windows service integration for NSM

use std::ffi::OsString;
use std::time::Duration;
use tracing::info;
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

const SERVICE_NAME: &str = "nsm";
const SERVICE_DISPLAY_NAME: &str = "Network Security Monitor";
const SERVICE_DESCRIPTION: &str = "Passive network security monitor with IDS capabilities";

define_windows_service!(ffi_service_main, service_main);

/// Entry point for service mode. Dispatches to the Windows SCM.
/// This function blocks until the service is stopped.
pub fn dispatch() -> Result<(), windows_service::Error> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

/// The service entry point called by the SCM via FFI.
fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        // Logging may not be available if setup failed
        eprintln!("Service error: {}", e);
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    // Change working directory to executable's directory.
    // Services start with CWD = C:\Windows\System32, so relative paths
    // in config.toml (data_dir, rule_files, etc.) would break otherwise.
    let exe_path = std::env::current_exe()?;
    let exe_dir = exe_path
        .parent()
        .ok_or("failed to determine executable directory")?;
    std::env::set_current_dir(exe_dir)?;

    // Set up file-based logging (no console in service mode)
    let log_dir = exe_dir.join("logs");
    std::fs::create_dir_all(&log_dir)?;

    let file_appender = tracing_appender::rolling::daily(&log_dir, "nsm.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    info!("service starting");

    // Create a channel for the stop signal from SCM
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

    // Register service control handler
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

    // Report: start pending
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(15),
        process_id: None,
    })?;

    // Build tokio runtime for the monitor
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    // Report: running
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    info!("service running");

    // Run the monitor (blocks until shutdown)
    let config_path = std::path::PathBuf::from("config.toml");
    rt.block_on(crate::run_monitor(&config_path, None, Some(stop_rx)));

    // Report: stop pending
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    });

    info!("service stopped");

    // Report: stopped
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    Ok(())
}

/// Install the NSM Windows service.
/// Requires Administrator privileges.
pub fn install() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    let exe_path = std::env::current_exe()?;

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path.clone(),
        launch_arguments: vec!["--service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager.create_service(
        &service_info,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    )?;

    service.set_description(SERVICE_DESCRIPTION)?;

    println!("Service '{}' installed successfully.", SERVICE_DISPLAY_NAME);
    println!("  Executable: {}", exe_path.display());
    println!("  Start type: Automatic");
    println!();
    println!("Make sure config.toml and rules/ are next to the executable.");
    println!();
    println!("Commands:");
    println!("  sc start {}     - Start the service", SERVICE_NAME);
    println!("  sc stop {}      - Stop the service", SERVICE_NAME);
    println!("  sc query {}     - Check service status", SERVICE_NAME);
    println!();
    println!("Logs will be written to: {}\\logs\\", exe_path.parent().unwrap().display());

    Ok(())
}

/// Uninstall the NSM Windows service.
/// Requires Administrator privileges.
pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT,
    )?;

    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    )?;

    // Stop the service if it's running
    let status = service.query_status()?;
    if status.current_state != ServiceState::Stopped {
        println!("Stopping service...");
        let _ = service.stop();
        // Wait for it to stop (up to 5 seconds)
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(500));
            if let Ok(s) = service.query_status() {
                if s.current_state == ServiceState::Stopped {
                    break;
                }
            }
        }
    }

    service.delete()?;
    println!("Service '{}' uninstalled successfully.", SERVICE_DISPLAY_NAME);

    Ok(())
}
