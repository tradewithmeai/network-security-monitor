use crate::autostart;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};

#[derive(Clone)]
struct StatusCache {
    uptime_secs: u64,
    alerts_unacked: u64,
    alerts_total: u64,
    device: String,
}

fn autostart_label() -> String {
    if autostart::is_autostart_enabled() {
        "Start with Windows [ON]".to_string()
    } else {
        "Start with Windows [OFF]".to_string()
    }
}

/// Run the NSM tray icon on the current thread. Blocks until the user clicks Quit.
/// `nsm_url` is the base URL of the NSM dashboard (e.g. "http://127.0.0.1:8080").
pub fn run(nsm_url: String) {
    let cache: Arc<Mutex<Option<StatusCache>>> = Arc::new(Mutex::new(None));
    let cache_writer = cache.clone();

    // Background thread: poll NSM status every 5s
    let poll_url = format!("{}/api/v1/status", nsm_url.trim_end_matches('/'));
    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("failed to build HTTP client");

        loop {
            let result = client
                .get(&poll_url)
                .send()
                .ok()
                .and_then(|r| r.json::<serde_json::Value>().ok());

            let new_cache = result.and_then(|j| {
                Some(StatusCache {
                    uptime_secs: j["uptime_seconds"].as_u64().unwrap_or(0),
                    alerts_unacked: j["unacknowledged_alerts"].as_u64().unwrap_or(0),
                    alerts_total: j["total_alerts"].as_u64().unwrap_or(0),
                    device: j["capture_device"].as_str().unwrap_or("unknown").to_string(),
                })
            });

            if let Ok(mut lock) = cache_writer.lock() {
                *lock = new_cache;
            }

            std::thread::sleep(Duration::from_secs(5));
        }
    });

    // Build menu
    let title_item = MenuItem::new("Network Security Monitor", false, None);
    let capture_item = MenuItem::new("Capture: checking...", false, None);
    let alerts_item = MenuItem::new("Alerts: checking...", false, None);
    let uptime_item = MenuItem::new("Uptime: --", false, None);
    let dashboard_item = MenuItem::new("Open Dashboard", true, None);
    let autostart_item = MenuItem::new(&autostart_label(), true, None);
    let quit_item = MenuItem::new("Quit", true, None);

    let menu = Menu::new();
    let _ = menu.append(&title_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&capture_item);
    let _ = menu.append(&alerts_item);
    let _ = menu.append(&uptime_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&dashboard_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&autostart_item);
    let _ = menu.append(&quit_item);

    let icon = create_icon();

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_icon(icon)
        .with_tooltip("NSM - connecting...")
        .build()
        .expect("failed to create system tray icon");

    let quit_id = quit_item.id().clone();
    let dashboard_id = dashboard_item.id().clone();
    let autostart_id = autostart_item.id().clone();
    let menu_rx = MenuEvent::receiver();
    let mut last_update = Instant::now() - Duration::from_secs(10);
    let dashboard_url = nsm_url.clone();

    loop {
        pump_win_messages();

        match menu_rx.try_recv() {
            Ok(event) => {
                if event.id == quit_id {
                    break;
                } else if event.id == dashboard_id {
                    let _ = open::that(&dashboard_url);
                } else if event.id == autostart_id {
                    if autostart::is_autostart_enabled() {
                        let _ = autostart::remove_autostart();
                    } else {
                        let _ = autostart::install_autostart();
                    }
                    let _ = autostart_item.set_text(&autostart_label());
                }
            }
            Err(_) => {}
        }

        std::thread::sleep(Duration::from_millis(50));

        if last_update.elapsed() >= Duration::from_secs(5) {
            last_update = Instant::now();

            let status = cache.lock().ok().and_then(|l| l.clone());
            match status {
                Some(s) => {
                    let _ = capture_item.set_text(&format!("Capture: {}", s.device));
                    let _ = alerts_item.set_text(&format!(
                        "Alerts: {} unacked / {} total",
                        s.alerts_unacked, s.alerts_total
                    ));
                    let _ = uptime_item.set_text(&format!("Uptime: {}", format_uptime(s.uptime_secs)));
                    let tooltip = format!(
                        "NSM — {}\nAlerts: {} unacked / {} total\nUptime: {}",
                        s.device,
                        s.alerts_unacked,
                        s.alerts_total,
                        format_uptime(s.uptime_secs)
                    );
                    let _ = tray.set_tooltip(Some(&tooltip));
                }
                None => {
                    let _ = capture_item.set_text("Capture: --");
                    let _ = alerts_item.set_text("Alerts: --");
                    let _ = uptime_item.set_text("Uptime: --");
                    let _ = tray.set_tooltip(Some("NSM: unreachable"));
                }
            }
        }
    }
}

/// Create a 32x32 shield-style icon for NSM.
fn create_icon() -> Icon {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    let bg: [u8; 4] = [15, 20, 30, 255];          // dark navy
    let shield: [u8; 4] = [0, 120, 215, 255];      // Windows blue
    let accent: [u8; 4] = [0, 200, 160, 255];      // teal accent

    // Background fill
    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            rgba[idx..idx + 4].copy_from_slice(&bg);
        }
    }

    // Shield outline: roughly centered 20x24 shield shape
    let cx = 16u32;
    let top = 4u32;
    let bot = 27u32;
    let half_w = 10u32;

    for y in top..=bot {
        let progress = (y - top) as f32 / (bot - top) as f32;
        // Width tapers from full at top to point at bottom
        let w = if progress < 0.7 {
            half_w
        } else {
            let taper = 1.0 - (progress - 0.7) / 0.3;
            (half_w as f32 * taper).round() as u32
        };

        let x0 = cx.saturating_sub(w);
        let x1 = (cx + w).min(size - 1);

        for x in x0..=x1 {
            let is_border = x == x0 || x == x1 || y == top;
            let color = if is_border { &shield } else { &bg };
            let idx = ((y * size + x) * 4) as usize;
            rgba[idx..idx + 4].copy_from_slice(color);
        }
    }

    // Accent tick mark inside shield (checkmark / signal bars)
    // Draw three vertical bars of increasing height (signal strength look)
    let bar_positions = [(cx - 4, 3u32), (cx, 5u32), (cx + 4, 7u32)];
    for (bx, height) in bar_positions {
        let by_start = 19u32;
        for by in by_start..by_start + height {
            if by < size {
                let idx = ((by * size + bx) * 4) as usize;
                rgba[idx..idx + 4].copy_from_slice(&accent);
                // 2px wide bars
                if bx + 1 < size {
                    let idx2 = ((by * size + bx + 1) * 4) as usize;
                    rgba[idx2..idx2 + 4].copy_from_slice(&accent);
                }
            }
        }
    }

    Icon::from_rgba(rgba, size, size).expect("failed to create icon")
}

fn pump_win_messages() {
    #[repr(C)]
    struct MSG {
        hwnd: *mut std::ffi::c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    extern "system" {
        fn PeekMessageW(msg: *mut MSG, hwnd: *mut std::ffi::c_void, min: u32, max: u32, remove: u32) -> i32;
        fn TranslateMessage(msg: *const MSG) -> i32;
        fn DispatchMessageW(msg: *const MSG) -> isize;
    }

    unsafe {
        let mut msg = std::mem::zeroed::<MSG>();
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 0x0001) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn format_uptime(secs: u64) -> String {
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    if hours >= 24 {
        format!("{}d {}h", hours / 24, hours % 24)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m", mins)
    }
}
