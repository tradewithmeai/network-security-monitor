pub mod ai;
pub mod alert;
pub mod betty;
pub mod capture;
pub mod config;
pub mod detection;
pub mod storage;
pub mod web;

#[cfg(windows)]
pub mod autostart;
#[cfg(windows)]
pub mod tray;
