use pcap::Device;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum DeviceError {
    #[cfg(windows)]
    #[error("no capture devices found - is Npcap installed?")]
    NoDevices,
    #[cfg(not(windows))]
    #[error("no capture devices found - is libpcap installed? (apt install libpcap-dev)")]
    NoDevices,
    #[error("device not found: {0}")]
    NotFound(String),
    #[error("pcap error: {0}")]
    Pcap(#[from] pcap::Error),
}

/// List all available capture devices with their descriptions.
pub fn list_devices() -> Result<Vec<Device>, DeviceError> {
    let devices = Device::list().map_err(DeviceError::Pcap)?;
    if devices.is_empty() {
        return Err(DeviceError::NoDevices);
    }
    Ok(devices)
}

/// Find a device by name or partial description match.
/// If `name` is empty, returns the default device.
pub fn find_device(name: &str) -> Result<Device, DeviceError> {
    if name.is_empty() {
        return Device::lookup()
            .map_err(DeviceError::Pcap)?
            .ok_or(DeviceError::NoDevices);
    }

    let devices = list_devices()?;

    // Try exact name match first
    if let Some(dev) = devices.iter().find(|d| d.name == name) {
        return Ok(dev.clone());
    }

    // Try partial match on name or description
    let lower = name.to_lowercase();
    if let Some(dev) = devices.iter().find(|d| {
        d.name.to_lowercase().contains(&lower)
            || d.desc
                .as_ref()
                .is_some_and(|desc| desc.to_lowercase().contains(&lower))
    }) {
        return Ok(dev.clone());
    }

    Err(DeviceError::NotFound(name.to_string()))
}

/// Print a formatted list of devices to stdout.
pub fn print_devices() -> Result<(), DeviceError> {
    let devices = list_devices()?;
    println!("Available capture devices:\n");
    for (i, dev) in devices.iter().enumerate() {
        let desc = dev
            .desc
            .as_deref()
            .unwrap_or("(no description)");
        let addrs: Vec<String> = dev.addresses.iter().map(|a| format!("{}", a.addr)).collect();
        let addr_str = if addrs.is_empty() {
            "(no addresses)".to_string()
        } else {
            addrs.join(", ")
        };
        println!("  [{}] {}", i, dev.name);
        println!("      Description: {}", desc);
        println!("      Addresses:   {}", addr_str);
        println!();
    }
    Ok(())
}
