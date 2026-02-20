use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use maxminddb::{geoip2, Reader};
use tracing::{info, warn};

#[derive(Clone, serde::Serialize)]
pub struct GeoInfo {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Thread-safe GeoIP resolver backed by a MaxMind `.mmdb` database.
/// Returns `None` for private/internal IPs or if the database is not loaded.
#[derive(Clone)]
pub struct GeoIpResolver {
    reader: Option<Arc<Reader<Vec<u8>>>>,
}

impl GeoIpResolver {
    /// Try to load a GeoIP database from the given path.
    /// Returns a resolver that silently returns None if the file doesn't exist.
    pub fn new(path: &str) -> Self {
        if path.is_empty() {
            info!("GeoIP disabled (no database path configured)");
            return Self { reader: None };
        }

        if !Path::new(path).exists() {
            warn!(path, "GeoIP database not found, geo-enrichment disabled");
            return Self { reader: None };
        }

        match Reader::open_readfile(path) {
            Ok(reader) => {
                info!(path, "GeoIP database loaded");
                Self {
                    reader: Some(Arc::new(reader)),
                }
            }
            Err(e) => {
                warn!(path, error = %e, "failed to open GeoIP database");
                Self { reader: None }
            }
        }
    }

    pub fn is_available(&self) -> bool {
        self.reader.is_some()
    }

    /// Look up geographic info for an IP address.
    /// Returns None for private IPs or if the database is not loaded.
    pub fn lookup(&self, ip: IpAddr) -> Option<GeoInfo> {
        let reader = self.reader.as_ref()?;

        // Skip private/internal IPs
        if is_private(ip) {
            return None;
        }

        let city: geoip2::City = reader.lookup(ip).ok()?;

        let country_code = city
            .country
            .as_ref()
            .and_then(|c| c.iso_code.map(|s| s.to_string()));
        let country_name = city
            .country
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.get("en").map(|s| s.to_string()));
        let city_name = city
            .city
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.get("en").map(|s| s.to_string()));
        let latitude = city.location.as_ref().and_then(|l| l.latitude);
        let longitude = city.location.as_ref().and_then(|l| l.longitude);

        Some(GeoInfo {
            country_code,
            country_name,
            city: city_name,
            latitude,
            longitude,
        })
    }

    /// Quick country-only lookup (cheaper than full city lookup).
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let reader = self.reader.as_ref()?;
        if is_private(ip) {
            return None;
        }
        let country: geoip2::Country = reader.lookup(ip).ok()?;
        country
            .country
            .and_then(|c| c.iso_code.map(|s| s.to_string()))
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && v4.octets()[1] >= 64 && v4.octets()[1] <= 127 // CGNAT
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}
