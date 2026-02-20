use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use tracing::{info, warn};

const PCAP_MAGIC: u32 = 0xa1b2c3d4;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const LINKTYPE_ETHERNET: u32 = 1;
const GLOBAL_HEADER_SIZE: u64 = 24;
const PACKET_HEADER_SIZE: u64 = 16;

/// Writes raw packets to rotating pcap files.
pub struct PcapWriter {
    dir: PathBuf,
    max_file_bytes: u64,
    max_files: u32,
    current_file: Option<BufWriter<File>>,
    current_bytes: u64,
    snaplen: u32,
}

impl PcapWriter {
    pub fn new(dir: &str, max_file_size_mb: u32, max_files: u32, snaplen: i32) -> Self {
        let dir = PathBuf::from(dir);
        if !dir.exists() {
            if let Err(e) = fs::create_dir_all(&dir) {
                warn!(path = %dir.display(), error = %e, "failed to create pcap directory");
            }
        }

        Self {
            dir,
            max_file_bytes: max_file_size_mb as u64 * 1024 * 1024,
            max_files,
            current_file: None,
            current_bytes: 0,
            snaplen: snaplen as u32,
        }
    }

    /// Write a raw packet to the current pcap file, rotating if needed.
    pub fn write_packet(&mut self, data: &[u8]) {
        // Rotate if file is too large
        if self.current_bytes >= self.max_file_bytes {
            self.rotate();
        }

        // Open a new file if none is open
        if self.current_file.is_none() {
            self.open_new_file();
        }

        if let Some(ref mut writer) = self.current_file {
            let now = Utc::now();
            let ts_sec = now.timestamp() as u32;
            let ts_usec = now.timestamp_subsec_micros();
            let caplen = data.len() as u32;

            // Write pcap packet header (16 bytes)
            let _ = writer.write_all(&ts_sec.to_le_bytes());
            let _ = writer.write_all(&ts_usec.to_le_bytes());
            let _ = writer.write_all(&caplen.to_le_bytes());
            let _ = writer.write_all(&caplen.to_le_bytes());
            // Write packet data
            let _ = writer.write_all(data);

            self.current_bytes += PACKET_HEADER_SIZE + data.len() as u64;
        }
    }

    /// Flush the current file and start a new one.
    pub fn rotate(&mut self) {
        if let Some(ref mut writer) = self.current_file {
            let _ = writer.flush();
        }
        self.current_file = None;
        self.current_bytes = 0;
        self.prune_old_files();
    }

    /// Flush without closing.
    pub fn flush(&mut self) {
        if let Some(ref mut writer) = self.current_file {
            let _ = writer.flush();
        }
    }

    fn open_new_file(&mut self) {
        let now = Utc::now();
        let filename = format!("nsm_{}.pcap", now.format("%Y%m%d_%H%M%S"));
        let path = self.dir.join(&filename);

        match File::create(&path) {
            Ok(file) => {
                let mut writer = BufWriter::new(file);
                // Write pcap global header (24 bytes)
                let _ = writer.write_all(&PCAP_MAGIC.to_le_bytes());
                let _ = writer.write_all(&PCAP_VERSION_MAJOR.to_le_bytes());
                let _ = writer.write_all(&PCAP_VERSION_MINOR.to_le_bytes());
                let _ = writer.write_all(&0i32.to_le_bytes()); // thiszone
                let _ = writer.write_all(&0u32.to_le_bytes()); // sigfigs
                let _ = writer.write_all(&self.snaplen.to_le_bytes());
                let _ = writer.write_all(&LINKTYPE_ETHERNET.to_le_bytes());

                info!(path = %path.display(), "opened new pcap file");
                self.current_file = Some(writer);
                self.current_bytes = GLOBAL_HEADER_SIZE;
            }
            Err(e) => {
                warn!(path = %path.display(), error = %e, "failed to create pcap file");
            }
        }
    }

    fn prune_old_files(&self) {
        let mut files = list_pcap_files(&self.dir);
        // Sort by modification time (oldest first)
        files.sort_by_key(|f| {
            f.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
        });

        // Remove oldest files if over the max
        while files.len() >= self.max_files as usize {
            if let Some(old) = files.first() {
                info!(path = %old.display(), "pruning old pcap file");
                let _ = fs::remove_file(old);
                files.remove(0);
            } else {
                break;
            }
        }
    }
}

fn list_pcap_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map_or(false, |ext| ext == "pcap")
        })
        .map(|e| e.path())
        .collect()
}
