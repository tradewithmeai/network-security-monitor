pub mod schema;
pub mod models;
pub mod queries;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use rusqlite::Connection;
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::alert::types::Alert;
use crate::capture::packet::ParsedPacket;
use crate::config::StorageConfig;
use crate::detection::connection_tracker::ConnectionRecord;
use models::{StatsAccumulator, TrafficStats, AppEvent, DnsQueryRecord, DeviceRecord, ProtocolEventRecord};

/// Messages sent to the storage writer task.
pub enum StorageEvent {
    WriteAlert(Alert),
    WriteTrafficStats(TrafficStats),
    WriteEvent(AppEvent),
    WriteDnsQuery(DnsQueryRecord),
    UpsertDevice(DeviceRecord),
    WriteProtocolEvent(ProtocolEventRecord),
    UpsertConnection(ConnectionRecord),
}

/// Shared database handle for read access (used by web API).
pub type DbHandle = Arc<Mutex<Connection>>;

/// Open or create the SQLite database at the given path.
pub fn open_database(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open(path)?;
    schema::initialize(&conn)?;
    Ok(conn)
}

/// Spawn the storage writer task. It receives StorageEvents via mpsc and
/// batches writes into transactions.
pub fn spawn_writer_task(
    db: DbHandle,
    mut rx: mpsc::Receiver<StorageEvent>,
    config: &StorageConfig,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let batch_size = config.write_batch_size;
    let batch_timeout = Duration::from_millis(config.write_batch_timeout_ms);

    tokio::spawn(async move {
        let mut batch: Vec<StorageEvent> = Vec::with_capacity(batch_size);

        loop {
            // Collect events up to batch_size or timeout
            let deadline = tokio::time::sleep(batch_timeout);
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    event = rx.recv() => {
                        match event {
                            Some(e) => {
                                batch.push(e);
                                if batch.len() >= batch_size {
                                    break;
                                }
                            }
                            None => {
                                // Channel closed, flush remaining and exit
                                flush_batch(&db, &mut batch);
                                info!("storage writer shutting down");
                                return;
                            }
                        }
                    }
                    _ = &mut deadline => {
                        break;
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            flush_batch(&db, &mut batch);
                            info!("storage writer shutting down");
                            return;
                        }
                    }
                }
            }

            if !batch.is_empty() {
                flush_batch(&db, &mut batch);
            }
        }
    })
}

fn flush_batch(db: &DbHandle, batch: &mut Vec<StorageEvent>) {
    if batch.is_empty() {
        return;
    }

    let count = batch.len();
    let conn = match db.lock() {
        Ok(c) => c,
        Err(e) => {
            error!("failed to lock database: {}", e);
            batch.clear();
            return;
        }
    };

    if let Err(e) = conn.execute_batch("BEGIN") {
        error!("failed to begin transaction: {}", e);
        batch.clear();
        return;
    }

    let mut errors = 0;
    for event in batch.drain(..) {
        let result = match event {
            StorageEvent::WriteAlert(alert) => queries::insert_alert(&conn, &alert),
            StorageEvent::WriteTrafficStats(stats) => queries::insert_traffic_stats(&conn, &stats),
            StorageEvent::WriteEvent(event) => queries::insert_event(&conn, &event),
            StorageEvent::WriteDnsQuery(record) => queries::insert_dns_query(&conn, &record),
            StorageEvent::UpsertDevice(record) => queries::upsert_device(&conn, &record),
            StorageEvent::WriteProtocolEvent(record) => queries::insert_protocol_event(&conn, &record),
            StorageEvent::UpsertConnection(record) => queries::upsert_connection(&conn, &record),
        };
        if let Err(e) = result {
            errors += 1;
            if errors <= 3 {
                warn!("storage write error: {}", e);
            }
        }
    }

    if let Err(e) = conn.execute_batch("COMMIT") {
        error!("failed to commit transaction: {}", e);
    } else {
        debug!(count, errors, "flushed storage batch");
    }
}

/// Spawn the stats aggregation task. It subscribes to the packet broadcast
/// and accumulates traffic statistics over 60-second intervals, then sends
/// the finalized stats to the storage writer.
pub fn spawn_stats_task(
    mut packet_rx: broadcast::Receiver<ParsedPacket>,
    storage_tx: mpsc::Sender<StorageEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    const INTERVAL_SECS: u32 = 60;

    tokio::spawn(async move {
        let mut accumulator = StatsAccumulator::new(Utc::now());
        let mut interval = tokio::time::interval(Duration::from_secs(INTERVAL_SECS as u64));
        interval.tick().await; // consume the first immediate tick

        loop {
            tokio::select! {
                result = packet_rx.recv() => {
                    match result {
                        Ok(pkt) => {
                            accumulator.record_packet(&pkt);
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            debug!(missed = n, "stats aggregator lagged");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            // Flush final interval
                            let stats = accumulator.finalize(INTERVAL_SECS);
                            if stats.total_packets > 0 {
                                let _ = storage_tx.send(StorageEvent::WriteTrafficStats(stats)).await;
                            }
                            info!("stats aggregator shutting down");
                            return;
                        }
                    }
                }
                _ = interval.tick() => {
                    let stats = accumulator.finalize(INTERVAL_SECS);
                    if stats.total_packets > 0 {
                        if let Err(e) = storage_tx.send(StorageEvent::WriteTrafficStats(stats)).await {
                            warn!("failed to send stats to storage: {}", e);
                        }
                    }
                    accumulator = StatsAccumulator::new(Utc::now());
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        let stats = accumulator.finalize(INTERVAL_SECS);
                        if stats.total_packets > 0 {
                            let _ = storage_tx.send(StorageEvent::WriteTrafficStats(stats)).await;
                        }
                        info!("stats aggregator shutting down");
                        return;
                    }
                }
            }
        }
    })
}

/// Spawn the data retention pruning task. Runs once per hour and deletes
/// old records based on configured retention periods.
pub fn spawn_prune_task(
    db: DbHandle,
    config: &StorageConfig,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let traffic_days = config.traffic_stats_retention_days;
    let alerts_days = config.alerts_retention_days;
    let events_days = config.events_retention_days;
    let connections_days = config.connections_retention_days;

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.tick().await; // skip first immediate tick

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let conn = match db.lock() {
                        Ok(c) => c,
                        Err(e) => {
                            error!("failed to lock database for pruning: {}", e);
                            continue;
                        }
                    };
                    match queries::prune_old_data(&conn, traffic_days, alerts_days, events_days, connections_days) {
                        Ok(result) => {
                            let total = result.traffic_stats + result.alerts + result.events + result.connections;
                            if total > 0 {
                                info!(
                                    traffic = result.traffic_stats,
                                    alerts = result.alerts,
                                    events = result.events,
                                    connections = result.connections,
                                    "pruned old data"
                                );
                            }
                        }
                        Err(e) => {
                            warn!("data pruning failed: {}", e);
                        }
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    })
}
