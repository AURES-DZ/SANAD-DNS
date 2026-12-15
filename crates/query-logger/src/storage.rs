//! Query Log Storage Backend

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use csv::Writer;
use std::path::Path;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;

use crate::query::{QueryLogEntry, QueryLogParams};
use config_engine::QueryLogConfig;

/// Query Log Storage
pub struct QueryLogStorage {
    config: QueryLogConfig,
    current_file: RwLock<Option<tokio::fs::File>>,
    current_size: RwLock<u64>,
    current_date: RwLock<String>,
}

impl QueryLogStorage {
    pub async fn new(config: QueryLogConfig) -> Result<Self> {
        // Ensure log directory exists
        let path = Path::new(&config.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .await
                .context("Failed to create log directory")?;
        }

        Ok(Self {
            config,
            current_file: RwLock::new(None),
            current_size: RwLock::new(0),
            current_date: RwLock::new(String::new()),
        })
    }

    /// Write a batch of entries
    pub async fn write_batch(&self, entries: &[QueryLogEntry]) -> Result<()> {
        // Check rotation
        self.check_rotation().await?;

        let mut file_guard = self.current_file.write().await;

        // Open file if needed
        if file_guard.is_none() {
            *file_guard = Some(self.open_log_file().await?);
        }

        if let Some(file) = file_guard.as_mut() {
            for entry in entries {
                let line = serde_json::to_string(entry)?;
                file.write_all(line.as_bytes()).await?;
                file.write_all(b"\n").await?;

                let mut size = self.current_size.write().await;
                *size += line.len() as u64 + 1;
            }

            file.flush().await?;
        }

        Ok(())
    }

    /// Open log file for current date
    ///
    /// The rotated name deliberately keeps the `.log` suffix
    /// (`query.2026-12-15.log`): `query()` and `cleanup_old_files()` only
    /// consider `*.log` / `*.json` files, so a name without the suffix wrote
    /// rows that could never be read back and never expired.
    async fn open_log_file(&self) -> Result<tokio::fs::File> {
        let date = Utc::now().format("%Y-%m-%d").to_string();
        let filename = format!("{}.{}.log", self.config.path.trim_end_matches(".log"), date);

        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&filename)
            .await
            .context("Failed to open log file")?;

        let mut date_guard = self.current_date.write().await;
        *date_guard = date;

        Ok(file)
    }

    /// Check if log rotation is needed
    async fn check_rotation(&self) -> Result<()> {
        let now = Utc::now().format("%Y-%m-%d").to_string();
        let date_guard = self.current_date.read().await;

        if *date_guard != now {
            drop(date_guard);
            self.rotate().await?;
        }

        let size_guard = self.current_size.read().await;
        if *size_guard >= self.config.max_size_mb * 1024 * 1024 {
            drop(size_guard);
            self.rotate().await?;
        }

        Ok(())
    }

    /// Rotate log file
    async fn rotate(&self) -> Result<()> {
        // Close current file
        let mut file_guard = self.current_file.write().await;
        if let Some(mut file) = file_guard.take() {
            file.flush().await?;
        }

        // Reset size
        let mut size_guard = self.current_size.write().await;
        *size_guard = 0;

        // Open new file
        *file_guard = Some(self.open_log_file().await?);

        // Clean old files
        self.cleanup_old_files().await?;

        Ok(())
    }

    /// Clean up old log files
    async fn cleanup_old_files(&self) -> Result<()> {
        let path = Path::new(&self.config.path);
        let parent = path.parent().unwrap_or(Path::new("."));
        let prefix = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        let mut entries = fs::read_dir(parent).await?;
        let mut files = Vec::new();

        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&prefix) && name.ends_with(".log") {
                let meta = entry.metadata().await?;
                files.push((name, meta.modified()?, entry.path()));
            }
        }

        // Sort by modification time (newest first)
        files.sort_by_key(|file| std::cmp::Reverse(file.1));

        // Remove old files beyond retention
        if files.len() > self.config.retention_days as usize {
            for (_, _, path) in files.iter().skip(self.config.retention_days as usize) {
                fs::remove_file(path).await.ok();
            }
        }

        Ok(())
    }

    /// Query logs with filters
    pub async fn query(&self, params: QueryLogParams) -> Result<Vec<QueryLogEntry>> {
        // Read log files and filter
        let path = Path::new(&self.config.path);
        let parent = path.parent().unwrap_or(Path::new("."));
        let prefix = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        let mut entries = Vec::new();
        let mut dir_entries = fs::read_dir(parent).await?;

        while let Some(entry) = dir_entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&prefix) && (name.ends_with(".log") || name.ends_with(".json")) {
                let content = fs::read_to_string(entry.path()).await?;
                for line in content.lines() {
                    if let Ok(log_entry) = serde_json::from_str::<QueryLogEntry>(line) {
                        if self.matches_params(&log_entry, &params) {
                            entries.push(log_entry);
                        }
                    }
                }
            }
        }

        // Sort by timestamp (newest first)
        entries.sort_by_key(|a| std::cmp::Reverse(a.timestamp));

        // Apply pagination
        let offset = params.offset.unwrap_or(0);
        let limit = params.limit.unwrap_or(100).min(1000);

        if offset >= entries.len() {
            return Ok(Vec::new());
        }

        let end = (offset + limit).min(entries.len());
        Ok(entries[offset..end].to_vec())
    }

    /// Check if entry matches query parameters
    fn matches_params(&self, entry: &QueryLogEntry, params: &QueryLogParams) -> bool {
        if let Some(client_ip) = &params.client_ip {
            if entry.client_ip != *client_ip {
                return false;
            }
        }

        if let Some(domain) = &params.domain {
            if !entry.domain.contains(domain) {
                return false;
            }
        }

        if let Some(rcode) = params.rcode {
            if entry.rcode != rcode {
                return false;
            }
        }

        if let Some(start) = &params.start_time {
            if let Ok(start_dt) = DateTime::parse_from_rfc3339(start) {
                if entry.timestamp < start_dt.with_timezone(&Utc) {
                    return false;
                }
            }
        }

        if let Some(end) = &params.end_time {
            if let Ok(end_dt) = DateTime::parse_from_rfc3339(end) {
                if entry.timestamp > end_dt.with_timezone(&Utc) {
                    return false;
                }
            }
        }

        true
    }

    /// Export as CSV
    pub async fn export_csv(&self, params: QueryLogParams) -> Result<String> {
        let entries = self.query(params).await?;

        let mut writer = Writer::from_writer(vec![]);
        writer.write_record([
            "timestamp",
            "client_ip",
            "domain",
            "qtype",
            "rcode",
            "latency_ms",
            "from_cache",
            "blocked",
            "protocol",
        ])?;

        for entry in entries {
            writer.write_record([
                &entry.timestamp.to_rfc3339(),
                &entry.client_ip,
                &entry.domain,
                &entry.qtype.to_string(),
                &entry.rcode.to_string(),
                &entry.latency_ms.to_string(),
                &entry.from_cache.to_string(),
                &entry.blocked.to_string(),
                &format!("{:?}", entry.protocol),
            ])?;
        }

        writer.flush()?;
        let data = writer.into_inner()?;
        Ok(String::from_utf8(data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_protocol::DnsProtocol;
    use hickory_proto::rr::RecordType;

    #[test]
    fn test_storage_creation() {
        // Just verify types compile
    }

    /// Regression test: the writer used to name its daily file
    /// `query.<date>` (no `.log`), while `query()` and the retention cleanup
    /// only look at `*.log` / `*.json`. Every written row was therefore
    /// invisible to the app and never rotated away.
    #[tokio::test]
    async fn written_rows_are_readable_back() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sanad-query-log-{}-{}", std::process::id(), unique));
        std::fs::create_dir_all(&dir).unwrap();

        let config = QueryLogConfig {
            path: dir.join("query.log").to_string_lossy().to_string(),
            retention_days: 7,
            max_size_mb: 10,
            ..QueryLogConfig::default()
        };
        let storage = QueryLogStorage::new(config).await.unwrap();

        let entry = QueryLogEntry::new(
            "10.0.0.2".to_string(),
            "example.com".to_string(),
            RecordType::A,
            0,
            3,
            false,
            true,
            DnsProtocol::Udp,
            None,
            Vec::new(),
        );
        storage.write_batch(&[entry]).await.unwrap();

        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(names.len(), 1, "expected one log file, got {names:?}");
        assert!(
            names[0].starts_with("query.") && names[0].ends_with(".log"),
            "daily file must stay readable by query(): {}",
            names[0]
        );

        let all = storage
            .query(QueryLogParams {
                limit: Some(10),
                ..QueryLogParams::default()
            })
            .await
            .unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].domain, "example.com");
        assert_eq!(all[0].client_ip, "10.0.0.2");

        let matching = storage
            .query(QueryLogParams {
                domain: Some("example".to_string()),
                ..QueryLogParams::default()
            })
            .await
            .unwrap();
        assert_eq!(matching.len(), 1);

        let missing = storage
            .query(QueryLogParams {
                domain: Some("no-such-domain".to_string()),
                ..QueryLogParams::default()
            })
            .await
            .unwrap();
        assert!(missing.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
