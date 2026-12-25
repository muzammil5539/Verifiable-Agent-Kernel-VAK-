//! S3 Backend for Cloud Audit Log Archival
//!
//! The backend buffers entries in memory and, on a flush, stores them as one
//! JSONL object (gzipped unless compression is off) with a `PutObject`
//! signed with AWS Signature V4. It works with AWS and with S3-compatible
//! storage such as MinIO ([`S3Config::with_endpoint`], addressed path-style).
//! The buffer empties only once S3 says the object is stored; any failure
//! keeps it (finding K12). Until signing was implemented, every flush
//! failed, and before that, uploads were simulated and entries dropped.
//!
//! An [`AuditLogger`](crate::audit::AuditLogger) rotating into this backend
//! therefore evicts only entries S3 has stored.
//!
//! - **Credentials** come from [`S3Config::with_credentials`] (and
//!   [`S3Config::with_session_token`]), or else from `AWS_ACCESS_KEY_ID`,
//!   `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`. Instance roles and
//!   credential files aren't read.
//! - **Queries** answer from a local cache of recent entries. Archived
//!   objects aren't read back.
//! - **The synchronous [`AuditBackend::flush`]** uploads by blocking on the
//!   current multi-threaded Tokio runtime, or on a runtime of its own outside
//!   one. Inside a current-thread runtime it fails: call
//!   [`S3AuditBackend::flush_async`] there.
//!
//! # Example
//!
//! ```rust,no_run
//! use vak::audit::s3_backend::{S3AuditBackend, S3Config};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = S3Config::new("my-audit-bucket", "us-east-1");
//! let backend = S3AuditBackend::new(config).await?;
//! # Ok(())
//! # }
//! ```

use crate::audit::sigv4::{self, Credentials, ObjectTarget};
use crate::audit::{AuditBackend, AuditEntry, AuditError};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Configuration

/// Configuration for S3 audit backend. Its `Debug` output hides the
/// credentials; serializing it does not.
#[derive(Clone, Serialize, Deserialize)]
pub struct S3Config {
    /// S3 bucket name
    pub bucket: String,
    /// AWS region
    pub region: String,
    /// Object key prefix (e.g., "audit-logs/")
    pub key_prefix: String,
    /// Access key ID. Without both keys, the environment's are used.
    pub access_key_id: Option<String>,
    /// Secret access key. Without both keys, the environment's
    /// (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) are used.
    pub secret_access_key: Option<String>,
    /// Session token for temporary credentials (`x-amz-security-token`).
    #[serde(default)]
    pub session_token: Option<String>,
    /// Custom endpoint URL (for S3-compatible storage)
    pub endpoint_url: Option<String>,
    /// Enable gzip compression
    pub compression: bool,
    /// Batch size before uploading
    pub batch_size: usize,
    /// Maximum time to wait before flushing (seconds)
    pub flush_interval_secs: u64,
    /// Storage class (STANDARD, STANDARD_IA, GLACIER, etc.)
    pub storage_class: String,
    /// Enable server-side encryption
    pub server_side_encryption: bool,
    /// KMS key ID for encryption (optional)
    pub kms_key_id: Option<String>,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be handled here.
        let Self {
            bucket,
            region,
            key_prefix,
            access_key_id,
            secret_access_key,
            session_token,
            endpoint_url,
            compression,
            batch_size,
            flush_interval_secs,
            storage_class,
            server_side_encryption,
            kms_key_id,
        } = self;
        let hidden = |v: &Option<String>| v.as_ref().map(|_| "[redacted]");
        f.debug_struct("S3Config")
            .field("bucket", bucket)
            .field("region", region)
            .field("key_prefix", key_prefix)
            .field("access_key_id", &hidden(access_key_id))
            .field("secret_access_key", &hidden(secret_access_key))
            .field("session_token", &hidden(session_token))
            .field("endpoint_url", endpoint_url)
            .field("compression", compression)
            .field("batch_size", batch_size)
            .field("flush_interval_secs", flush_interval_secs)
            .field("storage_class", storage_class)
            .field("server_side_encryption", server_side_encryption)
            .field("kms_key_id", kms_key_id)
            .finish()
    }
}

impl S3Config {
    /// Create a new S3 configuration
    pub fn new(bucket: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            region: region.into(),
            key_prefix: "audit-logs/".to_string(),
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            endpoint_url: None,
            compression: true,
            batch_size: 1000,
            flush_interval_secs: 300,
            storage_class: "STANDARD".to_string(),
            server_side_encryption: true,
            kms_key_id: None,
        }
    }

    /// Set object key prefix
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = prefix.into();
        self
    }

    /// Set AWS credentials
    pub fn with_credentials(
        mut self,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        self.access_key_id = Some(access_key_id.into());
        self.secret_access_key = Some(secret_access_key.into());
        self
    }

    /// Set a session token, for temporary credentials
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Set custom endpoint (for MinIO, LocalStack, etc.)
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_url = Some(endpoint.into());
        self
    }

    /// Set batch size
    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size;
        self
    }

    /// Set storage class
    pub fn with_storage_class(mut self, class: impl Into<String>) -> Self {
        self.storage_class = class.into();
        self
    }

    /// Set KMS key for encryption
    pub fn with_kms_key(mut self, key_id: impl Into<String>) -> Self {
        self.kms_key_id = Some(key_id.into());
        self.server_side_encryption = true;
        self
    }

    /// Disable compression
    pub fn without_compression(mut self) -> Self {
        self.compression = false;
        self
    }
}

// S3 Audit Backend

/// S3-based audit backend for cloud archival
///
/// Buffers entries and uploads them to S3 with signed requests; see the
/// module docs.
pub struct S3AuditBackend {
    config: S3Config,
    /// Buffered entries waiting to be uploaded
    buffer: Mutex<VecDeque<AuditEntry>>,
    /// HTTP client for S3 API calls
    client: reqwest::Client,
    /// Last flush timestamp
    last_flush: RwLock<SystemTime>,
    /// Upload counter for unique object names
    upload_counter: std::sync::atomic::AtomicU64,
    /// Local cache of recent entries
    local_cache: RwLock<Vec<AuditEntry>>,
    /// Maximum local cache size
    max_cache_size: usize,
}

impl S3AuditBackend {
    /// Create a new S3 audit backend
    pub async fn new(config: S3Config) -> Result<Self, AuditError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| AuditError::BackendNotAvailable(format!("HTTP client error: {}", e)))?;

        Ok(Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            client,
            last_flush: RwLock::new(SystemTime::now()),
            upload_counter: std::sync::atomic::AtomicU64::new(0),
            local_cache: RwLock::new(Vec::new()),
            max_cache_size: 10000,
        })
    }

    /// Generate S3 object key for current batch
    fn generate_object_key(&self) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let counter = self
            .upload_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let date = chrono::Utc::now().format("%Y/%m/%d");
        let extension = if self.config.compression {
            "jsonl.gz"
        } else {
            "jsonl"
        };

        format!(
            "{}{}/audit_{}_{}.{}",
            self.config.key_prefix, date, timestamp, counter, extension
        )
    }

    /// Compress entries to gzip format
    fn compress_entries(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());

        for entry in entries {
            let json = serde_json::to_string(entry)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            writeln!(encoder, "{}", json).map_err(AuditError::IoError)?;
        }

        encoder.finish().map_err(AuditError::IoError)
    }

    /// Serialize entries to JSONL format
    fn serialize_entries(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        let mut output = Vec::new();

        for entry in entries {
            let json = serde_json::to_string(entry)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            writeln!(output, "{}", json).map_err(AuditError::IoError)?;
        }

        Ok(output)
    }

    /// Uploads `entries` as one object and returns its key.
    async fn upload_batch(&self, entries: &[AuditEntry]) -> Result<String, AuditError> {
        if entries.is_empty() {
            return Ok(String::new());
        }
        let credentials = Credentials::resolve(
            self.config.access_key_id.as_deref(),
            self.config.secret_access_key.as_deref(),
            self.config.session_token.as_deref(),
        )
        .map_err(|e| kept(e, entries.len()))?;

        let object_key = self.generate_object_key();
        let body = if self.config.compression {
            self.compress_entries(entries)?
        } else {
            self.serialize_entries(entries)?
        };

        let content_type = if self.config.compression {
            "application/gzip"
        } else {
            "application/x-ndjson"
        };
        let mut headers = vec![
            ("content-type", content_type),
            ("x-amz-storage-class", self.config.storage_class.as_str()),
        ];
        if self.config.server_side_encryption {
            match &self.config.kms_key_id {
                Some(kms_key) => {
                    headers.push(("x-amz-server-side-encryption", "aws:kms"));
                    headers.push((
                        "x-amz-server-side-encryption-aws-kms-key-id",
                        kms_key.as_str(),
                    ));
                }
                None => headers.push(("x-amz-server-side-encryption", "AES256")),
            }
        }

        let target = ObjectTarget {
            endpoint: self.config.endpoint_url.as_deref(),
            bucket: &self.config.bucket,
            region: &self.config.region,
            key: &object_key,
        };
        sigv4::put_object(&self.client, &credentials, &target, body, &headers)
            .await
            .map_err(|e| kept(e, entries.len()))?;
        Ok(object_key)
    }

    /// Check if flush is needed based on buffer size or time
    fn should_flush(&self) -> bool {
        // Check buffer size
        let buffer_size = self.buffer.lock().map(|b| b.len()).unwrap_or(0);
        if buffer_size >= self.config.batch_size {
            return true;
        }

        // Check time since last flush
        let last_flush = self.last_flush.read().ok().map(|t| *t);
        if let Some(last) = last_flush {
            let elapsed = SystemTime::now().duration_since(last).unwrap_or_default();
            if elapsed.as_secs() >= self.config.flush_interval_secs {
                return true;
            }
        }

        false
    }

    /// Flush buffer to S3 if needed.
    ///
    /// # Errors
    ///
    /// As [`S3AuditBackend::flush_async`], whenever a flush is due.
    pub async fn maybe_flush(&self) -> Result<Option<String>, AuditError> {
        if !self.should_flush() {
            return Ok(None);
        }

        self.flush_async().await.map(Some)
    }

    /// Uploads the buffered entries, and empties the buffer only if they
    /// were stored. With nothing buffered, `Ok("")`.
    ///
    /// # Errors
    ///
    /// [`AuditError::BackendNotAvailable`] if there are no credentials, the
    /// request can't be sent, or S3 refuses it. The entries stay buffered.
    pub async fn flush_async(&self) -> Result<String, AuditError> {
        let entries: Vec<AuditEntry> = {
            let buffer = self
                .buffer
                .lock()
                .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;
            buffer.iter().cloned().collect()
        };

        if entries.is_empty() {
            return Ok(String::new());
        }

        // Update last flush time
        {
            let mut last_flush = self
                .last_flush
                .write()
                .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;
            *last_flush = SystemTime::now();
        }

        let key = self.upload_batch(&entries).await?;
        // Stored: drop exactly what was uploaded. Entries appended meanwhile
        // stay.
        if let Ok(mut buffer) = self.buffer.lock() {
            let stored = entries.len().min(buffer.len());
            buffer.drain(..stored);
        }
        Ok(key)
    }

    /// Add entry to local cache
    fn add_to_cache(&self, entry: &AuditEntry) {
        if let Ok(mut cache) = self.local_cache.write() {
            cache.push(entry.clone());

            // Trim cache if too large
            if cache.len() > self.max_cache_size {
                let drain_count = cache.len() - self.max_cache_size;
                cache.drain(0..drain_count);
            }
        }
    }
}

impl std::fmt::Debug for S3AuditBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3AuditBackend")
            .field("bucket", &self.config.bucket)
            .field("region", &self.config.region)
            .field("prefix", &self.config.key_prefix)
            .field("batch_size", &self.config.batch_size)
            .field("compression", &self.config.compression)
            .finish()
    }
}

impl AuditBackend for S3AuditBackend {
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        // Add to buffer
        {
            let mut buffer = self
                .buffer
                .lock()
                .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;
            buffer.push_back(entry.clone());
        }

        // Add to local cache for queries
        self.add_to_cache(entry);

        // Note: In async context, call maybe_flush() separately
        // For sync interface, we just buffer
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError> {
        // Since append() adds to both buffer and cache, just use cache
        // to avoid duplicating entries
        let cache = self
            .local_cache
            .read()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut entries = cache.clone();
        entries.sort_by_key(|e| e.id);
        Ok(entries)
    }

    fn get_last(&self) -> Result<Option<AuditEntry>, AuditError> {
        // Check buffer first
        if let Ok(buffer) = self.buffer.lock() {
            if let Some(entry) = buffer.back() {
                return Ok(Some(entry.clone()));
            }
        }

        // Fall back to cache
        let cache = self
            .local_cache
            .read()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        Ok(cache.last().cloned())
    }

    fn count(&self) -> Result<u64, AuditError> {
        // Buffer and cache can have overlapping entries, so use cache as the source of truth
        // since append() adds to both. Buffer entries are always in cache too.
        let cache_count = self.local_cache.read().map(|c| c.len()).unwrap_or(0);

        Ok(cache_count as u64)
    }

    /// Uploads what is buffered, as [`S3AuditBackend::flush_async`], and
    /// is `Ok` only if S3 stored it. A caller such as `AuditLogger`
    /// rotation can then evict what it archived. See the module docs for
    /// which runtimes it can block on.
    fn flush(&mut self) -> Result<(), AuditError> {
        let pending = self
            .buffer
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?
            .len();
        if pending == 0 {
            return Ok(());
        }
        block_on(self.flush_async()).map(|_| ())
    }

    fn get_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError> {
        let all = self.load_all()?;
        Ok(all.into_iter().filter(|e| e.agent_id == agent_id).collect())
    }

    fn get_by_time_range(&self, start: u64, end: u64) -> Result<Vec<AuditEntry>, AuditError> {
        let all = self.load_all()?;
        Ok(all
            .into_iter()
            .filter(|e| e.timestamp >= start && e.timestamp <= end)
            .collect())
    }

    fn for_each_entry(
        &self,
        f: &mut dyn FnMut(&AuditEntry) -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let cache = self
            .local_cache
            .read()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        for entry in cache.iter() {
            f(entry)?;
        }
        Ok(())
    }

    fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
        let cache = self
            .local_cache
            .read()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        Ok(cache.iter().find(|e| e.id == id).cloned())
    }
}

/// An upload error, saying that the entries stay buffered.
pub(crate) fn kept(error: AuditError, count: usize) -> AuditError {
    AuditError::BackendNotAvailable(format!(
        "{count} entries were not stored and stay buffered: {error}"
    ))
}

/// Runs an upload to completion from synchronous code: on the current
/// multi-threaded runtime, or on a runtime of its own outside one.
///
/// # Errors
///
/// The upload's error, or [`AuditError::BackendNotAvailable`] inside a
/// current-thread runtime, which can't be blocked on.
pub(crate) fn block_on<T>(
    upload: impl std::future::Future<Output = Result<T, AuditError>>,
) -> Result<T, AuditError> {
    use tokio::runtime::{Builder, Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(upload))
        }
        Ok(_) => Err(AuditError::BackendNotAvailable(
            "a synchronous flush can't block a current-thread Tokio runtime; call flush_async"
                .to_string(),
        )),
        Err(_) => Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AuditError::BackendNotAvailable(format!("no runtime to upload on: {e}")))?
            .block_on(upload),
    }
}

// S3 Object Listing (for archive queries)

/// Represents an archived audit log object in S3
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedAuditObject {
    /// S3 object key
    pub key: String,
    /// Object size in bytes
    pub size: u64,
    /// Last modified timestamp
    pub last_modified: u64,
    /// Storage class
    pub storage_class: String,
    /// Whether object is compressed
    pub compressed: bool,
}

/// Query parameters for listing archived objects
#[derive(Debug, Clone, Default)]
pub struct ArchiveQuery {
    /// Start date (inclusive)
    pub start_date: Option<chrono::NaiveDate>,
    /// End date (inclusive)
    pub end_date: Option<chrono::NaiveDate>,
    /// Maximum results to return
    pub max_results: Option<usize>,
}

impl ArchiveQuery {
    /// Create a query for a date range
    pub fn date_range(start: chrono::NaiveDate, end: chrono::NaiveDate) -> Self {
        Self {
            start_date: Some(start),
            end_date: Some(end),
            max_results: None,
        }
    }

    /// Set maximum results
    pub fn with_max_results(mut self, max: usize) -> Self {
        self.max_results = Some(max);
        self
    }
}

// Tests

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::audit::{AuditDecision, AuditLogger, RotationConfig};

    fn create_test_entry(id: u64, agent_id: &str) -> AuditEntry {
        AuditEntry {
            id,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            agent_id: agent_id.to_string(),
            action: "test_action".to_string(),
            resource: "/test/resource".to_string(),
            decision: AuditDecision::Allowed,
            hash: format!("hash_{}", id),
            prev_hash: format!("prev_hash_{}", id.saturating_sub(1)),
            signature: None,
            metadata: None,
        }
    }

    #[test]
    fn test_s3_config_builder() {
        let config = S3Config::new("my-bucket", "us-west-2")
            .with_prefix("logs/audit/")
            .with_batch_size(500)
            .with_storage_class("STANDARD_IA")
            .with_kms_key("arn:aws:kms:us-west-2:123456789012:key/my-key");

        assert_eq!(config.bucket, "my-bucket");
        assert_eq!(config.region, "us-west-2");
        assert_eq!(config.key_prefix, "logs/audit/");
        assert_eq!(config.batch_size, 500);
        assert_eq!(config.storage_class, "STANDARD_IA");
        assert!(config.kms_key_id.is_some());
        assert!(config.server_side_encryption);
    }

    #[test]
    fn test_object_key_generation() {
        let config = S3Config::new("test-bucket", "us-east-1").with_prefix("audit/");

        let backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();

        let key1 = backend.generate_object_key();
        let key2 = backend.generate_object_key();

        // Keys should be unique
        assert_ne!(key1, key2);

        // Keys should have proper prefix and extension
        assert!(key1.starts_with("audit/"));
        assert!(key1.ends_with(".jsonl.gz"));
    }

    #[test]
    fn test_entry_serialization() {
        let config = S3Config::new("test-bucket", "us-east-1").without_compression();

        let backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();

        let entries = vec![
            create_test_entry(1, "agent-1"),
            create_test_entry(2, "agent-2"),
        ];

        let serialized = backend.serialize_entries(&entries).unwrap();
        let content = String::from_utf8(serialized).unwrap();

        // Should be JSONL format
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        // Each line should be valid JSON
        for line in lines {
            let _: AuditEntry = serde_json::from_str(line).unwrap();
        }
    }

    #[test]
    fn test_entry_compression() {
        let config = S3Config::new("test-bucket", "us-east-1");

        let backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();

        let entries = vec![
            create_test_entry(1, "agent-1"),
            create_test_entry(2, "agent-2"),
            create_test_entry(3, "agent-3"),
        ];

        let uncompressed = backend.serialize_entries(&entries).unwrap();
        let compressed = backend.compress_entries(&entries).unwrap();

        // Compressed should be smaller
        assert!(compressed.len() < uncompressed.len());
    }

    #[test]
    fn test_buffer_and_cache() {
        let config = S3Config::new("test-bucket", "us-east-1").with_batch_size(100);

        let mut backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();

        // Add entries
        for i in 0..10 {
            let entry = create_test_entry(i, "agent-test");
            backend.append(&entry).unwrap();
        }

        // Should be in buffer
        assert_eq!(backend.count().unwrap(), 10);

        // Query should return entries from cache
        let all = backend.load_all().unwrap();
        assert_eq!(all.len(), 10);

        // Query by agent should work
        let agent_entries = backend.get_by_agent("agent-test").unwrap();
        assert_eq!(agent_entries.len(), 10);
    }

    #[test]
    fn test_should_flush_by_size() {
        let config = S3Config::new("test-bucket", "us-east-1").with_batch_size(5);

        let mut backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();

        // Add less than batch size
        for i in 0..4 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        assert!(!backend.should_flush());

        // Add to reach batch size
        backend.append(&create_test_entry(4, "agent")).unwrap();
        assert!(backend.should_flush());
    }

    /// A backend whose endpoint refuses every connection.
    fn buffered(entries: u64) -> S3AuditBackend {
        let mut backend = tokio_test::block_on(S3AuditBackend::new(
            S3Config::new("test-bucket", "us-east-1")
                .with_batch_size(2)
                .with_endpoint("http://127.0.0.1:1")
                .with_credentials("AKIDTEST", "secret"),
        ))
        .unwrap();
        for i in 0..entries {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend
    }

    #[test]
    fn test_a_flush_fails_and_keeps_the_entries() {
        // Uploads used to be simulated: the entries were drained and
        // reported stored, though nothing was sent. A failed upload keeps
        // them.
        let backend = buffered(3);
        let err = tokio_test::block_on(backend.flush_async()).unwrap_err();
        assert!(err.to_string().contains("not stored"), "{err}");
        assert!(err.to_string().contains("3 entries"), "{err}");
        assert_eq!(
            backend.buffer.lock().unwrap().len(),
            3,
            "nothing was dropped"
        );
        assert!(
            tokio_test::block_on(backend.maybe_flush()).is_err(),
            "a due flush fails too"
        );
        assert_eq!(backend.get_last().unwrap().unwrap().id, 2);

        let empty = buffered(0);
        assert_eq!(tokio_test::block_on(empty.flush_async()).unwrap(), "");
        assert_eq!(
            tokio_test::block_on(empty.maybe_flush()).unwrap(),
            None,
            "nothing due"
        );
        assert!(format!("{empty:?}").contains("test-bucket"));
    }

    #[test]
    fn test_a_sync_flush_fails_while_anything_is_buffered() {
        let mut backend = buffered(1);
        assert!(backend.flush().is_err());
        assert!(buffered(0).flush().is_ok());
    }

    #[test]
    fn test_rotating_into_s3_keeps_what_it_could_not_archive() {
        // The failure that mattered: rotation appends to its archive, then
        // flushes, and evicts only if the flush succeeds. A flush that
        // claimed success evicted entries that were never stored anywhere.
        let mut logger = AuditLogger::new();
        logger.set_rotation(RotationConfig::with_archival(5, Box::new(buffered(0))));
        for i in 0..12 {
            logger
                .log(format!("agent-{i}"), "read", "/r", AuditDecision::Allowed)
                .unwrap();
        }
        assert_eq!(logger.count().unwrap(), 12, "nothing lost");
        assert_eq!(logger.rotated_count(), 0);
        logger.verify_chain().unwrap();
    }

    #[test]
    fn test_queries_answer_from_the_cache() {
        let backend = buffered(4);
        assert_eq!(backend.get_entry(2).unwrap().unwrap().id, 2);
        assert!(backend.get_entry(99).unwrap().is_none());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(backend.get_by_time_range(0, now + 1).unwrap().len(), 4);
        assert!(backend.get_by_time_range(0, 1).unwrap().is_empty());
        let mut seen = 0;
        backend
            .for_each_entry(&mut |_| {
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 4);

        let query = ArchiveQuery::date_range(
            chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            chrono::NaiveDate::from_ymd_opt(2026, 1, 31).unwrap(),
        )
        .with_max_results(10);
        assert_eq!(query.max_results, Some(10));
    }

    /// What a one-request S3 stand-in received.
    pub(crate) struct Received {
        pub(crate) request_line: String,
        pub(crate) headers: Vec<(String, String)>,
        pub(crate) body: Vec<u8>,
    }

    impl Received {
        pub(crate) fn header(&self, name: &str) -> &str {
            self.headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .unwrap_or_default()
        }
    }

    /// Answers one request on a local port with `status`, and reports it.
    pub(crate) async fn s3_stand_in(
        status: &'static str,
    ) -> (String, tokio::task::JoinHandle<Received>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(n > 0, "connection closed mid-request");
                data.extend_from_slice(&chunk[..n]);
                if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i;
                }
            };
            let head = String::from_utf8(data[..head_end].to_vec()).unwrap();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap().to_string();
            let headers: Vec<(String, String)> = lines
                .filter_map(|l| l.split_once(':'))
                .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
                .collect();
            let length: usize = headers
                .iter()
                .find(|(n, _)| n == "content-length")
                .map_or(0, |(_, v)| v.parse().unwrap());
            let mut body = data[head_end + 4..].to_vec();
            while body.len() < length {
                let n = socket.read(&mut chunk).await.unwrap();
                body.extend_from_slice(&chunk[..n]);
            }
            let reply =
                format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            socket.write_all(reply.as_bytes()).await.unwrap();
            Received {
                request_line,
                headers,
                body,
            }
        });
        (endpoint, server)
    }

    fn backend_at(endpoint: &str, entries: u64) -> S3AuditBackend {
        let config = S3Config::new("audit-bucket", "eu-west-1")
            .with_prefix("logs/")
            .with_endpoint(endpoint)
            .with_credentials("AKIDTEST", "s3cr3t")
            .with_session_token("token-1");
        let mut backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();
        for i in 0..entries {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_flush_stores_one_signed_object_and_empties_the_buffer() {
        let (endpoint, server) = s3_stand_in("200 OK").await;
        let backend = tokio::task::spawn_blocking(move || backend_at(&endpoint, 3))
            .await
            .unwrap();
        let key = backend.flush_async().await.unwrap();
        let got = server.await.unwrap();

        assert!(
            key.starts_with("logs/") && key.ends_with(".jsonl.gz"),
            "{key}"
        );
        assert_eq!(
            got.request_line,
            format!("PUT /audit-bucket/{key} HTTP/1.1")
        );
        assert_eq!(
            got.header("x-amz-content-sha256"),
            sigv4::sha256_hex(&got.body),
            "the payload hash is the body's"
        );
        assert_eq!(got.header("x-amz-security-token"), "token-1");
        assert_eq!(got.header("x-amz-server-side-encryption"), "AES256");
        let auth = got.header("authorization");
        let date = &got.header("x-amz-date")[..8];
        assert!(
            auth.starts_with(&format!(
                "AWS4-HMAC-SHA256 Credential=AKIDTEST/{date}/eu-west-1/s3/aws4_request, \
                 SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;\
                 x-amz-security-token;x-amz-server-side-encryption;x-amz-storage-class, \
                 Signature="
            )),
            "{auth}"
        );
        assert!(!auth.contains("s3cr3t"));

        // The signature is the one these headers give.
        let signed: Vec<(String, String)> = got
            .headers
            .iter()
            .filter(|(n, _)| n == "host" || n == "content-type" || n.starts_with("x-amz-"))
            .cloned()
            .collect();
        let expected = sigv4::authorization(
            &Credentials::new("AKIDTEST", "s3cr3t", Some("token-1")),
            "PUT",
            &format!("/audit-bucket/{key}"),
            "",
            &signed,
            got.header("x-amz-content-sha256"),
            "eu-west-1",
            got.header("x-amz-date"),
        );
        assert_eq!(auth, expected);

        // The object holds the three entries, as gzipped JSONL.
        let mut text = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&got.body[..]), &mut text)
            .unwrap();
        let ids: Vec<u64> = text
            .lines()
            .map(|l| serde_json::from_str::<AuditEntry>(l).unwrap().id)
            .collect();
        assert_eq!(ids, [0, 1, 2]);
        assert!(
            backend.buffer.lock().unwrap().is_empty(),
            "stored, so dropped"
        );
        assert_eq!(
            backend.count().unwrap(),
            3,
            "the cache still answers queries"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_refused_upload_keeps_the_buffer() {
        let (endpoint, server) = s3_stand_in("403 Forbidden").await;
        let backend = tokio::task::spawn_blocking(move || backend_at(&endpoint, 2))
            .await
            .unwrap();
        let err = backend.flush_async().await.unwrap_err();
        server.await.unwrap();
        assert!(err.to_string().contains("403"), "{err}");
        assert!(err.to_string().contains("stay buffered"), "{err}");
        assert_eq!(backend.buffer.lock().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_sync_flush_uploads_on_a_multi_threaded_runtime() {
        let (endpoint, server) = s3_stand_in("200 OK").await;
        let mut backend = tokio::task::spawn_blocking(move || backend_at(&endpoint, 1))
            .await
            .unwrap();
        backend.flush().unwrap();
        assert!(server
            .await
            .unwrap()
            .request_line
            .starts_with("PUT /audit-bucket/logs/"));
        assert!(backend.buffer.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_a_sync_flush_cant_block_a_current_thread_runtime() {
        let mut backend = tokio::task::spawn_blocking(|| backend_at("http://127.0.0.1:1", 1))
            .await
            .unwrap();
        let err = backend.flush().unwrap_err();
        assert!(err.to_string().contains("flush_async"), "{err}");
        assert_eq!(backend.buffer.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_without_credentials_nothing_is_sent() {
        let config = S3Config::new("b", "us-east-1").with_endpoint("http://127.0.0.1:1");
        let backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();
        let creds = Credentials::resolve(None, None, None);
        if creds.is_ok() {
            return; // the environment has AWS keys
        }
        let mut backend = backend;
        backend.append(&create_test_entry(0, "agent")).unwrap();
        let err = backend.flush().unwrap_err();
        assert!(err.to_string().contains("no S3 credentials"), "{err}");
        assert_eq!(backend.buffer.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_an_endpoint_and_credentials_configure_the_backend() {
        let config = S3Config::new("b", "eu-west-1")
            .with_endpoint("http://localhost:9000")
            .with_credentials("AKIA", "secret")
            .without_compression();
        assert_eq!(
            config.endpoint_url.as_deref(),
            Some("http://localhost:9000")
        );
        assert!(config.access_key_id.is_some() && !config.compression);
        let backend = tokio_test::block_on(S3AuditBackend::new(config)).unwrap();
        assert!(backend.generate_object_key().ends_with(".jsonl"));
    }

    #[test]
    fn debug_output_hides_the_credentials() {
        let mut config = S3Config::new("bucket", "region");
        config.access_key_id = Some("key-id-value".to_string());
        config.secret_access_key = Some("secret-key-value".to_string());
        config.session_token = Some("token-value".to_string());
        let shown = format!("{config:?} {config:#?}");
        for value in ["key-id-value", "secret-key-value", "token-value"] {
            assert!(!shown.contains(value), "{shown}");
        }
        assert!(shown.contains("bucket"), "{shown}");
    }
}
