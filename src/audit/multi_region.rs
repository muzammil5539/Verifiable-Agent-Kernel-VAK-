//! Multi-Region S3 Replication for Audit Logs
//!
//! Provides multi-region S3 replication capabilities for disaster recovery
//! and compliance requirements. Supports active-active and active-passive
//! replication strategies across multiple AWS regions.
//!
//! # Features
//! - Multi-region replication for disaster recovery
//! - Active-active and active-passive modes
//! - Automatic failover and health monitoring
//! - Cross-region consistency verification
//! - Configurable replication policies
//!
//! # Example
//!
//! ```rust,no_run
//! use vak::audit::multi_region::{MultiRegionConfig, MultiRegionS3Backend, ReplicationMode};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = MultiRegionConfig::new()
//!     .with_primary_region("us-east-1", "audit-primary-bucket")
//!     .with_replica_region("us-west-2", "audit-replica-bucket")
//!     .with_replica_region("eu-west-1", "audit-eu-bucket")
//!     .with_replication_mode(ReplicationMode::ActiveActive);
//!
//! let backend = MultiRegionS3Backend::new(config).await?;
//! # Ok(())
//! # }
//! ```

use crate::audit::sigv4::{self, Credentials, ObjectTarget};
use crate::audit::{AuditBackend, AuditEntry, AuditError};
use serde::{Deserialize, Serialize};
use std::collections::{btree_map, BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Configuration

/// Replication mode for multi-region setup
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ReplicationMode {
    /// Active-Active: Write to all regions simultaneously
    ActiveActive,
    /// Active-Passive: Write to primary, replicate asynchronously to replicas
    #[default]
    ActivePassive,
    /// Primary-Only: Write only to primary with manual failover
    PrimaryOnly,
}

/// Failover strategy when primary region is unavailable
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FailoverStrategy {
    /// Automatic failover to healthy replica
    #[default]
    Automatic,
    /// Manual failover requires explicit trigger
    Manual,
    /// Fail-closed: deny writes if primary unavailable
    FailClosed,
}

/// Configuration for a single region
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionConfig {
    /// AWS region name (e.g., "us-east-1")
    pub region: String,
    /// S3 bucket name in this region
    pub bucket: String,
    /// Object key prefix
    pub key_prefix: String,
    /// Custom endpoint URL (for LocalStack, MinIO, etc.)
    pub endpoint_url: Option<String>,
    /// Access key ID. Without both keys, the environment's are used.
    pub access_key_id: Option<String>,
    /// Secret access key. Without both keys, the environment's
    /// (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) are used.
    pub secret_access_key: Option<String>,
    /// Session token for temporary credentials (`x-amz-security-token`).
    #[serde(default)]
    pub session_token: Option<String>,
    /// Enable server-side encryption
    pub server_side_encryption: bool,
    /// KMS key ID for encryption (optional)
    pub kms_key_id: Option<String>,
    /// Weight for load balancing (higher = more traffic)
    pub weight: u32,
    /// Priority for failover (lower = higher priority)
    pub priority: u32,
}

impl RegionConfig {
    /// Create a new region configuration
    pub fn new(region: impl Into<String>, bucket: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            bucket: bucket.into(),
            key_prefix: "audit-logs/".to_string(),
            endpoint_url: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            server_side_encryption: true,
            kms_key_id: None,
            weight: 100,
            priority: 100,
        }
    }

    /// Set a session token, for temporary credentials
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Set custom endpoint URL
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_url = Some(endpoint.into());
        self
    }

    /// Set credentials
    pub fn with_credentials(
        mut self,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        self.access_key_id = Some(access_key_id.into());
        self.secret_access_key = Some(secret_access_key.into());
        self
    }

    /// Set KMS key for encryption
    pub fn with_kms_key(mut self, key_id: impl Into<String>) -> Self {
        self.kms_key_id = Some(key_id.into());
        self
    }

    /// Set weight for load balancing
    pub fn with_weight(mut self, weight: u32) -> Self {
        self.weight = weight;
        self
    }

    /// Set priority for failover
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
}

/// Configuration for multi-region S3 backend
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRegionConfig {
    /// Primary region configuration
    pub primary: Option<RegionConfig>,
    /// Replica region configurations
    pub replicas: Vec<RegionConfig>,
    /// Replication mode
    pub replication_mode: ReplicationMode,
    /// Failover strategy
    pub failover_strategy: FailoverStrategy,
    /// Health check interval in seconds
    pub health_check_interval_secs: u64,
    /// Timeout for health checks in milliseconds
    pub health_check_timeout_ms: u64,
    /// Maximum retries per region
    pub max_retries: u32,
    /// Batch size before uploading
    pub batch_size: usize,
    /// Maximum time to wait before flushing (seconds)
    pub flush_interval_secs: u64,
    /// Enable compression
    pub compression: bool,
    /// Consistency check interval in seconds
    pub consistency_check_interval_secs: u64,
    /// Replication lag tolerance in seconds
    pub replication_lag_tolerance_secs: u64,
}

impl Default for MultiRegionConfig {
    fn default() -> Self {
        Self {
            primary: None,
            replicas: Vec::new(),
            replication_mode: ReplicationMode::ActivePassive,
            failover_strategy: FailoverStrategy::Automatic,
            health_check_interval_secs: 30,
            health_check_timeout_ms: 5000,
            max_retries: 3,
            batch_size: 1000,
            flush_interval_secs: 300,
            compression: true,
            consistency_check_interval_secs: 3600,
            replication_lag_tolerance_secs: 60,
        }
    }
}

impl MultiRegionConfig {
    /// Create a new multi-region configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set primary region
    pub fn with_primary_region(
        mut self,
        region: impl Into<String>,
        bucket: impl Into<String>,
    ) -> Self {
        self.primary = Some(RegionConfig::new(region, bucket).with_priority(0));
        self
    }

    /// Add a replica region
    pub fn with_replica_region(
        mut self,
        region: impl Into<String>,
        bucket: impl Into<String>,
    ) -> Self {
        let priority = (self.replicas.len() + 1) as u32;
        self.replicas
            .push(RegionConfig::new(region, bucket).with_priority(priority));
        self
    }

    /// Set replication mode
    pub fn with_replication_mode(mut self, mode: ReplicationMode) -> Self {
        self.replication_mode = mode;
        self
    }

    /// Set failover strategy
    pub fn with_failover_strategy(mut self, strategy: FailoverStrategy) -> Self {
        self.failover_strategy = strategy;
        self
    }

    /// Set batch size
    pub fn with_batch_size(mut self, size: usize) -> Self {
        self.batch_size = size;
        self
    }

    /// Disable compression
    pub fn without_compression(mut self) -> Self {
        self.compression = false;
        self
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), AuditError> {
        if self.primary.is_none() {
            return Err(AuditError::BackendNotAvailable(
                "Multi-region config requires a primary region".to_string(),
            ));
        }

        if self.replication_mode == ReplicationMode::ActiveActive && self.replicas.is_empty() {
            return Err(AuditError::BackendNotAvailable(
                "Active-Active mode requires at least one replica region".to_string(),
            ));
        }

        Ok(())
    }

    /// Get all regions (primary + replicas)
    pub fn all_regions(&self) -> Vec<&RegionConfig> {
        let mut regions = Vec::new();
        if let Some(ref primary) = self.primary {
            regions.push(primary);
        }
        regions.extend(self.replicas.iter());
        regions
    }
}

// Region Health Status

/// Health status of a region
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegionHealthStatus {
    /// Region is healthy and accepting writes
    Healthy,
    /// Region is degraded but operational
    Degraded,
    /// Region is unhealthy and not accepting writes
    Unhealthy,
    /// Region health is unknown (no recent check)
    Unknown,
}

/// Health information for a region
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionHealth {
    /// Region name
    pub region: String,
    /// Current health status
    pub status: RegionHealthStatus,
    /// Last health check timestamp
    pub last_check: u64,
    /// Last successful write timestamp
    pub last_successful_write: Option<u64>,
    /// Consecutive failures count
    pub consecutive_failures: u32,
    /// Average latency in milliseconds
    pub avg_latency_ms: f64,
    /// Error message if unhealthy
    pub error_message: Option<String>,
}

impl RegionHealth {
    /// Create a new healthy region
    pub fn healthy(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            status: RegionHealthStatus::Healthy,
            last_check: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            last_successful_write: None,
            consecutive_failures: 0,
            avg_latency_ms: 0.0,
            error_message: None,
        }
    }

    /// Mark as unhealthy with error
    pub fn mark_unhealthy(&mut self, error: impl Into<String>) {
        self.status = RegionHealthStatus::Unhealthy;
        self.consecutive_failures += 1;
        self.error_message = Some(error.into());
        self.last_check = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }

    /// Mark as healthy
    pub fn mark_healthy(&mut self, latency_ms: f64) {
        self.status = RegionHealthStatus::Healthy;
        self.consecutive_failures = 0;
        self.error_message = None;
        self.avg_latency_ms = (self.avg_latency_ms * 0.9) + (latency_ms * 0.1);
        self.last_check = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_successful_write = Some(self.last_check);
    }
}

// Replication Status

/// Replication status between regions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationStatus {
    /// Source region
    pub source_region: String,
    /// Target region
    pub target_region: String,
    /// Last replicated entry ID
    pub last_replicated_id: u64,
    /// Last replication timestamp
    pub last_replication_time: u64,
    /// Replication lag in entries
    pub lag_entries: u64,
    /// Replication lag in seconds
    pub lag_seconds: u64,
    /// Is replication healthy
    pub is_healthy: bool,
    /// Error message if not healthy
    pub error_message: Option<String>,
}

/// Overall multi-region status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRegionStatus {
    /// Active/current primary region
    pub active_primary: String,
    /// Original primary region
    pub original_primary: String,
    /// Is in failover state
    pub is_failover: bool,
    /// Region health statuses
    pub region_health: HashMap<String, RegionHealth>,
    /// Replication statuses
    pub replication_status: Vec<ReplicationStatus>,
    /// Last consistency check timestamp
    pub last_consistency_check: Option<u64>,
    /// Consistency check passed
    pub consistency_ok: bool,
    /// Total entries across all regions
    pub total_entries: u64,
}

// Multi-Region S3 Backend

/// Multi-region S3 audit backend with replication support
///
/// Provides disaster recovery and compliance capabilities through
/// multi-region replication of audit logs.
pub struct MultiRegionS3Backend {
    /// Configuration
    config: MultiRegionConfig,
    /// HTTP client for S3 API calls
    client: reqwest::Client,
    /// Buffered entries waiting to be uploaded
    buffer: Arc<RwLock<Vec<AuditEntry>>>,
    /// Region health statuses
    health: Arc<RwLock<HashMap<String, RegionHealth>>>,
    /// Active primary region (may differ from config.primary during failover)
    active_primary: Arc<RwLock<String>>,
    /// Is in failover state
    is_failover: AtomicBool,
    /// Entries appended
    entry_counter: AtomicU64,
    /// Object keys generated, to keep keys unique
    object_counter: AtomicU64,
    /// Local cache for queries
    local_cache: Arc<RwLock<Vec<AuditEntry>>>,
    /// Maximum cache size
    max_cache_size: usize,
    /// Last flush timestamp
    last_flush: Arc<RwLock<SystemTime>>,
    /// When the last consistency check ran (Unix seconds), and whether
    /// the regions agreed.
    last_consistency: Arc<RwLock<Option<(u64, bool)>>>,
}

impl MultiRegionS3Backend {
    /// Create a new multi-region S3 backend
    pub async fn new(config: MultiRegionConfig) -> Result<Self, AuditError> {
        config.validate()?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.health_check_timeout_ms))
            .build()
            .map_err(|e| AuditError::BackendNotAvailable(format!("HTTP client error: {}", e)))?;

        let primary_region = config
            .primary
            .as_ref()
            .map(|r| r.region.clone())
            .unwrap_or_default();

        // Initialize health for all regions
        let mut health = HashMap::new();
        for region in config.all_regions() {
            health.insert(region.region.clone(), RegionHealth::healthy(&region.region));
        }

        Ok(Self {
            config,
            client,
            buffer: Arc::new(RwLock::new(Vec::new())),
            health: Arc::new(RwLock::new(health)),
            active_primary: Arc::new(RwLock::new(primary_region)),
            is_failover: AtomicBool::new(false),
            entry_counter: AtomicU64::new(0),
            object_counter: AtomicU64::new(0),
            local_cache: Arc::new(RwLock::new(Vec::new())),
            max_cache_size: 10000,
            last_flush: Arc::new(RwLock::new(SystemTime::now())),
            last_consistency: Arc::new(RwLock::new(None)),
        })
    }

    /// Get the current active primary region
    pub fn active_primary_region(&self) -> String {
        self.active_primary
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    /// Check if backend is in failover state
    pub fn is_in_failover(&self) -> bool {
        self.is_failover.load(Ordering::SeqCst)
    }

    /// Get health status for all regions
    pub fn get_health_status(&self) -> HashMap<String, RegionHealth> {
        self.health.read().map(|h| h.clone()).unwrap_or_default()
    }

    /// Get overall multi-region status
    pub fn get_status(&self) -> MultiRegionStatus {
        let health = self.get_health_status();
        let active_primary = self.active_primary_region();
        let original_primary = self
            .config
            .primary
            .as_ref()
            .map(|r| r.region.clone())
            .unwrap_or_default();

        let last_consistency = self.last_consistency.read().ok().and_then(|last| *last);
        MultiRegionStatus {
            active_primary,
            original_primary: original_primary.clone(),
            is_failover: self.is_in_failover(),
            region_health: health,
            replication_status: Vec::new(), // Would be populated by monitoring
            last_consistency_check: last_consistency.map(|(at, _)| at),
            // Only a check that ran and found the regions in agreement
            // counts. This used to say `true` with no check.
            consistency_ok: last_consistency.is_some_and(|(_, ok)| ok),
            total_entries: self.entry_counter.load(Ordering::SeqCst),
        }
    }

    /// Perform health check on all regions
    pub async fn health_check(&self) -> HashMap<String, RegionHealthStatus> {
        let mut results = HashMap::new();

        for region_config in self.config.all_regions() {
            let status = self.check_region_health(region_config).await;
            results.insert(region_config.region.clone(), status);

            // Update health tracking
            if let Ok(mut health) = self.health.write() {
                if let Some(region_health) = health.get_mut(&region_config.region) {
                    match status {
                        RegionHealthStatus::Healthy => {
                            region_health.mark_healthy(0.0);
                        }
                        _ => {
                            region_health.mark_unhealthy("Health check failed");
                        }
                    }
                }
            }
        }

        // Check for failover conditions
        self.evaluate_failover().await;

        results
    }

    /// Check health of a single region
    async fn check_region_health(&self, region: &RegionConfig) -> RegionHealthStatus {
        let url = self.build_health_check_url(region);

        let start = std::time::Instant::now();
        match self.client.head(&url).send().await {
            Ok(response) => {
                let latency = start.elapsed().as_millis() as f64;
                if response.status().is_success() || response.status().as_u16() == 404 {
                    // 404 is OK for empty bucket
                    if let Ok(mut health) = self.health.write() {
                        if let Some(h) = health.get_mut(&region.region) {
                            h.mark_healthy(latency);
                        }
                    }
                    RegionHealthStatus::Healthy
                } else if response.status().is_server_error() {
                    RegionHealthStatus::Unhealthy
                } else {
                    RegionHealthStatus::Degraded
                }
            }
            Err(_) => RegionHealthStatus::Unhealthy,
        }
    }

    /// Build health check URL for a region
    fn build_health_check_url(&self, region: &RegionConfig) -> String {
        if let Some(ref endpoint) = region.endpoint_url {
            format!("{}/{}", endpoint, region.bucket)
        } else {
            format!(
                "https://{}.s3.{}.amazonaws.com",
                region.bucket, region.region
            )
        }
    }

    /// Evaluate if failover is needed
    async fn evaluate_failover(&self) {
        if self.config.failover_strategy == FailoverStrategy::Manual {
            return;
        }

        let health = self.get_health_status();
        let current_primary = self.active_primary_region();

        // Check if current primary is unhealthy
        let primary_unhealthy = health
            .get(&current_primary)
            .map(|h| h.status == RegionHealthStatus::Unhealthy)
            .unwrap_or(true);

        if primary_unhealthy {
            // Find best healthy replica
            if let Some(new_primary) = self.find_best_failover_target(&health) {
                self.execute_failover(&new_primary).await;
            } else if self.config.failover_strategy == FailoverStrategy::FailClosed {
                tracing::error!(
                    "All regions unhealthy and failover strategy is FailClosed - writes will fail"
                );
            }
        }
    }

    /// Find the best failover target
    fn find_best_failover_target(&self, health: &HashMap<String, RegionHealth>) -> Option<String> {
        let mut candidates: Vec<_> = self
            .config
            .replicas
            .iter()
            .filter(|r| {
                health
                    .get(&r.region)
                    .map(|h| h.status == RegionHealthStatus::Healthy)
                    .unwrap_or(false)
            })
            .collect();

        // Sort by priority (lower is better)
        candidates.sort_by_key(|r| r.priority);

        candidates.first().map(|r| r.region.clone())
    }

    /// Execute failover to a new primary
    async fn execute_failover(&self, new_primary: &str) {
        tracing::warn!(
            "Executing failover from {} to {}",
            self.active_primary_region(),
            new_primary
        );

        if let Ok(mut active) = self.active_primary.write() {
            *active = new_primary.to_string();
        }
        self.is_failover.store(true, Ordering::SeqCst);

        tracing::info!("Failover complete. New primary: {}", new_primary);
    }

    /// Manually trigger failover to a specific region
    pub async fn manual_failover(&self, target_region: &str) -> Result<(), AuditError> {
        // Verify target region exists and is healthy
        let health = self.get_health_status();
        let target_healthy = health
            .get(target_region)
            .map(|h| h.status != RegionHealthStatus::Unhealthy)
            .unwrap_or(false);

        if !target_healthy {
            return Err(AuditError::BackendNotAvailable(format!(
                "Cannot failover to unhealthy region: {}",
                target_region
            )));
        }

        self.execute_failover(target_region).await;
        Ok(())
    }

    /// Fail back to original primary
    pub async fn failback(&self) -> Result<(), AuditError> {
        if !self.is_in_failover() {
            return Ok(()); // Not in failover state
        }

        let original_primary = self
            .config
            .primary
            .as_ref()
            .map(|r| r.region.clone())
            .ok_or_else(|| {
                AuditError::BackendNotAvailable("No original primary configured".to_string())
            })?;

        // Check if original primary is healthy
        let health = self.get_health_status();
        let primary_healthy = health
            .get(&original_primary)
            .map(|h| h.status == RegionHealthStatus::Healthy)
            .unwrap_or(false);

        if !primary_healthy {
            return Err(AuditError::BackendNotAvailable(format!(
                "Original primary {} is not healthy, cannot failback",
                original_primary
            )));
        }

        if let Ok(mut active) = self.active_primary.write() {
            *active = original_primary;
        }
        self.is_failover.store(false, Ordering::SeqCst);

        tracing::info!("Failback complete. Restored original primary.");
        Ok(())
    }

    /// Uploads entries to one region as a signed `PutObject` and returns
    /// the object's key.
    async fn upload_to_region(
        &self,
        region: &RegionConfig,
        entries: &[AuditEntry],
    ) -> Result<String, AuditError> {
        if entries.is_empty() {
            return Ok(String::new());
        }
        let credentials = Credentials::resolve(
            region.access_key_id.as_deref(),
            region.secret_access_key.as_deref(),
            region.session_token.as_deref(),
        )
        .map_err(|e| super::s3_backend::kept(e, entries.len()))?;

        let object_key = self.generate_object_key(region);
        let body = self.serialize_entries(entries)?;
        let content_type = if self.config.compression {
            "application/gzip"
        } else {
            "application/x-ndjson"
        };
        let mut headers = vec![("content-type", content_type)];
        if region.server_side_encryption {
            match &region.kms_key_id {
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
            endpoint: region.endpoint_url.as_deref(),
            bucket: &region.bucket,
            region: &region.region,
            key: &object_key,
        };
        sigv4::put_object(&self.client, &credentials, &target, body, &headers)
            .await
            .map_err(|e| {
                super::s3_backend::kept(
                    AuditError::BackendNotAvailable(format!("region {}: {e}", region.region)),
                    entries.len(),
                )
            })?;
        Ok(object_key)
    }

    /// Generate object key for a region
    fn generate_object_key(&self, region: &RegionConfig) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let counter = self.object_counter.fetch_add(1, Ordering::Relaxed);
        let date = chrono::Utc::now().format("%Y/%m/%d");
        let extension = if self.config.compression {
            "jsonl.gz"
        } else {
            "jsonl"
        };

        format!(
            "{}{}/audit_{}_{}.{}",
            region.key_prefix, date, timestamp, counter, extension
        )
    }

    /// Serialize entries to JSONL format
    fn serialize_entries(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        use std::io::Write;
        let mut output = Vec::new();

        for entry in entries {
            let json = serde_json::to_string(entry)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            writeln!(output, "{}", json).map_err(AuditError::IoError)?;
        }

        if self.config.compression {
            self.compress_data(&output)
        } else {
            Ok(output)
        }
    }

    /// Compress data using gzip
    fn compress_data(&self, data: &[u8]) -> Result<Vec<u8>, AuditError> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).map_err(AuditError::IoError)?;
        encoder.finish().map_err(AuditError::IoError)
    }

    /// Uploads the buffered entries to the regions the replication mode
    /// requires (every region for active-active, the active primary
    /// otherwise), and empties the buffer only once all of those have them.
    /// With nothing buffered, `Ok` with no keys.
    ///
    /// # Errors
    ///
    /// The first required upload that fails; the entries stay buffered.
    /// In active-active mode a region that stored them may be sent them
    /// again on the next flush, under a new key. Active-active used to
    /// return `Ok` even when every region failed, having dropped the
    /// entries.
    pub async fn flush_async(&self) -> Result<Vec<String>, AuditError> {
        let entries: Vec<AuditEntry> = {
            let buffer = self
                .buffer
                .read()
                .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;
            buffer.clone()
        };

        if entries.is_empty() {
            return Ok(Vec::new());
        }

        // Update last flush time
        if let Ok(mut last_flush) = self.last_flush.write() {
            *last_flush = SystemTime::now();
        }

        let mut uploaded_keys = Vec::new();

        match self.config.replication_mode {
            ReplicationMode::ActiveActive => {
                // Upload to all regions simultaneously
                let regions = self.config.all_regions();
                let mut failure = None;
                for region in regions {
                    match self.upload_to_region(region, &entries).await {
                        Ok(key) => {
                            if !key.is_empty() {
                                uploaded_keys.push(format!("{}:{}", region.region, key));
                            }
                        }
                        Err(e) => {
                            tracing::error!("Failed to upload to region {}: {}", region.region, e);
                            if let Ok(mut health) = self.health.write() {
                                if let Some(h) = health.get_mut(&region.region) {
                                    h.mark_unhealthy(e.to_string());
                                }
                            }
                            failure.get_or_insert(e);
                        }
                    }
                }
                // Every region must hold the entries before they leave the
                // buffer.
                if let Some(e) = failure {
                    return Err(e);
                }
            }
            ReplicationMode::ActivePassive => {
                // Upload to primary first
                let primary_region = self.active_primary_region();
                if let Some(primary_config) = self
                    .config
                    .all_regions()
                    .into_iter()
                    .find(|r| r.region == primary_region)
                {
                    match self.upload_to_region(primary_config, &entries).await {
                        Ok(key) => {
                            if !key.is_empty() {
                                uploaded_keys.push(format!("{}:{}", primary_region, key));
                            }
                        }
                        Err(e) => {
                            tracing::error!(
                                "Failed to upload to primary {}: {}",
                                primary_region,
                                e
                            );
                            // Trigger failover evaluation
                            self.evaluate_failover().await;
                            return Err(e);
                        }
                    }
                } else {
                    return Err(AuditError::BackendNotAvailable(format!(
                        "the active primary region {primary_region} isn't configured"
                    )));
                }
            }
            ReplicationMode::PrimaryOnly => {
                // Upload only to primary
                let primary_region = self.active_primary_region();
                if let Some(primary_config) = self
                    .config
                    .all_regions()
                    .into_iter()
                    .find(|r| r.region == primary_region)
                {
                    let key = self.upload_to_region(primary_config, &entries).await?;
                    if !key.is_empty() {
                        uploaded_keys.push(format!("{}:{}", primary_region, key));
                    }
                } else {
                    return Err(AuditError::BackendNotAvailable(format!(
                        "the active primary region {primary_region} isn't configured"
                    )));
                }
            }
        }

        // Stored where required: drop exactly what was uploaded.
        if let Ok(mut buffer) = self.buffer.write() {
            let stored = entries.len().min(buffer.len());
            buffer.drain(..stored);
        }
        Ok(uploaded_keys)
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

    /// Reads every region back and compares the entries they hold.
    ///
    /// Each region's bucket is listed under its `key_prefix`, and every
    /// object named `audit_*.jsonl` or `audit_*.jsonl.gz` there is read and
    /// parsed. An entry is known by its id; two copies of an id with
    /// different hashes are a conflict, in one region or across regions.
    /// An id that some region holds and another lacks is missing from the
    /// one that lacks it.
    ///
    /// In active-passive and primary-only modes VAK writes only the active
    /// primary, so the replicas hold entries only if S3 replication copies
    /// them; without it they are reported missing. The check reads every
    /// object under each prefix, so its cost grows with the archive.
    ///
    /// # Errors
    ///
    /// [`AuditError::BackendNotAvailable`], naming the region (and object),
    /// if a region can't be listed or read, an object is too large, or an
    /// object isn't gzip or JSONL of audit entries. Nothing is compared
    /// then.
    pub async fn consistency_report(&self) -> Result<ConsistencyReport, AuditError> {
        let mut held: Vec<(String, BTreeMap<u64, String>)> = Vec::new();
        let mut conflicting = BTreeSet::new();
        for region in self.config.all_regions() {
            let mut ids = BTreeMap::new();
            for entry in self.read_region(region).await? {
                match ids.entry(entry.id) {
                    btree_map::Entry::Vacant(slot) => {
                        slot.insert(entry.hash);
                    }
                    btree_map::Entry::Occupied(slot) => {
                        if *slot.get() != entry.hash {
                            conflicting.insert(entry.id);
                        }
                    }
                }
            }
            held.push((region.region.clone(), ids));
        }

        let mut every: BTreeMap<u64, &str> = BTreeMap::new();
        for (_, ids) in &held {
            for (id, hash) in ids {
                match every.entry(*id) {
                    btree_map::Entry::Vacant(slot) => {
                        slot.insert(hash);
                    }
                    btree_map::Entry::Occupied(slot) => {
                        if *slot.get() != hash {
                            conflicting.insert(*id);
                        }
                    }
                }
            }
        }
        let missing = held
            .iter()
            .flat_map(|(region, ids)| {
                every
                    .keys()
                    .filter(|id| !ids.contains_key(id))
                    .map(move |id| (region.clone(), *id))
            })
            .collect();

        Ok(ConsistencyReport {
            entries: held
                .iter()
                .map(|(region, ids)| (region.clone(), ids.len()))
                .collect(),
            missing,
            conflicting: conflicting.into_iter().collect(),
        })
    }

    /// Whether every region holds the same entries, by
    /// [`consistency_report`](Self::consistency_report). The result shows
    /// in [`get_status`](Self::get_status).
    ///
    /// # Errors
    ///
    /// As [`consistency_report`](Self::consistency_report). A check that
    /// fails leaves the last result as it was.
    pub async fn check_consistency(&self) -> Result<bool, AuditError> {
        let consistent = self.consistency_report().await?.is_consistent();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Ok(mut last) = self.last_consistency.write() {
            *last = Some((now, consistent));
        }
        Ok(consistent)
    }

    /// Every entry stored in `region`, in key order.
    async fn read_region(&self, region: &RegionConfig) -> Result<Vec<AuditEntry>, AuditError> {
        let name = &region.region;
        let in_region = |e: AuditError| match e {
            AuditError::BackendNotAvailable(detail) => {
                AuditError::BackendNotAvailable(format!("region {name}: {detail}"))
            }
            other => AuditError::BackendNotAvailable(format!("region {name}: {other}")),
        };
        let credentials = Credentials::resolve(
            region.access_key_id.as_deref(),
            region.secret_access_key.as_deref(),
            region.session_token.as_deref(),
        )
        .map_err(in_region)?;
        let target = |key| ObjectTarget {
            endpoint: region.endpoint_url.as_deref(),
            bucket: &region.bucket,
            region: name,
            key,
        };
        let keys = sigv4::list_objects(&self.client, &credentials, &target(""), &region.key_prefix)
            .await
            .map_err(in_region)?;

        let mut entries = Vec::new();
        for key in keys.iter().filter(|key| is_audit_object(key)) {
            let body =
                sigv4::get_object(&self.client, &credentials, &target(key), MAX_OBJECT_BYTES)
                    .await
                    .map_err(in_region)?;
            let bad = |detail: String| {
                AuditError::BackendNotAvailable(format!("region {name}: object {key}: {detail}"))
            };
            let text = if key.ends_with(".gz") {
                gunzip(&body).map_err(bad)?
            } else {
                body
            };
            let text = String::from_utf8(text).map_err(|_| bad("isn't UTF-8".to_string()))?;
            for (n, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(line)
                    .map_err(|e| bad(format!("line {} isn't an audit entry: {e}", n + 1)))?;
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// The largest archive object a consistency check reads, as stored.
const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// The largest archive object a consistency check reads, decompressed.
const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Whether `key` names an object this backend writes:
/// `…/audit_*.jsonl` or `…/audit_*.jsonl.gz`.
fn is_audit_object(key: &str) -> bool {
    let name = key.rsplit('/').next().unwrap_or(key);
    name.starts_with("audit_") && (name.ends_with(".jsonl") || name.ends_with(".jsonl.gz"))
}

/// `data` gunzipped, refused past [`MAX_DECOMPRESSED_BYTES`].
fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("isn't gzip: {e}"))?;
    if out.len() as u64 > MAX_DECOMPRESSED_BYTES {
        return Err(format!(
            "is larger than {MAX_DECOMPRESSED_BYTES} bytes decompressed"
        ));
    }
    Ok(out)
}

/// What [`MultiRegionS3Backend::consistency_report`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyReport {
    /// Distinct entries read from each region, by region name.
    pub entries: BTreeMap<String, usize>,
    /// Entries a region lacks that another holds, as (region, entry id).
    pub missing: Vec<(String, u64)>,
    /// Ids stored with different hashes, in one region or across regions.
    pub conflicting: Vec<u64>,
}

impl ConsistencyReport {
    /// Whether no entry is missing or conflicting.
    pub fn is_consistent(&self) -> bool {
        self.missing.is_empty() && self.conflicting.is_empty()
    }
}

impl std::fmt::Debug for MultiRegionS3Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiRegionS3Backend")
            .field("replication_mode", &self.config.replication_mode)
            .field("active_primary", &self.active_primary_region())
            .field("is_failover", &self.is_in_failover())
            .field("regions", &self.config.all_regions().len())
            .finish()
    }
}

impl AuditBackend for MultiRegionS3Backend {
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        // Add to buffer
        {
            let mut buffer = self
                .buffer
                .write()
                .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;
            buffer.push(entry.clone());
        }

        // Add to local cache
        self.add_to_cache(entry);
        self.entry_counter.fetch_add(1, Ordering::SeqCst);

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
        if let Ok(buffer) = self.buffer.read() {
            if let Some(entry) = buffer.last() {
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

    /// Uploads what is buffered, as [`MultiRegionS3Backend::flush_async`],
    /// and is `Ok` only if every region the replication mode requires
    /// stored it. Blocks as `S3AuditBackend`'s flush does.
    fn flush(&mut self) -> Result<(), AuditError> {
        let pending = self
            .buffer
            .read()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?
            .len();
        if pending == 0 {
            return Ok(());
        }
        super::s3_backend::block_on(self.flush_async()).map(|_| ())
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

// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::sigv4::fake_s3::FakeS3;
    use crate::audit::AuditDecision;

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
    fn test_multi_region_config_builder() {
        let config = MultiRegionConfig::new()
            .with_primary_region("us-east-1", "primary-bucket")
            .with_replica_region("us-west-2", "replica-bucket-1")
            .with_replica_region("eu-west-1", "replica-bucket-2")
            .with_replication_mode(ReplicationMode::ActiveActive)
            .with_failover_strategy(FailoverStrategy::Automatic);

        assert!(config.primary.is_some());
        assert_eq!(config.replicas.len(), 2);
        assert_eq!(config.replication_mode, ReplicationMode::ActiveActive);
        assert_eq!(config.failover_strategy, FailoverStrategy::Automatic);
    }

    #[test]
    fn test_config_validation() {
        // Missing primary should fail
        let config = MultiRegionConfig::new().with_replica_region("us-west-2", "replica-bucket");

        assert!(config.validate().is_err());

        // Valid config
        let config = MultiRegionConfig::new().with_primary_region("us-east-1", "primary-bucket");

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_region_health() {
        let mut health = RegionHealth::healthy("us-east-1");
        assert_eq!(health.status, RegionHealthStatus::Healthy);
        assert_eq!(health.consecutive_failures, 0);

        health.mark_unhealthy("Connection refused");
        assert_eq!(health.status, RegionHealthStatus::Unhealthy);
        assert_eq!(health.consecutive_failures, 1);

        health.mark_healthy(50.0);
        assert_eq!(health.status, RegionHealthStatus::Healthy);
        assert_eq!(health.consecutive_failures, 0);
    }

    #[tokio::test]
    async fn test_multi_region_backend_creation() {
        let config = MultiRegionConfig::new()
            .with_primary_region("us-east-1", "test-bucket")
            .with_batch_size(100);

        let backend = MultiRegionS3Backend::new(config).await;
        assert!(backend.is_ok());

        let backend = backend.unwrap();
        assert_eq!(backend.active_primary_region(), "us-east-1");
        assert!(!backend.is_in_failover());
    }

    #[tokio::test]
    async fn test_buffer_and_cache() {
        let config = MultiRegionConfig::new()
            .with_primary_region("us-east-1", "test-bucket")
            .with_batch_size(100);

        let mut backend = MultiRegionS3Backend::new(config).await.unwrap();

        // Add entries
        for i in 0..10 {
            let entry = create_test_entry(i, "agent-test");
            backend.append(&entry).unwrap();
        }

        // Should be in buffer/cache
        assert_eq!(backend.count().unwrap(), 10);

        // Query should return entries
        let all = backend.load_all().unwrap();
        assert_eq!(all.len(), 10);

        // Query by agent
        let agent_entries = backend.get_by_agent("agent-test").unwrap();
        assert_eq!(agent_entries.len(), 10);
    }

    #[tokio::test]
    async fn test_manual_failover() {
        let config = MultiRegionConfig::new()
            .with_primary_region("us-east-1", "primary-bucket")
            .with_replica_region("us-west-2", "replica-bucket")
            .with_failover_strategy(FailoverStrategy::Manual);

        let backend = MultiRegionS3Backend::new(config).await.unwrap();

        assert_eq!(backend.active_primary_region(), "us-east-1");
        assert!(!backend.is_in_failover());

        // Manual failover
        backend.manual_failover("us-west-2").await.unwrap();

        assert_eq!(backend.active_primary_region(), "us-west-2");
        assert!(backend.is_in_failover());

        // Failback (will fail because we haven't done health checks)
        // In real scenario, health check would mark us-east-1 as healthy
    }

    #[test]
    fn test_find_best_failover_target() {
        let config = MultiRegionConfig::new()
            .with_primary_region("us-east-1", "primary-bucket")
            .with_replica_region("us-west-2", "replica-bucket-1")
            .with_replica_region("eu-west-1", "replica-bucket-2");

        let mut health = HashMap::new();
        health.insert("us-east-1".to_string(), RegionHealth::healthy("us-east-1"));

        let us_west = RegionHealth::healthy("us-west-2");
        health.insert("us-west-2".to_string(), us_west.clone());

        let mut eu_west = RegionHealth::healthy("eu-west-1");
        eu_west.mark_unhealthy("Connection refused");
        health.insert("eu-west-1".to_string(), eu_west);

        // Create backend to use find_best_failover_target
        let backend_future = MultiRegionS3Backend::new(config);
        let backend = tokio_test::block_on(backend_future).unwrap();

        let target = backend.find_best_failover_target(&health);
        assert_eq!(target, Some("us-west-2".to_string()));
    }

    #[test]
    fn test_replication_modes() {
        assert_eq!(ReplicationMode::default(), ReplicationMode::ActivePassive);

        let active_active = ReplicationMode::ActiveActive;
        let active_passive = ReplicationMode::ActivePassive;
        let primary_only = ReplicationMode::PrimaryOnly;

        assert_ne!(active_active, active_passive);
        assert_ne!(active_passive, primary_only);
    }

    async fn buffered(mode: ReplicationMode, entries: u64) -> MultiRegionS3Backend {
        // Endpoints that refuse every connection.
        let region = |name: &str, bucket: &str| {
            RegionConfig::new(name, bucket)
                .with_endpoint("http://127.0.0.1:1")
                .with_credentials("AKIDTEST", "secret")
        };
        let mut config = MultiRegionConfig::new().with_replication_mode(mode);
        config.primary = Some(region("us-east-1", "primary"));
        config.replicas = vec![region("eu-west-1", "replica")];
        let mut backend = MultiRegionS3Backend::new(config).await.unwrap();
        for i in 0..entries {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend
    }

    #[tokio::test]
    async fn test_a_flush_fails_and_keeps_the_entries_in_every_mode() {
        // Active-active used to report success even when every region
        // failed, having dropped the entries; and every upload was
        // simulated.
        for mode in [
            ReplicationMode::ActiveActive,
            ReplicationMode::ActivePassive,
            ReplicationMode::PrimaryOnly,
        ] {
            let backend = buffered(mode, 3).await;
            let err = backend.flush_async().await.unwrap_err();
            assert!(err.to_string().contains("not stored"), "{mode:?}: {err}");
            assert_eq!(
                backend.buffer.read().unwrap().len(),
                3,
                "{mode:?}: nothing was dropped"
            );
            assert!(buffered(mode, 0)
                .await
                .flush_async()
                .await
                .unwrap()
                .is_empty());
        }
    }

    async fn at(mode: ReplicationMode, primary: &str, replica: &str) -> MultiRegionS3Backend {
        let region = |name: &str, bucket: &str, endpoint: &str| {
            RegionConfig::new(name, bucket)
                .with_endpoint(endpoint)
                .with_credentials("AKIDTEST", "s3cr3t")
        };
        let mut config = MultiRegionConfig::new().with_replication_mode(mode);
        config.primary = Some(region("us-east-1", "primary", primary));
        config.replicas = vec![region("eu-west-1", "replica", replica)];
        let mut backend = MultiRegionS3Backend::new(config).await.unwrap();
        for i in 0..2 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_active_active_stores_a_signed_object_in_every_region() {
        use crate::audit::s3_backend::tests::s3_stand_in;
        let (primary, primary_got) = s3_stand_in("200 OK").await;
        let (replica, replica_got) = s3_stand_in("200 OK").await;
        let backend = at(ReplicationMode::ActiveActive, &primary, &replica).await;

        let keys = backend.flush_async().await.unwrap();
        let (primary_got, replica_got) = (primary_got.await.unwrap(), replica_got.await.unwrap());
        assert_eq!(keys.len(), 2, "{keys:?}");
        for (got, bucket, region) in [
            (primary_got, "primary", "us-east-1"),
            (replica_got, "replica", "eu-west-1"),
        ] {
            assert!(
                got.request_line.starts_with(&format!("PUT /{bucket}/")),
                "{}",
                got.request_line
            );
            let auth = got.header("authorization");
            assert!(
                auth.contains(&format!("/{region}/s3/aws4_request")),
                "{auth}"
            );
            assert_eq!(
                got.header("x-amz-content-sha256"),
                sigv4::sha256_hex(&got.body)
            );
        }
        assert!(backend.buffer.read().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_active_active_keeps_the_entries_when_one_region_refuses() {
        use crate::audit::s3_backend::tests::s3_stand_in;
        let (primary, primary_got) = s3_stand_in("200 OK").await;
        let (replica, replica_got) = s3_stand_in("500 Internal Server Error").await;
        let backend = at(ReplicationMode::ActiveActive, &primary, &replica).await;

        let err = backend.flush_async().await.unwrap_err();
        primary_got.await.unwrap();
        replica_got.await.unwrap();
        assert!(err.to_string().contains("eu-west-1"), "{err}");
        assert!(err.to_string().contains("500"), "{err}");
        assert_eq!(backend.buffer.read().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn test_a_sync_flush_and_the_consistency_check_fail_closed() {
        let mut backend = buffered(ReplicationMode::ActiveActive, 1).await;
        assert!(backend.flush().is_err());
        assert!(buffered(ReplicationMode::ActiveActive, 0)
            .await
            .flush()
            .is_ok());
        let err = backend.check_consistency().await.unwrap_err();
        assert!(
            err.to_string().contains("region us-east-1"),
            "an unreachable region fails the check; it used to answer Ok(true) \
             without reading any region: {err}"
        );
        let _ = backend.flush_async().await;
        let status = backend.get_status();
        assert_eq!(status.active_primary, "us-east-1");
        assert!(!status.consistency_ok, "no check has passed");
        assert_eq!(status.total_entries, 1, "entries, not object keys");
        assert!(format!("{backend:?}").contains("us-east-1"));
    }

    #[tokio::test]
    async fn test_an_unhealthy_region_moves_to_a_failover() {
        let backend = buffered(ReplicationMode::ActivePassive, 0).await;
        if let Ok(mut health) = backend.health.write() {
            health.get_mut("us-east-1").unwrap().mark_unhealthy("down");
        }
        backend.evaluate_failover().await;
        assert!(backend.is_in_failover());
        assert_eq!(backend.active_primary_region(), "eu-west-1");

        // Failback waits for the original primary.
        assert!(backend.failback().await.is_err());
        if let Ok(mut health) = backend.health.write() {
            health.get_mut("us-east-1").unwrap().mark_healthy(1.0);
        }
        backend.failback().await.unwrap();
        assert!(!backend.is_in_failover());
        assert_eq!(backend.active_primary_region(), "us-east-1");
    }

    async fn on_fake_s3(mode: ReplicationMode) -> (MultiRegionS3Backend, FakeS3, FakeS3) {
        let (primary, replica) = (FakeS3::start(2).await, FakeS3::start(2).await);
        let mut backend = at(mode, &primary.endpoint, &replica.endpoint).await;
        for i in 2..5 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        (backend, primary, replica)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_regions_that_hold_the_same_entries_are_consistent() {
        let (backend, primary, replica) = on_fake_s3(ReplicationMode::ActiveActive).await;
        backend.flush_async().await.unwrap();
        // A second flush, so a listing spans more than one page.
        let mut backend = backend;
        for i in 5..9 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend.flush_async().await.unwrap();
        // Other objects, under the prefix or not, are left alone.
        primary.put(
            "primary",
            "audit-logs/notes.txt",
            b"not an archive".to_vec(),
        );
        primary.put("primary", "elsewhere/audit_1_1.jsonl", b"not read".to_vec());
        assert!(!backend.get_status().consistency_ok, "no check has run");

        let report = backend.consistency_report().await.unwrap();
        assert!(report.is_consistent(), "{report:?}");
        assert_eq!(report.entries["us-east-1"], 9);
        assert_eq!(report.entries["eu-west-1"], 9);
        assert!(backend.check_consistency().await.unwrap());
        let status = backend.get_status();
        assert!(status.consistency_ok);
        assert!(status.last_consistency_check.is_some());
        assert_eq!(replica.keys("replica").len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_a_region_missing_an_object_or_holding_another_hash_is_reported() {
        let (backend, primary, replica) = on_fake_s3(ReplicationMode::ActiveActive).await;
        backend.flush_async().await.unwrap();
        let key = replica.keys("replica").remove(0);
        replica.remove("replica", &key);
        let report = backend.consistency_report().await.unwrap();
        assert!(!report.is_consistent());
        assert_eq!(report.entries["eu-west-1"], 0);
        let missing: Vec<u64> = report.missing.iter().map(|(_, id)| *id).collect();
        assert_eq!(missing, [0, 1, 2, 3, 4]);
        assert!(report
            .missing
            .iter()
            .all(|(region, _)| region == "eu-west-1"));
        assert!(!backend.check_consistency().await.unwrap());
        assert!(!backend.get_status().consistency_ok);

        // Put a copy back with one entry's hash changed.
        let key = primary.keys("primary").remove(0);
        let text = gunzip(&primary.get("primary", &key).unwrap()).unwrap();
        let text = String::from_utf8(text).unwrap().replace("hash_3", "forged");
        replica.put("replica", "audit-logs/audit_copy.jsonl", text.into_bytes());
        let report = backend.consistency_report().await.unwrap();
        assert_eq!(report.conflicting, [3]);
        assert!(report.missing.is_empty(), "{report:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_replicas_vak_does_not_write_show_as_missing() {
        let (backend, _primary, replica) = on_fake_s3(ReplicationMode::PrimaryOnly).await;
        backend.flush_async().await.unwrap();
        assert!(replica.keys("replica").is_empty());
        let report = backend.consistency_report().await.unwrap();
        assert_eq!(report.missing.len(), 5, "{report:?}");
        assert!(!backend.check_consistency().await.unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_an_unreadable_object_fails_the_check_and_names_it() {
        let (backend, _primary, replica) = on_fake_s3(ReplicationMode::ActiveActive).await;
        backend.flush_async().await.unwrap();
        backend.check_consistency().await.unwrap();
        replica.put(
            "replica",
            "audit-logs/audit_bad.jsonl.gz",
            b"not gzip".to_vec(),
        );
        let err = backend.check_consistency().await.unwrap_err().to_string();
        assert!(err.contains("region eu-west-1"), "{err}");
        assert!(err.contains("audit_bad.jsonl.gz"), "{err}");
        assert!(
            backend.get_status().consistency_ok,
            "a check that fails leaves the last result"
        );
        replica.remove("replica", "audit-logs/audit_bad.jsonl.gz");
        replica.put(
            "replica",
            "audit-logs/audit_text.jsonl",
            b"{\"id\": 1}\n".to_vec(),
        );
        let err = backend.consistency_report().await.unwrap_err().to_string();
        assert!(
            err.contains("audit_text.jsonl") && err.contains("line 1"),
            "{err}"
        );
    }

    #[test]
    fn test_only_archive_objects_are_read_and_gzip_is_capped() {
        assert!(is_audit_object("logs/2026/12/12/audit_1_0.jsonl.gz"));
        assert!(is_audit_object("audit_1_0.jsonl"));
        assert!(!is_audit_object("logs/notes.jsonl"));
        assert!(!is_audit_object("logs/audit_1_0.json"));
        assert!(!is_audit_object("logs/audit_1/other.jsonl"));
        assert!(gunzip(b"plain").is_err());
    }

    /// Against a real S3-compatible server: CI's `s3-compat` job runs
    /// RustFS and sets `VAK_S3_TEST_ENDPOINT`, `VAK_S3_TEST_ACCESS_KEY` and
    /// `VAK_S3_TEST_SECRET_KEY`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs an S3-compatible server; CI's s3-compat job runs one"]
    async fn test_against_an_s3_compatible_server() {
        let var = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| panic!("{name} names the server to test"))
        };
        let (endpoint, id, secret) = (
            var("VAK_S3_TEST_ENDPOINT"),
            var("VAK_S3_TEST_ACCESS_KEY"),
            var("VAK_S3_TEST_SECRET_KEY"),
        );
        let run = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let (primary_bucket, replica_bucket) =
            (format!("vak-primary-{run}"), format!("vak-replica-{run}"));
        let client = reqwest::Client::new();
        let credentials = Credentials::resolve(Some(&id), Some(&secret), None).unwrap();
        for (bucket, region) in [
            (&primary_bucket, "us-east-1"),
            (&replica_bucket, "eu-west-1"),
        ] {
            let target = ObjectTarget {
                endpoint: Some(&endpoint),
                bucket,
                region,
                key: "",
            };
            sigv4::create_bucket(&client, &credentials, &target)
                .await
                .unwrap();
        }

        let region = |name: &str, bucket: &str| {
            RegionConfig::new(name, bucket)
                .with_endpoint(&endpoint)
                .with_credentials(&id, &secret)
        };
        let mut config = MultiRegionConfig::new()
            .with_replication_mode(ReplicationMode::ActiveActive)
            .with_batch_size(1000);
        config.primary = Some(region("us-east-1", &primary_bucket));
        config.replicas = vec![region("eu-west-1", &replica_bucket)];
        let mut backend = MultiRegionS3Backend::new(config).await.unwrap();
        for i in 0..3 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        let keys = backend.flush_async().await.unwrap();
        assert_eq!(keys.len(), 2, "{keys:?}");
        for i in 3..6 {
            backend.append(&create_test_entry(i, "agent")).unwrap();
        }
        backend.flush_async().await.unwrap();

        let report = backend.consistency_report().await.unwrap();
        assert!(report.is_consistent(), "{report:?}");
        assert_eq!(report.entries["us-east-1"], 6);
        assert_eq!(report.entries["eu-west-1"], 6);
        assert!(backend.check_consistency().await.unwrap());

        // One object, read straight back, holds the entries as written.
        // Flushes report keys as `region:key`.
        let key = keys
            .iter()
            .find_map(|key| key.strip_prefix("us-east-1:"))
            .unwrap();
        let target = ObjectTarget {
            endpoint: Some(&endpoint),
            bucket: &primary_bucket,
            region: "us-east-1",
            key,
        };
        let body = sigv4::get_object(&client, &credentials, &target, 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8(gunzip(&body).unwrap()).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(text.contains("hash_2"));
    }
}
