//! Cryptographic Audit Logging Module
//!
//! **The kernel's audit trail is not here.** Every request mediated by
//! [`Kernel::execute`](crate::kernel::Kernel::execute) is recorded through the
//! [`AuditLog`](crate::kernel::AuditLog) port, whose adapters live in
//! [`crate::kernel::audit_log`] and build on [`transparency`] (an RFC 9162
//! Merkle tree with inclusion and consistency proofs). That is the one audit
//! path for mediated actions (`docs/adr/0007`).
//!
//! This module provides that tree, and [`AuditLogger`]: a standalone
//! hash-chained event log for applications that record their own events
//! outside the kernel. Its entry hash covers every field, length-prefixed
//! ([`entry_hash`]); `log` returns an error when an entry can't be stored.
//!
//! # Features
//! - Hash-chained audit entries for tamper detection
//! - Pluggable storage backends (memory, file, database)
//! - Ed25519 signing for non-repudiation (Issue #51)
//! - Chain verification and integrity checks
//! - SQLite backend for queryable storage (Issue #4)
//! - S3 and multi-region backends: buffering, batching and failover only.
//!   Uploads aren't implemented, so their flushes fail and keep the buffer
//!   (finding K12)
//! - Real-time streaming for live monitoring
//! - Flight recorder for shadow mode (#43)
//!
//! # Example
//!
//! ```rust,no_run
//! use vak::audit::{AuditLogger, AuditDecision, AuditBackend, FileAuditBackend};
//!
//! # fn main() -> Result<(), vak::audit::AuditError> {
//! // Create with file-based persistence
//! let backend = FileAuditBackend::new("/var/log/vak/audit")?;
//! let mut logger = AuditLogger::with_backend(Box::new(backend))?;
//!
//! // Fails if the entry couldn't be stored.
//! logger.log("agent-1", "read", "/data/file.txt", AuditDecision::Allowed)?;
//! # Ok(())
//! # }
//! ```

pub mod flight_recorder;
pub mod graphql;
pub mod multi_region;
pub mod otel;
pub mod replay;
pub mod s3_backend;
mod sigv4;
pub mod streaming;
pub mod transparency;

// Re-export GraphQL/Query API types (OBS-004)
pub use graphql::{
    AuditLogEntry as GqlAuditLogEntry, AuditQueryEngine, AuditStats as GqlAuditStats,
    ChainVerificationResult as GqlChainVerificationResult, PolicyDecisionEntry,
    PolicyDecisionResult, QueryError, QueryRequest, QueryResponse, QueryResult, SortOrder,
};

// Re-export cryptographic replay types (OBS-002)
pub use replay::{
    ActiveReplay, LogMetadata, ReplayConfig, ReplayError, ReplayReport, ReplayResult,
    ReplaySession, ReplayStep, ReplayVerifier, ReplayedResult, StepComparison,
};

// Re-export OpenTelemetry tracing types (OBS-001)
pub use otel::{
    traced_operation, AttributeValue, OtlpExporter, Span as OtelSpan,
    SpanContext as OtelSpanContext, SpanEvent, SpanKind, SpanLink, SpanStatus, TraceContext,
    TracerStats, TracingConfig, TracingError, TracingResult, VakTracer,
};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// A fresh Ed25519 key from the operating system's random source.
///
/// ed25519-dalek 3 takes a `rand_core` 0.10 RNG while this crate uses
/// `rand` 0.8, so the key is built from 32 random bytes instead.
pub fn generate_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
use std::time::{SystemTime, UNIX_EPOCH};

// Audit Entry Types

/// Represents a single audit log entry with cryptographic chaining
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique identifier for this entry
    pub id: u64,
    /// Unix timestamp when the entry was created
    pub timestamp: u64,
    /// ID of the agent that performed the action
    pub agent_id: String,
    /// The action that was performed
    pub action: String,
    /// The resource that was accessed
    pub resource: String,
    /// The decision outcome
    pub decision: AuditDecision,
    /// SHA-256 hash of this entry
    pub hash: String,
    /// Hash of the previous entry (chain linkage)
    pub prev_hash: String,
    /// Optional ed25519 signature for non-repudiation (Issue #51)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Optional metadata for extensibility
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

/// Decision outcome for an audited action
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AuditDecision {
    /// Action was allowed
    Allowed,
    /// Action was denied
    Denied,
    /// An error occurred during evaluation
    Error(String),
}

impl std::fmt::Display for AuditDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditDecision::Allowed => write!(f, "ALLOWED"),
            AuditDecision::Denied => write!(f, "DENIED"),
            AuditDecision::Error(msg) => write!(f, "ERROR: {}", msg),
        }
    }
}

// Audit Backend Trait (Issue #3)

/// Trait for audit storage backends
///
/// Allows pluggable persistence for audit logs:
/// - Memory (default, for testing)
/// - File (append-only log files)
/// - Database (SQLite for queries)
/// - S3 (buffers only; uploads aren't implemented, finding K12)
pub trait AuditBackend: Send + Sync + std::fmt::Debug {
    /// Append an entry to the audit log
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError>;

    /// Load all entries from storage (for chain verification)
    fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError>;

    /// Get the last entry (for chain continuation)
    fn get_last(&self) -> Result<Option<AuditEntry>, AuditError>;

    /// Get entry count
    fn count(&self) -> Result<u64, AuditError>;

    /// Flush buffered entries to storage
    fn flush(&mut self) -> Result<(), AuditError>;

    /// Get entries by agent ID
    fn get_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError>;

    /// Get entries in a time range
    fn get_by_time_range(&self, start: u64, end: u64) -> Result<Vec<AuditEntry>, AuditError>;

    /// Iterate over all entries (streaming)
    fn for_each_entry(
        &self,
        f: &mut dyn FnMut(&AuditEntry) -> Result<(), AuditError>,
    ) -> Result<(), AuditError>;

    /// Get entry by ID
    fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError>;

    /// Evict the oldest N entries from the backend (Issue #20)
    ///
    /// Backends that don't support in-place eviction should return an error.
    fn evict_oldest(&mut self, _count: usize) -> Result<(), AuditError> {
        Err(AuditError::BackendError(
            "Eviction not supported by this backend".to_string(),
        ))
    }
}

/// Errors that can occur in audit operations
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// I/O error
    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    /// Serialization error
    #[error("Serialization error: {0}")]
    SerializationError(String),

    /// Backend not available
    #[error("Backend not available: {0}")]
    BackendNotAvailable(String),

    /// Chain verification failed
    #[error("Chain verification failed: {0}")]
    ChainVerificationFailed(String),

    /// Backend operation error (Issue #20)
    #[error("Backend error: {0}")]
    BackendError(String),
}

// Memory Backend (Default)

/// In-memory audit backend (for testing and development)
#[derive(Debug, Default)]
pub struct MemoryAuditBackend {
    entries: Vec<AuditEntry>,
}

impl MemoryAuditBackend {
    /// Create a new memory backend
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl AuditBackend for MemoryAuditBackend {
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        self.entries.push(entry.clone());
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError> {
        Ok(self.entries.clone())
    }

    fn get_last(&self) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.last().cloned())
    }

    fn count(&self) -> Result<u64, AuditError> {
        Ok(self.entries.len() as u64)
    }

    fn flush(&mut self) -> Result<(), AuditError> {
        Ok(()) // No-op for memory
    }

    fn get_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError> {
        Ok(self
            .entries
            .iter()
            .filter(|e| e.agent_id == agent_id)
            .cloned()
            .collect())
    }

    fn get_by_time_range(&self, start: u64, end: u64) -> Result<Vec<AuditEntry>, AuditError> {
        Ok(self
            .entries
            .iter()
            .filter(|e| e.timestamp >= start && e.timestamp <= end)
            .cloned()
            .collect())
    }

    fn for_each_entry(
        &self,
        f: &mut dyn FnMut(&AuditEntry) -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        for entry in &self.entries {
            f(entry)?;
        }
        Ok(())
    }

    fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.iter().find(|e| e.id == id).cloned())
    }

    fn evict_oldest(&mut self, count: usize) -> Result<(), AuditError> {
        let drain_count = std::cmp::min(count, self.entries.len());
        self.entries.drain(..drain_count);
        Ok(())
    }
}

/// File-based audit backend with append-only storage
///
/// Stores audit entries as JSONL (JSON Lines) for efficient appending
/// and streaming reads. Supports log rotation via file naming.
#[derive(Debug)]
pub struct FileAuditBackend {
    /// Directory for audit log files
    log_dir: PathBuf,
    /// Current log file path
    current_file: PathBuf,
    /// File handle for appending
    file_handle: Option<File>,
    /// Cached entry count
    entry_count: u64,
}

impl FileAuditBackend {
    /// Create a new file-based audit backend
    ///
    /// # Arguments
    /// * `log_dir` - Directory to store audit log files
    ///
    /// # Returns
    /// * New backend instance or error if directory cannot be created
    pub fn new(log_dir: impl AsRef<Path>) -> Result<Self, AuditError> {
        let log_dir = log_dir.as_ref().to_path_buf();

        // Create directory if needed
        if !log_dir.exists() {
            fs::create_dir_all(&log_dir)?;
        }

        let current_file = log_dir.join("audit.jsonl");

        // Count existing entries: non-blank lines, as every reader skips
        // blank ones.
        let entry_count = if current_file.exists() {
            let file = File::open(&current_file)?;
            let mut count = 0u64;
            for line in BufReader::new(file).lines() {
                if !line?.trim().is_empty() {
                    count += 1;
                }
            }
            count
        } else {
            0
        };

        Ok(Self {
            log_dir,
            current_file,
            file_handle: None,
            entry_count,
        })
    }

    /// Get or create the file handle
    fn get_file_handle(&mut self) -> Result<&mut File, AuditError> {
        if self.file_handle.is_none() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.current_file)?;
            self.file_handle = Some(file);
        }
        self.file_handle.as_mut().ok_or_else(|| {
            AuditError::BackendNotAvailable("File handle failed to initialize".to_string())
        })
    }

    /// Moves the current log aside as `audit_<unix seconds>.jsonl` and starts
    /// a new one. Returns the rotated file's path.
    ///
    /// A rotated file is never overwritten: if the name is taken, as by a
    /// second rotation in the same second, `_1`, `_2`, ... is appended. It
    /// used to rename over the earlier file, losing it.
    ///
    /// # Errors
    ///
    /// The rename fails.
    pub fn rotate(&mut self) -> Result<PathBuf, AuditError> {
        // Close current file
        self.file_handle = None;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut rotated_path = self.log_dir.join(format!("audit_{timestamp}.jsonl"));
        let mut suffix = 0u32;
        while rotated_path.exists() {
            suffix += 1;
            rotated_path = self
                .log_dir
                .join(format!("audit_{timestamp}_{suffix}.jsonl"));
        }

        if self.current_file.exists() {
            fs::rename(&self.current_file, &rotated_path)?;
        }

        // Reset counter
        self.entry_count = 0;

        Ok(rotated_path)
    }
}

impl AuditBackend for FileAuditBackend {
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        let json = serde_json::to_string(entry)
            .map_err(|e| AuditError::SerializationError(e.to_string()))?;

        let file = self.get_file_handle()?;
        writeln!(file, "{}", json)?;

        self.entry_count += 1;
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError> {
        if !self.current_file.exists() {
            return Ok(Vec::new());
        }

        let file = File::open(&self.current_file)?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            entries.push(entry);
        }

        Ok(entries)
    }

    fn get_last(&self) -> Result<Option<AuditEntry>, AuditError> {
        if !self.current_file.exists() {
            return Ok(None);
        }

        let file = File::open(&self.current_file)?;
        let reader = BufReader::new(file);
        let mut last_entry = None;

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            last_entry = Some(entry);
        }

        Ok(last_entry)
    }

    fn count(&self) -> Result<u64, AuditError> {
        Ok(self.entry_count)
    }

    fn flush(&mut self) -> Result<(), AuditError> {
        if let Some(ref mut file) = self.file_handle {
            file.sync_all()?;
        }
        Ok(())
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
        if !self.current_file.exists() {
            return Ok(());
        }

        let file = File::open(&self.current_file)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            f(&entry)?;
        }
        Ok(())
    }

    fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
        if !self.current_file.exists() {
            return Ok(None);
        }

        let file = File::open(&self.current_file)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            // Optimization: check ID string before parsing? Maybe unsafe if format changes.
            // Just parse for correctness.
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| AuditError::SerializationError(e.to_string()))?;
            if entry.id == id {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

// SQLite Backend (Issue #4 - Queryable Persistent Storage)

/// SQLite-based audit backend with full queryability
///
/// Provides persistent, queryable storage for audit logs with:
/// - ACID transactions
/// - Efficient queries by agent, time range, action, decision
/// - Automatic schema migrations
/// - Index optimization for common queries
#[derive(Debug)]
pub struct SqliteAuditBackend {
    /// SQLite connection (wrapped in Mutex for thread safety)
    conn: Mutex<Connection>,
    /// Cached entry count
    entry_count: u64,
}

impl SqliteAuditBackend {
    /// SQL schema for audit_logs table
    const SCHEMA: &'static str = r#"
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY,
            timestamp INTEGER NOT NULL,
            agent_id TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            decision TEXT NOT NULL,
            hash TEXT NOT NULL UNIQUE,
            prev_hash TEXT NOT NULL,
            signature TEXT,
            metadata TEXT
        );
        
        CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_logs(agent_id, timestamp);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
        CREATE INDEX IF NOT EXISTS idx_audit_hash ON audit_logs(hash);
    "#;

    /// Create a new SQLite backend at the given path
    ///
    /// # Arguments
    /// * `db_path` - Path to the SQLite database file
    ///
    /// # Returns
    /// * New backend instance or error if database cannot be opened
    pub fn new(db_path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let db_path = db_path.as_ref();

        // Create parent directory if needed
        if let Some(parent) = db_path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(db_path)
            .map_err(|e| AuditError::BackendNotAvailable(format!("SQLite: {}", e)))?;

        // Initialize schema
        conn.execute_batch(Self::SCHEMA)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Schema init: {}", e)))?;

        // Get entry count
        let entry_count: u64 = conn
            .query_row("SELECT COUNT(*) FROM audit_logs", [], |row| row.get(0))
            .map_err(|e| AuditError::BackendNotAvailable(format!("Count query: {}", e)))?;

        Ok(Self {
            conn: Mutex::new(conn),
            entry_count,
        })
    }

    /// Create an in-memory SQLite backend (for testing)
    pub fn in_memory() -> Result<Self, AuditError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| AuditError::BackendNotAvailable(format!("SQLite in-memory: {}", e)))?;

        conn.execute_batch(Self::SCHEMA)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Schema init: {}", e)))?;

        Ok(Self {
            conn: Mutex::new(conn),
            entry_count: 0,
        })
    }

    /// Get entries by action type
    pub fn get_by_action(&self, action: &str) -> Result<Vec<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs WHERE action = ? ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let entries = stmt
            .query_map(params![action], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;

        Ok(entries)
    }

    /// Get entries by decision type
    pub fn get_by_decision(&self, decision: &AuditDecision) -> Result<Vec<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let decision_str = decision.to_string();
        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs WHERE decision = ? ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let entries = stmt
            .query_map(params![decision_str], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;

        Ok(entries)
    }

    /// Helper to convert a database row to an AuditEntry
    fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
        let decision_str: String = row.get(5)?;
        let decision = match decision_str.as_str() {
            "ALLOWED" => AuditDecision::Allowed,
            "DENIED" => AuditDecision::Denied,
            s if s.starts_with("ERROR: ") => AuditDecision::Error(s[7..].to_string()),
            _ => AuditDecision::Error(format!("Unknown decision: {}", decision_str)),
        };

        let metadata_str: Option<String> = row.get(9)?;
        let metadata = metadata_str.and_then(|s| serde_json::from_str(&s).ok());

        Ok(AuditEntry {
            id: row.get(0)?,
            timestamp: row.get(1)?,
            agent_id: row.get(2)?,
            action: row.get(3)?,
            resource: row.get(4)?,
            decision,
            hash: row.get(6)?,
            prev_hash: row.get(7)?,
            signature: row.get(8)?,
            metadata,
        })
    }
}

impl AuditBackend for SqliteAuditBackend {
    fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let metadata_str = entry
            .metadata
            .as_ref()
            .map(|m| serde_json::to_string(m).unwrap_or_default());

        conn.execute(
            "INSERT INTO audit_logs (id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.id,
                entry.timestamp,
                entry.agent_id,
                entry.action,
                entry.resource,
                entry.decision.to_string(),
                entry.hash,
                entry.prev_hash,
                entry.signature,
                metadata_str,
            ],
        ).map_err(|e| AuditError::BackendNotAvailable(format!("Insert: {}", e)))?;

        self.entry_count += 1;
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let entries = stmt
            .query_map([], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;

        Ok(entries)
    }

    fn get_last(&self) -> Result<Option<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs ORDER BY id DESC LIMIT 1")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let mut rows = stmt
            .query([])
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?;

        match rows
            .next()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row fetch: {}", e)))?
        {
            Some(row) => Ok(Some(Self::row_to_entry(row).map_err(|e| {
                AuditError::BackendNotAvailable(format!("Row mapping: {}", e))
            })?)),
            None => Ok(None),
        }
    }

    fn count(&self) -> Result<u64, AuditError> {
        Ok(self.entry_count)
    }

    fn flush(&mut self) -> Result<(), AuditError> {
        // SQLite auto-commits, but we can force a checkpoint for WAL mode
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Checkpoint: {}", e)))?;

        Ok(())
    }

    fn get_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs WHERE agent_id = ? ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let entries = stmt
            .query_map(params![agent_id], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;

        Ok(entries)
    }

    fn get_by_time_range(&self, start: u64, end: u64) -> Result<Vec<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs WHERE timestamp >= ? AND timestamp <= ? ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let entries = stmt
            .query_map(params![start, end], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;

        Ok(entries)
    }

    fn for_each_entry(
        &self,
        f: &mut dyn FnMut(&AuditEntry) -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs ORDER BY id")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let rows = stmt
            .query_map([], Self::row_to_entry)
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?;

        for row in rows {
            let entry =
                row.map_err(|e| AuditError::BackendNotAvailable(format!("Row mapping: {}", e)))?;
            f(&entry)?;
        }
        Ok(())
    }

    fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Lock error: {}", e)))?;

        let mut stmt = conn
            .prepare("SELECT id, timestamp, agent_id, action, resource, decision, hash, prev_hash, signature, metadata FROM audit_logs WHERE id = ?")
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query prepare: {}", e)))?;

        let mut rows = stmt
            .query(params![id])
            .map_err(|e| AuditError::BackendNotAvailable(format!("Query: {}", e)))?;

        match rows
            .next()
            .map_err(|e| AuditError::BackendNotAvailable(format!("Row fetch: {}", e)))?
        {
            Some(row) => Ok(Some(Self::row_to_entry(row).map_err(|e| {
                AuditError::BackendNotAvailable(format!("Row mapping: {}", e))
            })?)),
            None => Ok(None),
        }
    }
}

// Ed25519 Signing Support (Issue #51 - Non-repudiation)

/// Signing key manager for audit entry signatures
///
/// Provides ed25519 signing for audit entries to ensure non-repudiation.
/// Each kernel instance can have its own signing key.
#[derive(Debug)]
pub struct AuditSigner {
    /// Ed25519 signing key
    signing_key: SigningKey,
    /// Public key for verification (hex-encoded for storage)
    pub public_key_hex: String,
}

impl AuditSigner {
    /// Create a new signer with a freshly generated key pair
    pub fn new() -> Self {
        let signing_key = generate_signing_key();
        let public_key = signing_key.verifying_key();
        let public_key_hex = hex::encode(public_key.as_bytes());

        Self {
            signing_key,
            public_key_hex,
        }
    }

    /// Create a signer from a hex-encoded private key
    pub fn from_key_bytes(key_bytes: &[u8; 32]) -> Result<Self, AuditError> {
        let signing_key = SigningKey::from_bytes(key_bytes);
        let public_key = signing_key.verifying_key();
        let public_key_hex = hex::encode(public_key.as_bytes());

        Ok(Self {
            signing_key,
            public_key_hex,
        })
    }

    /// Export the private key bytes for secure storage
    pub fn export_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Sign an audit entry hash
    pub fn sign(&self, entry_hash: &str) -> String {
        let signature = self.signing_key.sign(entry_hash.as_bytes());
        hex::encode(signature.to_bytes())
    }

    /// Verify a signature against an entry hash
    pub fn verify(&self, entry_hash: &str, signature_hex: &str) -> Result<bool, AuditError> {
        let sig_bytes = hex::decode(signature_hex)
            .map_err(|e| AuditError::SerializationError(format!("Invalid signature hex: {}", e)))?;

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuditError::SerializationError("Signature wrong length".to_string()))?;

        let signature = Signature::from_bytes(&sig_array);

        Ok(self
            .signing_key
            .verifying_key()
            .verify(entry_hash.as_bytes(), &signature)
            .is_ok())
    }

    /// Verify a signature using a public key
    pub fn verify_with_public_key(
        public_key_hex: &str,
        entry_hash: &str,
        signature_hex: &str,
    ) -> Result<bool, AuditError> {
        let pk_bytes = hex::decode(public_key_hex).map_err(|e| {
            AuditError::SerializationError(format!("Invalid public key hex: {}", e))
        })?;

        let pk_array: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| AuditError::SerializationError("Public key wrong length".to_string()))?;

        let verifying_key = VerifyingKey::from_bytes(&pk_array)
            .map_err(|e| AuditError::SerializationError(format!("Invalid public key: {}", e)))?;

        let sig_bytes = hex::decode(signature_hex)
            .map_err(|e| AuditError::SerializationError(format!("Invalid signature hex: {}", e)))?;

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuditError::SerializationError("Signature wrong length".to_string()))?;

        let signature = Signature::from_bytes(&sig_array);

        Ok(verifying_key
            .verify(entry_hash.as_bytes(), &signature)
            .is_ok())
    }
}

impl Default for AuditSigner {
    fn default() -> Self {
        Self::new()
    }
}

// Audit Logger with Pluggable Backend

/// Cryptographic audit logger with hash-chained entries
///
/// Now supports pluggable storage backends (Issue #3) for persistent
/// audit trails that survive restarts.
/// Configuration for audit log rotation (Issue #20)
#[derive(Debug)]
pub struct RotationConfig {
    /// Maximum number of entries to keep in the primary backend.
    /// When exceeded, oldest entries are archived before eviction.
    pub max_entries: usize,
    /// Optional archival backend for evicted entries.
    /// If None, evicted entries are discarded.
    pub archival_backend: Option<Box<dyn AuditBackend>>,
    /// Number of entries to evict per rotation cycle.
    /// Defaults to 10% of max_entries.
    pub eviction_batch_size: usize,
}

impl RotationConfig {
    /// Create a rotation config with a max entry limit
    pub fn new(max_entries: usize) -> Self {
        let eviction_batch_size = std::cmp::max(1, max_entries / 10);
        Self {
            max_entries,
            archival_backend: None,
            eviction_batch_size,
        }
    }

    /// Create a rotation config with archival backend
    pub fn with_archival(max_entries: usize, archival: Box<dyn AuditBackend>) -> Self {
        let eviction_batch_size = std::cmp::max(1, max_entries / 10);
        Self {
            max_entries,
            archival_backend: Some(archival),
            eviction_batch_size,
        }
    }
}

/// The core audit logger providing hash-chained, tamper-evident logging.
///
/// `AuditLogger` maintains an append-only log where each entry's hash includes
/// the previous entry's hash, forming a verifiable chain. Supports pluggable
/// storage backends, optional ed25519 signing, and configurable log rotation.
pub struct AuditLogger {
    /// Storage backend for audit entries
    backend: Box<dyn AuditBackend>,
    /// Cache of the last entry for chaining
    last_entry_cache: Option<AuditEntry>,
    /// Next entry ID
    next_id: u64,
    /// Chain is verified
    chain_verified: bool,
    /// Optional signer for ed25519 signatures (Issue #51)
    signer: Option<AuditSigner>,
    /// Optional rotation configuration (Issue #20)
    rotation: Option<RotationConfig>,
    /// Count of entries rotated out
    rotated_count: u64,
    /// The `prev_hash` the first stored entry must carry: the genesis hash,
    /// or the hash of the last entry rotation evicted.
    chain_anchor: String,
}

/// The `prev_hash` of the first entry in a log.
fn genesis_hash() -> String {
    "0".repeat(64)
}

/// Domain tag of the entry hash. Version 1, before `docs/adr/0007`, had none.
const ENTRY_HASH_DOMAIN: &[u8] = b"vak.audit-logger.entry.v2";

/// The hash of an [`AuditLogger`] entry: SHA-256 over a domain tag and every
/// field but `hash` and `signature`, each length-prefixed, `metadata`
/// included (as JSON).
///
/// Length prefixes keep field boundaries in the pre-image, so
/// `("ab", "c")` and `("a", "bc")` hash differently. The version 1 hash
/// concatenated fields without them and left `metadata` out (finding K7).
#[must_use]
pub fn entry_hash(entry: &AuditEntry) -> String {
    fn absorb(hasher: &mut Sha256, field: &[u8]) {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }

    let mut hasher = Sha256::new();
    absorb(&mut hasher, ENTRY_HASH_DOMAIN);
    hasher.update(entry.id.to_be_bytes());
    hasher.update(entry.timestamp.to_be_bytes());
    absorb(&mut hasher, entry.agent_id.as_bytes());
    absorb(&mut hasher, entry.action.as_bytes());
    absorb(&mut hasher, entry.resource.as_bytes());
    match &entry.decision {
        AuditDecision::Allowed => absorb(&mut hasher, b"allowed"),
        AuditDecision::Denied => absorb(&mut hasher, b"denied"),
        AuditDecision::Error(message) => {
            absorb(&mut hasher, b"error");
            absorb(&mut hasher, message.as_bytes());
        }
    }
    absorb(&mut hasher, entry.prev_hash.as_bytes());
    match &entry.metadata {
        None => hasher.update([0u8]),
        Some(metadata) => {
            hasher.update([1u8]);
            // Serialising a `Value` can't fail: its map keys are strings.
            absorb(
                &mut hasher,
                &serde_json::to_vec(metadata).unwrap_or_default(),
            );
        }
    }
    hex::encode(hasher.finalize())
}

/// The version 1 entry hash, kept only to verify logs written before
/// `docs/adr/0007`. Not collision-free, and blind to `metadata`.
fn legacy_entry_hash(entry: &AuditEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.id.to_le_bytes());
    hasher.update(entry.timestamp.to_le_bytes());
    hasher.update(entry.agent_id.as_bytes());
    hasher.update(entry.action.as_bytes());
    hasher.update(entry.resource.as_bytes());
    hasher.update(entry.decision.to_string().as_bytes());
    hasher.update(entry.prev_hash.as_bytes());
    hex::encode(hasher.finalize())
}

/// Walks a chain entry by entry.
///
/// Version 1 entries are accepted only before the first version 2 entry: a
/// log written before `docs/adr/0007` keeps verifying, and every entry
/// written since is held to the current hash.
struct ChainCheck {
    expected_prev: String,
    seen_current: bool,
    legacy_entries: usize,
    last: Option<AuditEntry>,
}

impl ChainCheck {
    fn new(anchor: String) -> Self {
        Self {
            expected_prev: anchor,
            seen_current: false,
            legacy_entries: 0,
            last: None,
        }
    }

    fn check(&mut self, entry: &AuditEntry) -> Result<(), AuditVerificationError> {
        if entry.prev_hash != self.expected_prev {
            return Err(AuditVerificationError::BrokenChain {
                entry_id: entry.id,
                expected: self.expected_prev.clone(),
                found: entry.prev_hash.clone(),
            });
        }
        let current = entry_hash(entry);
        if entry.hash == current {
            self.seen_current = true;
        } else if !self.seen_current && entry.hash == legacy_entry_hash(entry) {
            self.legacy_entries += 1;
        } else {
            return Err(AuditVerificationError::InvalidHash {
                entry_id: entry.id,
                expected: current,
                found: entry.hash.clone(),
            });
        }
        self.expected_prev = entry.hash.clone();
        self.last = Some(entry.clone());
        Ok(())
    }
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("next_id", &self.next_id)
            .field("chain_verified", &self.chain_verified)
            .field("signing_enabled", &self.signer.is_some())
            .field(
                "rotation_enabled",
                &self.rotation.as_ref().map(|r| r.max_entries),
            )
            .field("rotated_count", &self.rotated_count)
            .finish()
    }
}

impl AuditLogger {
    /// Creates a new audit logger with in-memory backend (default)
    pub fn new() -> Self {
        Self {
            backend: Box::new(MemoryAuditBackend::new()),
            last_entry_cache: None,
            next_id: 1,
            chain_verified: true,
            signer: None,
            rotation: None,
            rotated_count: 0,
            chain_anchor: genesis_hash(),
        }
    }

    /// Creates a new audit logger with signing enabled (Issue #51)
    pub fn new_with_signing() -> Self {
        Self {
            backend: Box::new(MemoryAuditBackend::new()),
            last_entry_cache: None,
            next_id: 1,
            chain_verified: true,
            signer: Some(AuditSigner::new()),
            rotation: None,
            rotated_count: 0,
            chain_anchor: genesis_hash(),
        }
    }

    /// Creates a new audit logger with a custom backend (Issue #3)
    ///
    /// # Arguments
    /// * `backend` - The storage backend to use
    ///
    /// # Example
    /// ```rust,ignore
    /// let backend = FileAuditBackend::new("/var/log/vak/audit").unwrap();
    /// let logger = AuditLogger::with_backend(Box::new(backend));
    /// ```
    pub fn with_backend(backend: Box<dyn AuditBackend>) -> Result<Self, AuditError> {
        let mut logger = Self {
            backend,
            last_entry_cache: None,
            next_id: 1,
            chain_verified: false,
            signer: None,
            rotation: None,
            rotated_count: 0,
            chain_anchor: genesis_hash(),
        };

        // Verify chain integrity on startup and get last entry
        match logger.verify_chain() {
            Ok(last_entry) => {
                logger.next_id = last_entry.as_ref().map(|e| e.id + 1).unwrap_or(1);
                logger.last_entry_cache = last_entry;
            }
            Err(e) => {
                tracing::error!("Audit chain verification failed on startup: {}", e);
                return Err(AuditError::ChainVerificationFailed(e.to_string()));
            }
        }

        logger.chain_verified = true;
        Ok(logger)
    }

    /// Creates a new audit logger with backend and signing enabled (Issue #51)
    pub fn with_backend_and_signing(backend: Box<dyn AuditBackend>) -> Result<Self, AuditError> {
        let mut logger = Self::with_backend(backend)?;
        logger.signer = Some(AuditSigner::new());
        Ok(logger)
    }

    /// Creates a new audit logger with backend and a specific signer (Issue #51)
    pub fn with_backend_and_signer(
        backend: Box<dyn AuditBackend>,
        signer: AuditSigner,
    ) -> Result<Self, AuditError> {
        let mut logger = Self::with_backend(backend)?;
        logger.signer = Some(signer);
        Ok(logger)
    }

    /// Enable signing with a new key pair
    pub fn enable_signing(&mut self) {
        self.signer = Some(AuditSigner::new());
    }

    /// Enable signing with a specific signer
    pub fn set_signer(&mut self, signer: AuditSigner) {
        self.signer = Some(signer);
    }

    /// Configure rotation for this logger (Issue #20)
    ///
    /// When rotation is enabled, the logger will archive and evict
    /// oldest entries when `max_entries` is exceeded.
    ///
    /// # Arguments
    /// * `config` - Rotation configuration specifying limits and optional archival backend
    pub fn set_rotation(&mut self, config: RotationConfig) {
        self.rotation = Some(config);
    }

    /// Get the number of entries that have been rotated out
    pub fn rotated_count(&self) -> u64 {
        self.rotated_count
    }

    /// Get the public key if signing is enabled
    pub fn public_key(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.public_key_hex.as_str())
    }

    /// Logs an action with cryptographic hash chaining.
    ///
    /// # Errors
    ///
    /// Returns the backend's error if the entry couldn't be stored. The chain
    /// is then unchanged: the entry isn't part of the log, and the next one
    /// links to the last entry that was stored.
    pub fn log(
        &mut self,
        agent_id: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        decision: AuditDecision,
    ) -> Result<&AuditEntry, AuditError> {
        self.log_with_metadata(agent_id, action, resource, decision, None)
    }

    /// Logs an action with additional metadata, which the entry's hash
    /// covers.
    ///
    /// # Errors
    ///
    /// As [`AuditLogger::log`].
    pub fn log_with_metadata(
        &mut self,
        agent_id: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        decision: AuditDecision,
        metadata: Option<serde_json::Value>,
    ) -> Result<&AuditEntry, AuditError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let prev_hash = self
            .last_entry_cache
            .as_ref()
            .map_or_else(|| self.chain_anchor.clone(), |e| e.hash.clone());

        let mut entry = AuditEntry {
            id: self.next_id,
            timestamp,
            agent_id: agent_id.into(),
            action: action.into(),
            resource: resource.into(),
            decision,
            hash: String::new(),
            prev_hash,
            signature: None,
            metadata,
        };
        entry.hash = entry_hash(&entry);
        // Sign if a signer is set (Issue #51).
        entry.signature = self.signer.as_ref().map(|s| s.sign(&entry.hash));

        // Only a stored entry joins the chain.
        if let Err(e) = self.backend.append(&entry) {
            tracing::error!("Failed to persist audit entry {}: {:?}", entry.id, e);
            return Err(e);
        }
        self.next_id += 1;

        // Check if rotation is needed (Issue #20)
        self.maybe_rotate();

        Ok(self.last_entry_cache.insert(entry))
    }

    /// Perform rotation if configured and entry count exceeds limit (Issue #20)
    fn maybe_rotate(&mut self) {
        let (max_entries, eviction_batch_size) = match &self.rotation {
            Some(config) => (config.max_entries, config.eviction_batch_size),
            None => return,
        };

        let current_count = match self.backend.count() {
            Ok(c) => c as usize,
            Err(_) => return,
        };

        if current_count <= max_entries {
            return;
        }

        let to_evict = std::cmp::min(eviction_batch_size, current_count - max_entries);

        // Load entries to archive before eviction
        let entries_to_archive = match self.backend.load_all() {
            Ok(entries) => entries.into_iter().take(to_evict).collect::<Vec<_>>(),
            Err(e) => {
                tracing::error!("Failed to load entries for rotation: {:?}", e);
                return;
            }
        };

        // Archive to archival backend if configured. Entries that weren't
        // archived are not evicted: rotation must never lose history.
        if let Some(ref mut archival) = self
            .rotation
            .as_mut()
            .and_then(|r| r.archival_backend.as_mut())
        {
            let archived = entries_to_archive
                .iter()
                .try_for_each(|entry| archival.append(entry))
                .and_then(|()| archival.flush());
            if let Err(e) = archived {
                tracing::error!(
                    "Failed to archive audit entries; keeping them in the primary backend: {:?}",
                    e
                );
                return;
            }
        }

        // Evict from primary backend (for MemoryAuditBackend)
        if let Err(e) = self.backend.evict_oldest(to_evict) {
            tracing::warn!(
                "Backend does not support eviction or eviction failed: {:?}. \
                 Rotation will rely on external cleanup.",
                e
            );
        } else {
            // The first remaining entry links to the last evicted one.
            if let Some(last_evicted) = entries_to_archive.last() {
                self.chain_anchor = last_evicted.hash.clone();
            }
            self.rotated_count += to_evict as u64;
            tracing::info!(
                "Rotated {} audit entries (total rotated: {})",
                to_evict,
                self.rotated_count
            );
        }
    }

    /// Flush pending entries to the backend
    pub fn flush(&mut self) -> Result<(), AuditError> {
        self.backend.flush()
    }

    /// Get entries for a specific agent
    pub fn get_entries_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError> {
        self.backend.get_by_agent(agent_id)
    }

    /// Verifies the integrity of the entire audit chain and returns the last
    /// entry.
    ///
    /// Each entry must link to its predecessor (the first, to the genesis
    /// hash or, after rotation, to the last evicted entry) and match its
    /// [`entry_hash`]. Entries hashed the version 1 way are accepted only as
    /// a prefix of the log, before any current entry; see
    /// [`AuditReport::legacy_entries`].
    pub fn verify_chain(&self) -> Result<Option<AuditEntry>, AuditVerificationError> {
        self.check_chain().map(|check| check.last)
    }

    fn check_chain(&self) -> Result<ChainCheck, AuditVerificationError> {
        let mut check = ChainCheck::new(self.chain_anchor.clone());
        let mut failure = None;
        let walked = self.backend.for_each_entry(&mut |entry| {
            check.check(entry).map_err(|e| {
                let message = e.to_string();
                failure = Some(e);
                AuditError::ChainVerificationFailed(message)
            })
        });
        if let Some(failure) = failure {
            return Err(failure);
        }
        walked.map_err(|e| AuditVerificationError::BrokenChain {
            entry_id: 0,
            expected: String::new(),
            found: format!("Backend error: {:?}", e),
        })?;
        Ok(check)
    }

    /// Verifies every entry's signature against `public_key_hex`.
    ///
    /// An entry without a signature fails. The signature isn't part of an
    /// entry's hash (it signs the hash), so removing one leaves the chain
    /// intact; an unsigned entry used to pass, so stripping signatures
    /// defeated the check. A log whose early entries predate signing can
    /// still verify its chain with [`AuditLogger::verify_chain`].
    ///
    /// # Errors
    ///
    /// [`AuditVerificationError::InvalidSignature`] naming the first entry
    /// that is unsigned, or whose signature doesn't verify. A read failure
    /// is reported the same way, with entry 0.
    pub fn verify_signatures(&self, public_key_hex: &str) -> Result<(), AuditVerificationError> {
        let mut failure: Option<(u64, String)> = None;
        let mut verify_fn = |entry: &AuditEntry| -> Result<(), AuditError> {
            let reason = match &entry.signature {
                None => "the entry is unsigned".to_string(),
                Some(signature) => {
                    match AuditSigner::verify_with_public_key(
                        public_key_hex,
                        &entry.hash,
                        signature,
                    ) {
                        Ok(true) => return Ok(()),
                        Ok(false) => "the signature doesn't verify".to_string(),
                        Err(e) => format!("the signature can't be checked: {e:?}"),
                    }
                }
            };
            failure = Some((entry.id, reason.clone()));
            Err(AuditError::ChainVerificationFailed(reason))
        };

        match self.backend.for_each_entry(&mut verify_fn) {
            Ok(()) => Ok(()),
            Err(e) => Err(match failure {
                Some((entry_id, reason)) => {
                    AuditVerificationError::InvalidSignature { entry_id, reason }
                }
                None => AuditVerificationError::InvalidSignature {
                    entry_id: 0,
                    reason: format!("Backend error: {e:?}"),
                },
            }),
        }
    }

    /// Verify both chain integrity and signatures
    pub fn verify_all(&self, public_key_hex: Option<&str>) -> Result<(), AuditVerificationError> {
        self.verify_chain()?;
        if let Some(pk) = public_key_hex {
            self.verify_signatures(pk)?;
        }
        Ok(())
    }

    /// Exports audit log for compliance reporting
    pub fn export(&self) -> Result<AuditReport, AuditError> {
        let entries = self.backend.load_all()?;
        let total_entries = entries.len();
        let allowed_count = entries
            .iter()
            .filter(|e| e.decision == AuditDecision::Allowed)
            .count();
        let denied_count = entries
            .iter()
            .filter(|e| e.decision == AuditDecision::Denied)
            .count();
        let error_count = entries
            .iter()
            .filter(|e| matches!(e.decision, AuditDecision::Error(_)))
            .count();

        let chain = self.check_chain();
        let chain_valid = chain.is_ok();
        let legacy_entries = chain.map_or(0, |check| check.legacy_entries);

        let first_timestamp = entries.first().map(|e| e.timestamp);
        let last_timestamp = entries.last().map(|e| e.timestamp);

        Ok(AuditReport {
            total_entries,
            allowed_count,
            denied_count,
            error_count,
            chain_valid,
            legacy_entries,
            first_timestamp,
            last_timestamp,
            entries,
        })
    }

    /// Returns all entries
    /// Warning: This loads all entries into memory.
    pub fn load_all_entries(&self) -> Result<Vec<AuditEntry>, AuditError> {
        self.backend.load_all()
    }

    /// Get a specific entry by ID
    pub fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
        self.backend.get_entry(id)
    }

    /// Get the last entry
    pub fn last_entry(&self) -> Option<&AuditEntry> {
        self.last_entry_cache.as_ref()
    }

    /// Get total entry count
    pub fn count(&self) -> Result<u64, AuditError> {
        self.backend.count()
    }
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}

/// Error types for audit chain verification
#[derive(Debug)]
pub enum AuditVerificationError {
    /// Chain linkage is broken (prev_hash mismatch)
    BrokenChain {
        /// ID of the entry with broken chain
        entry_id: u64,
        /// Expected previous hash
        expected: String,
        /// Actual previous hash found
        found: String,
    },
    /// Entry hash does not match computed hash
    InvalidHash {
        /// ID of the entry with invalid hash
        entry_id: u64,
        /// Expected hash
        expected: String,
        /// Actual hash found
        found: String,
    },
    /// Signature verification failed (Issue #51)
    InvalidSignature {
        /// ID of the entry with invalid signature
        entry_id: u64,
        /// Reason for failure
        reason: String,
    },
}

impl std::fmt::Display for AuditVerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BrokenChain {
                entry_id,
                expected,
                found,
            } => {
                write!(
                    f,
                    "Broken chain at entry {}: expected prev_hash {}, found {}",
                    entry_id, expected, found
                )
            }
            Self::InvalidHash {
                entry_id,
                expected,
                found,
            } => {
                write!(
                    f,
                    "Invalid hash at entry {}: expected {}, found {}",
                    entry_id, expected, found
                )
            }
            Self::InvalidSignature { entry_id, reason } => {
                write!(f, "Invalid signature at entry {}: {}", entry_id, reason)
            }
        }
    }
}

impl std::error::Error for AuditVerificationError {}

/// Compliance report generated from audit log
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    /// Total number of audit entries
    pub total_entries: usize,
    /// Number of allowed actions
    pub allowed_count: usize,
    /// Number of denied actions
    pub denied_count: usize,
    /// Number of actions that resulted in errors
    pub error_count: usize,
    /// Whether the hash chain is valid
    pub chain_valid: bool,
    /// How many entries, at the start of the log, carry the version 1 hash,
    /// written before `docs/adr/0007`. Their `metadata` is not covered by
    /// their hash, and their fields can be shifted across boundaries without
    /// detection (finding K7).
    #[serde(default)]
    pub legacy_entries: usize,
    /// Timestamp of first entry (if any)
    pub first_timestamp: Option<u64>,
    /// Timestamp of last entry (if any)
    pub last_timestamp: Option<u64>,
    /// All audit entries
    pub entries: Vec<AuditEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_log_creates_entry() {
        let mut logger = AuditLogger::new();
        logger
            .log("agent-1", "read", "/data/file.txt", AuditDecision::Allowed)
            .unwrap();

        assert_eq!(logger.count().unwrap(), 1);
        assert_eq!(logger.load_all_entries().unwrap()[0].agent_id, "agent-1");
    }

    #[test]
    fn test_hash_chain_integrity() {
        let mut logger = AuditLogger::new();
        logger
            .log("agent-1", "read", "/data/a.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-2", "write", "/data/b.txt", AuditDecision::Denied)
            .unwrap();
        logger
            .log("agent-1", "delete", "/data/c.txt", AuditDecision::Allowed)
            .unwrap();

        assert!(logger.verify_chain().is_ok());

        // Verify chain linkage
        let entries = logger.load_all_entries().unwrap();
        assert_eq!(entries[1].prev_hash, entries[0].hash);
        assert_eq!(entries[2].prev_hash, entries[1].hash);
    }

    #[test]
    fn test_export_report() {
        let mut logger = AuditLogger::new();
        logger
            .log("agent-1", "read", "/data/a.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-2", "write", "/data/b.txt", AuditDecision::Denied)
            .unwrap();

        let report = logger.export().unwrap();

        assert_eq!(report.total_entries, 2);
        assert_eq!(report.allowed_count, 1);
        assert_eq!(report.denied_count, 1);
        assert!(report.chain_valid);
    }

    #[test]
    fn test_memory_backend() {
        let mut backend = MemoryAuditBackend::new();

        let entry = AuditEntry {
            id: 1,
            timestamp: 1234567890,
            agent_id: "agent-1".to_string(),
            action: "read".to_string(),
            resource: "/test".to_string(),
            decision: AuditDecision::Allowed,
            hash: "abc123".to_string(),
            prev_hash: "0".repeat(64),
            signature: None,
            metadata: None,
        };

        backend.append(&entry).unwrap();
        assert_eq!(backend.count().unwrap(), 1);

        let loaded = backend.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].agent_id, "agent-1");
    }

    #[test]
    fn test_file_backend() {
        let temp_dir = tempdir().unwrap();
        let mut backend = FileAuditBackend::new(temp_dir.path()).unwrap();

        let entry = AuditEntry {
            id: 1,
            timestamp: 1234567890,
            agent_id: "agent-file-1".to_string(),
            action: "write".to_string(),
            resource: "/tmp/test".to_string(),
            decision: AuditDecision::Denied,
            hash: "def456".to_string(),
            prev_hash: "0".repeat(64),
            signature: None,
            metadata: Some(serde_json::json!({"key": "value"})),
        };

        backend.append(&entry).unwrap();
        backend.flush().unwrap();

        // Reload and verify
        let loaded = backend.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].agent_id, "agent-file-1");
        assert!(loaded[0].metadata.is_some());
    }

    #[test]
    fn test_file_backend_persistence() {
        let temp_dir = tempdir().unwrap();
        let log_path = temp_dir.path().to_path_buf();

        // Write entries with first backend instance
        {
            let mut backend = FileAuditBackend::new(&log_path).unwrap();
            for i in 1..=5 {
                let entry = AuditEntry {
                    id: i,
                    timestamp: 1234567890 + i,
                    agent_id: format!("agent-{}", i),
                    action: "test".to_string(),
                    resource: "/test".to_string(),
                    decision: AuditDecision::Allowed,
                    hash: format!("hash-{}", i),
                    prev_hash: if i == 1 {
                        "0".repeat(64)
                    } else {
                        format!("hash-{}", i - 1)
                    },
                    signature: None,
                    metadata: None,
                };
                backend.append(&entry).unwrap();
            }
            backend.flush().unwrap();
        }

        // Read with new backend instance (simulating restart)
        {
            let backend = FileAuditBackend::new(&log_path).unwrap();
            let loaded = backend.load_all().unwrap();
            assert_eq!(loaded.len(), 5);
            assert_eq!(backend.count().unwrap(), 5);
        }
    }

    #[test]
    fn test_rotating_twice_in_a_second_keeps_both_files() {
        // The rotated name has one-second resolution, and a second rotation
        // used to rename over the first, losing its entries.
        let dir = tempfile::tempdir().unwrap();
        let mut backend = FileAuditBackend::new(dir.path()).unwrap();
        let mut rotated = Vec::new();
        for round in 0..3 {
            let mut logger = AuditLogger::new();
            logger
                .log(
                    format!("agent-{round}"),
                    "read",
                    "/r",
                    AuditDecision::Allowed,
                )
                .unwrap();
            let entry = logger.last_entry().unwrap().clone();
            backend.append(&entry).unwrap();
            assert_eq!(backend.count().unwrap(), 1);
            rotated.push(backend.rotate().unwrap());
            assert_eq!(backend.count().unwrap(), 0, "a fresh log");
        }
        let unique: std::collections::BTreeSet<_> = rotated.iter().collect();
        assert_eq!(unique.len(), 3, "{rotated:?}");
        for (round, path) in rotated.iter().enumerate() {
            let text = std::fs::read_to_string(path).unwrap();
            assert!(
                text.contains(&format!("agent-{round}")),
                "{path:?} kept its entry"
            );
        }
        // Rotating with nothing written still names a free path.
        assert!(!backend.rotate().unwrap().exists());
    }

    #[test]
    fn test_a_reopened_file_counts_entries_not_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let mut logger =
            AuditLogger::with_backend(Box::new(FileAuditBackend::new(dir.path()).unwrap()))
                .unwrap();
        logger
            .log("a", "read", "/r", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("b", "read", "/r", AuditDecision::Denied)
            .unwrap();
        logger.flush().unwrap();
        drop(logger);
        let path = dir.path().join("audit.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}\n\n")).unwrap();

        let backend = FileAuditBackend::new(dir.path()).unwrap();
        assert_eq!(backend.count().unwrap(), 2);
        assert_eq!(backend.get_last().unwrap().unwrap().agent_id, "b");
        assert_eq!(backend.get_entry(2).unwrap().unwrap().agent_id, "b");
        assert!(backend.get_entry(9).unwrap().is_none());
        assert_eq!(backend.get_by_agent("a").unwrap().len(), 1);
        let mut seen = 0;
        backend
            .for_each_entry(&mut |_| {
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 2);

        // A line that isn't an entry is an error, not a skip.
        std::fs::write(&path, "not json\n").unwrap();
        let broken = FileAuditBackend::new(dir.path()).unwrap();
        assert!(broken.load_all().is_err());
        assert!(broken.get_last().is_err());
        assert!(broken.get_entry(1).is_err());

        let empty = FileAuditBackend::new(dir.path().join("fresh")).unwrap();
        assert!(empty.load_all().unwrap().is_empty());
        assert!(empty.get_last().unwrap().is_none());
        assert!(empty.get_entry(1).unwrap().is_none());
    }

    #[test]
    fn test_a_stripped_signature_fails_signature_verification() {
        // The signature isn't hashed, so removing one leaves the chain
        // intact. An unsigned entry used to pass verify_signatures.
        let signer = AuditSigner::new();
        let public_key = signer.public_key_hex.clone();
        let mut logger =
            AuditLogger::with_backend_and_signer(Box::new(MemoryAuditBackend::new()), signer)
                .unwrap();
        for i in 0..3 {
            logger
                .log(format!("agent-{i}"), "read", "/r", AuditDecision::Allowed)
                .unwrap();
        }
        logger.verify_all(Some(&public_key)).unwrap();

        let mut entries = logger.load_all_entries().unwrap();
        entries[1].signature = None;
        let stripped = AuditLogger::with_backend(Box::new(backend_of(&entries))).unwrap();
        stripped.verify_chain().unwrap();
        match stripped.verify_signatures(&public_key) {
            Err(AuditVerificationError::InvalidSignature { entry_id, reason }) => {
                assert_eq!(entry_id, entries[1].id);
                assert!(reason.contains("unsigned"), "{reason}");
            }
            other => panic!("a stripped signature must not verify: {other:?}"),
        }

        // A signature under another key names its entry too.
        let other_key = AuditSigner::new().public_key_hex;
        match logger.verify_signatures(&other_key) {
            Err(AuditVerificationError::InvalidSignature { entry_id, reason }) => {
                assert_eq!(entry_id, 1);
                assert!(reason.contains("doesn't verify"), "{reason}");
            }
            other => panic!("expected a refusal: {other:?}"),
        }
        assert!(matches!(
            logger.verify_signatures("not hex"),
            Err(AuditVerificationError::InvalidSignature { entry_id: 1, .. })
        ));
        let shown = logger.verify_all(Some(&other_key)).unwrap_err().to_string();
        assert!(shown.starts_with("Invalid signature at entry 1"), "{shown}");
    }

    /// A memory backend holding `entries` as they are.
    fn backend_of(entries: &[AuditEntry]) -> MemoryAuditBackend {
        let mut backend = MemoryAuditBackend::new();
        for entry in entries {
            backend.append(entry).unwrap();
        }
        backend
    }

    #[test]
    fn test_logger_with_file_backend() {
        let temp_dir = tempdir().unwrap();
        let backend = FileAuditBackend::new(temp_dir.path()).unwrap();
        let mut logger = AuditLogger::with_backend(Box::new(backend)).unwrap();

        logger
            .log("agent-1", "read", "/data/a.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-2", "write", "/data/b.txt", AuditDecision::Denied)
            .unwrap();
        logger.flush().unwrap();

        assert_eq!(logger.count().unwrap(), 2);
        assert!(logger.verify_chain().is_ok());
    }

    #[test]
    fn test_entries_by_agent() {
        let mut logger = AuditLogger::new();
        logger
            .log("agent-1", "read", "/a.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-2", "write", "/b.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-1", "delete", "/c.txt", AuditDecision::Denied)
            .unwrap();

        let agent1_entries = logger.get_entries_by_agent("agent-1").unwrap();
        assert_eq!(agent1_entries.len(), 2);
    }

    #[test]
    fn test_log_with_metadata() {
        let mut logger = AuditLogger::new();
        let metadata = serde_json::json!({
            "ip_address": "192.168.1.1",
            "request_id": "req-123"
        });

        logger
            .log_with_metadata(
                "agent-1",
                "api_call",
                "/api/v1/users",
                AuditDecision::Allowed,
                Some(metadata.clone()),
            )
            .unwrap();

        let entries = logger.load_all_entries().unwrap();
        let entry = &entries[0];
        assert!(entry.metadata.is_some());
        assert_eq!(
            entry.metadata.as_ref().unwrap()["ip_address"],
            "192.168.1.1"
        );
    }

    // SQLite Backend Tests (Issue #4)

    #[test]
    fn test_sqlite_backend_in_memory() {
        let mut backend = SqliteAuditBackend::in_memory().unwrap();

        let entry = AuditEntry {
            id: 1,
            timestamp: 1234567890,
            agent_id: "agent-sql-1".to_string(),
            action: "read".to_string(),
            resource: "/test".to_string(),
            decision: AuditDecision::Allowed,
            hash: "abc123".to_string(),
            prev_hash: "0".repeat(64),
            signature: None,
            metadata: None,
        };

        backend.append(&entry).unwrap();
        assert_eq!(backend.count().unwrap(), 1);

        let loaded = backend.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].agent_id, "agent-sql-1");
    }

    #[test]
    fn test_sqlite_backend_persistence() {
        let temp_dir = tempdir().unwrap();
        let db_path = temp_dir.path().join("audit.db");

        // Write entries
        {
            let mut backend = SqliteAuditBackend::new(&db_path).unwrap();
            for i in 1..=5 {
                let entry = AuditEntry {
                    id: i,
                    timestamp: 1234567890 + i,
                    agent_id: format!("agent-{}", i),
                    action: "test".to_string(),
                    resource: "/test".to_string(),
                    decision: if i % 2 == 0 {
                        AuditDecision::Denied
                    } else {
                        AuditDecision::Allowed
                    },
                    hash: format!("hash-{}", i),
                    prev_hash: if i == 1 {
                        "0".repeat(64)
                    } else {
                        format!("hash-{}", i - 1)
                    },
                    signature: None,
                    metadata: Some(serde_json::json!({"index": i})),
                };
                backend.append(&entry).unwrap();
            }
            backend.flush().unwrap();
        }

        // Read with new instance
        {
            let backend = SqliteAuditBackend::new(&db_path).unwrap();
            let loaded = backend.load_all().unwrap();
            assert_eq!(loaded.len(), 5);
            assert_eq!(backend.count().unwrap(), 5);

            // Test filtering
            let by_agent = backend.get_by_agent("agent-3").unwrap();
            assert_eq!(by_agent.len(), 1);

            let denied = backend.get_by_decision(&AuditDecision::Denied).unwrap();
            assert_eq!(denied.len(), 2); // entries 2 and 4
        }
    }

    #[test]
    fn test_sqlite_backend_queries() {
        let mut backend = SqliteAuditBackend::in_memory().unwrap();

        // Add various entries
        for i in 1..=10 {
            let entry = AuditEntry {
                id: i,
                timestamp: 1000 + i,
                agent_id: if i <= 5 { "agent-a" } else { "agent-b" }.to_string(),
                action: if i % 3 == 0 { "write" } else { "read" }.to_string(),
                resource: format!("/file-{}", i),
                decision: AuditDecision::Allowed,
                hash: format!("h{}", i),
                prev_hash: if i == 1 {
                    "0".repeat(64)
                } else {
                    format!("h{}", i - 1)
                },
                signature: None,
                metadata: None,
            };
            backend.append(&entry).unwrap();
        }

        // Test get_by_agent
        assert_eq!(backend.get_by_agent("agent-a").unwrap().len(), 5);
        assert_eq!(backend.get_by_agent("agent-b").unwrap().len(), 5);

        // Test get_by_action
        assert_eq!(backend.get_by_action("write").unwrap().len(), 3); // entries 3, 6, 9

        // Test get_by_time_range
        assert_eq!(backend.get_by_time_range(1003, 1007).unwrap().len(), 5);

        // Test get_last
        let last = backend.get_last().unwrap().unwrap();
        assert_eq!(last.id, 10);
    }

    // Ed25519 Signing Tests (Issue #51)

    #[test]
    fn test_signer_creation() {
        let signer = AuditSigner::new();
        assert!(!signer.public_key_hex.is_empty());
        assert_eq!(signer.public_key_hex.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn test_signer_sign_and_verify() {
        let signer = AuditSigner::new();
        let hash = "abc123def456";

        let signature = signer.sign(hash);
        assert!(!signature.is_empty());
        assert_eq!(signature.len(), 128); // 64 bytes = 128 hex chars

        // Verify with the same signer
        assert!(signer.verify(hash, &signature).unwrap());

        // Verify fails with different message
        assert!(!signer.verify("different_hash", &signature).unwrap());
    }

    #[test]
    fn test_signer_key_export_import() {
        let signer1 = AuditSigner::new();
        let key_bytes = signer1.export_key_bytes();

        let signer2 = AuditSigner::from_key_bytes(&key_bytes).unwrap();

        // Both should have same public key
        assert_eq!(signer1.public_key_hex, signer2.public_key_hex);

        // Sign with signer1, verify with signer2
        let hash = "test_hash";
        let signature = signer1.sign(hash);
        assert!(signer2.verify(hash, &signature).unwrap());
    }

    #[test]
    fn test_verify_with_public_key() {
        let signer = AuditSigner::new();
        let hash = "some_audit_hash";
        let signature = signer.sign(hash);

        // Verify using static method with public key
        let result =
            AuditSigner::verify_with_public_key(&signer.public_key_hex, hash, &signature).unwrap();
        assert!(result);
    }

    #[test]
    fn test_logger_with_signing() {
        let mut logger = AuditLogger::new_with_signing();

        logger
            .log("agent-1", "read", "/data/a.txt", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-2", "write", "/data/b.txt", AuditDecision::Denied)
            .unwrap();

        // All entries should have signatures
        for entry in logger.load_all_entries().unwrap() {
            assert!(entry.signature.is_some());
        }

        // Verify signatures
        let pk = logger.public_key().unwrap().to_string();
        assert!(logger.verify_signatures(&pk).is_ok());
    }

    #[test]
    fn test_logger_verify_all() {
        let mut logger = AuditLogger::new_with_signing();

        logger
            .log("agent-1", "action1", "/res1", AuditDecision::Allowed)
            .unwrap();
        logger
            .log("agent-1", "action2", "/res2", AuditDecision::Denied)
            .unwrap();
        logger
            .log("agent-2", "action3", "/res3", AuditDecision::Allowed)
            .unwrap();

        let pk = logger.public_key().unwrap().to_string();

        // Verify both chain and signatures
        assert!(logger.verify_all(Some(&pk)).is_ok());

        // Also verify with just chain
        assert!(logger.verify_all(None).is_ok());
    }

    #[test]
    fn test_sqlite_backend_with_signatures() {
        let mut backend = SqliteAuditBackend::in_memory().unwrap();
        let signer = AuditSigner::new();

        let hash = "test_hash_123";
        let signature = signer.sign(hash);

        let entry = AuditEntry {
            id: 1,
            timestamp: 1234567890,
            agent_id: "agent-1".to_string(),
            action: "read".to_string(),
            resource: "/test".to_string(),
            decision: AuditDecision::Allowed,
            hash: hash.to_string(),
            prev_hash: "0".repeat(64),
            signature: Some(signature.clone()),
            metadata: None,
        };

        backend.append(&entry).unwrap();

        let loaded = backend.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].signature, Some(signature));

        // Verify signature from loaded entry
        let result = AuditSigner::verify_with_public_key(
            &signer.public_key_hex,
            &loaded[0].hash,
            loaded[0].signature.as_ref().unwrap(),
        )
        .unwrap();
        assert!(result);
    }

    // Rotation Tests (Issue #20)

    #[test]
    fn test_rotation_evicts_oldest_entries() {
        let mut logger = AuditLogger::new();
        logger.set_rotation(RotationConfig::new(5));

        // Add 8 entries - should trigger rotation after exceeding 5
        for i in 0..8 {
            logger
                .log(
                    format!("agent-{}", i),
                    "read",
                    "/data/file.txt",
                    AuditDecision::Allowed,
                )
                .unwrap();
        }

        // After rotation, count should not exceed max_entries
        let count = logger.count().unwrap();
        assert!(count <= 5, "Expected <= 5 entries, got {}", count);
        assert!(
            logger.rotated_count() > 0,
            "Expected some entries to be rotated out"
        );
    }

    #[test]
    fn test_rotation_archives_to_backend() {
        let mut logger = AuditLogger::new();

        let archival = Box::new(MemoryAuditBackend::new());
        logger.set_rotation(RotationConfig::with_archival(3, archival));

        // Add 5 entries
        for i in 0..5 {
            logger
                .log(
                    format!("agent-{}", i),
                    "read",
                    "/data/file.txt",
                    AuditDecision::Allowed,
                )
                .unwrap();
        }

        // Primary should have at most 3 entries
        let count = logger.count().unwrap();
        assert!(
            count <= 3,
            "Primary backend should have <= 3 entries, got {}",
            count
        );
    }

    #[test]
    fn test_rotation_disabled_by_default() {
        let mut logger = AuditLogger::new();

        // Add many entries without rotation configured
        for i in 0..20 {
            logger
                .log(
                    format!("agent-{}", i),
                    "read",
                    "/data/file.txt",
                    AuditDecision::Allowed,
                )
                .unwrap();
        }

        // All entries should be present
        assert_eq!(logger.count().unwrap(), 20);
        assert_eq!(logger.rotated_count(), 0);
    }

    #[test]
    fn test_rotation_config_defaults() {
        let config = RotationConfig::new(100);
        assert_eq!(config.max_entries, 100);
        assert_eq!(config.eviction_batch_size, 10); // 10% of 100
        assert!(config.archival_backend.is_none());
    }

    #[test]
    fn test_memory_backend_evict_oldest() {
        let mut backend = MemoryAuditBackend::new();

        for i in 0..5 {
            let entry = AuditEntry {
                id: i + 1,
                timestamp: 1000 + i,
                agent_id: format!("agent-{}", i),
                action: "read".to_string(),
                resource: "/test".to_string(),
                decision: AuditDecision::Allowed,
                hash: format!("hash-{}", i),
                prev_hash: if i == 0 {
                    "0".repeat(64)
                } else {
                    format!("hash-{}", i - 1)
                },
                signature: None,
                metadata: None,
            };
            backend.append(&entry).unwrap();
        }

        assert_eq!(backend.count().unwrap(), 5);

        // Evict oldest 2
        backend.evict_oldest(2).unwrap();
        assert_eq!(backend.count().unwrap(), 3);

        // Verify remaining entries are the newest ones
        let remaining = backend.load_all().unwrap();
        assert_eq!(remaining[0].id, 3);
        assert_eq!(remaining[1].id, 4);
        assert_eq!(remaining[2].id, 5);
    }

    fn entry(agent_id: &str, action: &str, metadata: Option<serde_json::Value>) -> AuditEntry {
        let mut entry = AuditEntry {
            id: 1,
            timestamp: 1_700_000_000,
            agent_id: agent_id.to_string(),
            action: action.to_string(),
            resource: "/r".to_string(),
            decision: AuditDecision::Allowed,
            hash: String::new(),
            prev_hash: genesis_hash(),
            signature: None,
            metadata,
        };
        entry.hash = entry_hash(&entry);
        entry
    }

    #[test]
    fn test_entry_hash_keeps_field_boundaries() {
        // Version 1 hashed these two identically (finding K7).
        let (shifted_a, shifted_b) = (entry("ab", "c", None), entry("a", "bc", None));
        assert_eq!(legacy_entry_hash(&shifted_a), legacy_entry_hash(&shifted_b));
        assert_ne!(shifted_a.hash, shifted_b.hash);

        // An error message can't pass for another field either.
        let mut error = entry("a", "b", None);
        error.decision = AuditDecision::Error("x".to_string());
        let mut other = entry("a", "b", None);
        other.decision = AuditDecision::Error(String::new());
        other.resource = "/rx".to_string();
        assert_ne!(entry_hash(&error), entry_hash(&other));
    }

    #[test]
    fn test_entry_hash_covers_metadata() {
        let none = entry("a", "b", None);
        let empty = entry("a", "b", Some(serde_json::json!({})));
        let amount = entry("a", "b", Some(serde_json::json!({"amount": 10})));
        let more = entry("a", "b", Some(serde_json::json!({"amount": 10_000})));
        let hashes = [&none.hash, &empty.hash, &amount.hash, &more.hash];
        for (i, a) in hashes.iter().enumerate() {
            for b in &hashes[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // Version 1 couldn't tell them apart.
        assert_eq!(legacy_entry_hash(&amount), legacy_entry_hash(&more));
    }

    #[test]
    fn test_rewritten_metadata_is_detected_on_reopen() {
        let dir = tempdir().unwrap();
        {
            let backend = FileAuditBackend::new(dir.path()).unwrap();
            let mut logger = AuditLogger::with_backend(Box::new(backend)).unwrap();
            logger
                .log_with_metadata(
                    "agent",
                    "transfer",
                    "/accounts/1",
                    AuditDecision::Allowed,
                    Some(serde_json::json!({"amount": 10})),
                )
                .unwrap();
            logger.flush().unwrap();
        }
        let file = dir.path().join("audit.jsonl");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replace("\"amount\":10", "\"amount\":10000")).unwrap();

        let backend = FileAuditBackend::new(dir.path()).unwrap();
        assert!(matches!(
            AuditLogger::with_backend(Box::new(backend)),
            Err(AuditError::ChainVerificationFailed(_))
        ));
    }

    #[test]
    fn test_metadata_floats_survive_a_reopen() {
        let dir = tempdir().unwrap();
        // Arbitrary finite doubles: without serde_json's `float_roundtrip`
        // some parse back one ulp off, and the reopened log's hashes break.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let floats: Vec<f64> = std::iter::from_fn(|| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            Some(f64::from_bits(state))
        })
        .filter(|f| f.is_finite())
        .take(2_000)
        .collect();
        let metadata = serde_json::json!({ "floats": floats, "sum": 0.1 + 0.2 });
        {
            let backend = FileAuditBackend::new(dir.path()).unwrap();
            let mut logger = AuditLogger::with_backend(Box::new(backend)).unwrap();
            logger
                .log_with_metadata("a", "b", "c", AuditDecision::Allowed, Some(metadata))
                .unwrap();
            logger.flush().unwrap();
        }
        let backend = FileAuditBackend::new(dir.path()).unwrap();
        let logger = AuditLogger::with_backend(Box::new(backend)).unwrap();
        assert_eq!(logger.count().unwrap(), 1);
    }

    /// Writes `count` entries hashed the version 1 way, as a log from before
    /// `docs/adr/0007` would hold them.
    fn legacy_entries(count: u64) -> Vec<AuditEntry> {
        let mut prev_hash = genesis_hash();
        (1..=count)
            .map(|id| {
                let mut entry = entry("old-agent", "read", Some(serde_json::json!({"n": id})));
                entry.id = id;
                entry.prev_hash = prev_hash.clone();
                entry.hash = legacy_entry_hash(&entry);
                prev_hash = entry.hash.clone();
                entry
            })
            .collect()
    }

    #[test]
    fn test_a_legacy_log_still_verifies_and_is_reported() {
        let mut backend = MemoryAuditBackend::new();
        for entry in legacy_entries(3) {
            backend.append(&entry).unwrap();
        }
        let mut logger = AuditLogger::with_backend(Box::new(backend)).unwrap();
        logger
            .log("new-agent", "write", "/r", AuditDecision::Allowed)
            .unwrap();

        let report = logger.export().unwrap();
        assert!(report.chain_valid);
        assert_eq!(report.total_entries, 4);
        assert_eq!(report.legacy_entries, 3);
        let last = logger.verify_chain().unwrap().unwrap();
        assert_eq!(last.hash, entry_hash(&last));
    }

    #[test]
    fn test_a_legacy_hash_after_a_current_one_is_refused() {
        let mut backend = MemoryAuditBackend::new();
        let current = entry("a", "b", None);
        backend.append(&current).unwrap();
        // A forger who knows only the version 1 hash appends a second entry.
        let mut forged = entry("a", "b", None);
        forged.id = 2;
        forged.prev_hash = current.hash.clone();
        forged.hash = legacy_entry_hash(&forged);
        backend.append(&forged).unwrap();

        let error = AuditLogger::with_backend(Box::new(backend)).unwrap_err();
        assert!(
            error.to_string().contains("Invalid hash at entry 2"),
            "{error}"
        );
    }

    /// A memory backend whose appends fail while `failing` is set.
    #[derive(Debug, Default)]
    struct FlakyBackend {
        inner: MemoryAuditBackend,
        failing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl AuditBackend for FlakyBackend {
        fn append(&mut self, entry: &AuditEntry) -> Result<(), AuditError> {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(AuditError::BackendNotAvailable("disk full".to_string()));
            }
            self.inner.append(entry)
        }
        fn load_all(&self) -> Result<Vec<AuditEntry>, AuditError> {
            self.inner.load_all()
        }
        fn get_last(&self) -> Result<Option<AuditEntry>, AuditError> {
            self.inner.get_last()
        }
        fn count(&self) -> Result<u64, AuditError> {
            self.inner.count()
        }
        fn flush(&mut self) -> Result<(), AuditError> {
            self.inner.flush()
        }
        fn get_by_agent(&self, agent_id: &str) -> Result<Vec<AuditEntry>, AuditError> {
            self.inner.get_by_agent(agent_id)
        }
        fn get_by_time_range(&self, start: u64, end: u64) -> Result<Vec<AuditEntry>, AuditError> {
            self.inner.get_by_time_range(start, end)
        }
        fn for_each_entry(
            &self,
            f: &mut dyn FnMut(&AuditEntry) -> Result<(), AuditError>,
        ) -> Result<(), AuditError> {
            self.inner.for_each_entry(f)
        }
        fn get_entry(&self, id: u64) -> Result<Option<AuditEntry>, AuditError> {
            self.inner.get_entry(id)
        }
    }

    #[test]
    fn test_a_failed_write_is_an_error_and_leaves_the_chain_alone() {
        let backend = FlakyBackend::default();
        let failing = backend.failing.clone();
        let mut logger = AuditLogger::with_backend(Box::new(backend)).unwrap();
        let first = logger
            .log("a", "read", "/r", AuditDecision::Allowed)
            .unwrap()
            .clone();

        failing.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            logger.log("a", "delete", "/r", AuditDecision::Allowed),
            Err(AuditError::BackendNotAvailable(_))
        ));
        assert_eq!(logger.count().unwrap(), 1);
        assert_eq!(logger.last_entry().unwrap().hash, first.hash);

        failing.store(false, std::sync::atomic::Ordering::SeqCst);
        let next = logger
            .log("a", "write", "/r", AuditDecision::Allowed)
            .unwrap();
        assert_eq!(next.prev_hash, first.hash);
        assert_eq!(next.id, 2);
        logger.verify_chain().unwrap();
    }

    #[test]
    fn test_rotation_keeps_the_chain_verifiable() {
        let mut logger = AuditLogger::new();
        logger.set_rotation(RotationConfig::new(10));
        for i in 0..25 {
            logger
                .log(format!("agent-{i}"), "read", "/r", AuditDecision::Allowed)
                .unwrap();
        }
        assert!(logger.rotated_count() > 0);
        let last = logger.verify_chain().unwrap().unwrap();
        assert_eq!(last.id, 25);
        assert!(logger.export().unwrap().chain_valid);
    }

    #[test]
    fn test_rotation_keeps_entries_it_could_not_archive() {
        let archive = FlakyBackend::default();
        archive
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut logger = AuditLogger::new();
        logger.set_rotation(RotationConfig::with_archival(5, Box::new(archive)));
        for i in 0..12 {
            logger
                .log(format!("agent-{i}"), "read", "/r", AuditDecision::Allowed)
                .unwrap();
        }
        assert_eq!(logger.count().unwrap(), 12, "nothing lost");
        assert_eq!(logger.rotated_count(), 0);
        logger.verify_chain().unwrap();
    }
}
