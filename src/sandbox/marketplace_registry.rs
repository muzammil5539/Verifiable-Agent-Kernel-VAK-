//! The registry side of the skill marketplace: a directory of published,
//! signed skills that [`MarketplaceClient`](super::marketplace::MarketplaceClient)
//! installs from (docs/adr/0026).
//!
//! A registry accepts a skill only as [`package_skill`](super::packaging::package_skill)
//! writes it (`skill.yaml` beside `{name}.wasm`), signed by the key of the
//! publisher it is published as. It keeps the manifest byte for byte, so
//! installs verify the publisher's own signature, never one the registry
//! made. Versions are immutable: one can be yanked, not replaced or deleted.
//! The first publisher of a name owns it.
//!
//! The registry is a directory any operator can keep:
//!
//! ```text
//! <root>/publishers.json                    the publishers and their keys
//! <root>/skills/<name>/skill.json           the skill and its versions
//! <root>/skills/<name>/downloads.json       download counts (written by the server)
//! <root>/skills/<name>/<version>/skill.yaml the signed manifest, as packaged
//! <root>/skills/<name>/<version>/<name>.wasm the module
//! ```
//!
//! [`RegistryStore`] reads and writes it; with the `registry-server` feature,
//! `marketplace_server` serves it over HTTP. Writes replace whole files by
//! renaming, so a server reading while `vak registry publish` writes never
//! sees half a file. Keep one writer (publish, yank) at a time.
//!
//! # Example
//!
//! ```rust,no_run
//! use vak::sandbox::marketplace_registry::{PublishRequest, RegistryStore};
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let store = RegistryStore::init("/srv/vak-registry")?;
//! store.add_publisher("acme", "ACME Corp", "<publisher public key, hex>")?;
//! // A directory `make skills` wrote, signed with the publisher's key.
//! store.publish("target/skills/calculator", &PublishRequest::new("acme"))?;
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::marketplace::{
    is_safe_component, MarketplaceSkill, Publisher, SearchResults, SkillCategory, SkillDependency,
    SkillLicense, SkillQuery, SkillVersion, SortOrder, MAX_MANIFEST_BYTES,
};
use super::registry::{SignatureConfig, SkillManifest};
use super::signing::{module_digest, SkillSignatureVerifier};

/// The largest module a registry accepts, by default: the client's default
/// download limit.
pub const DEFAULT_MAX_MODULE_BYTES: u64 = 64 * 1024 * 1024;

/// The most results a search returns per page.
pub const MAX_PAGE_SIZE: usize = 100;

/// The page size of a search that asks for none.
const DEFAULT_PAGE_SIZE: usize = 20;

/// The manifest file in a package and in the registry.
const MANIFEST_FILE: &str = "skill.yaml";

/// What a registry refuses, and why.
#[derive(Debug, thiserror::Error)]
pub enum RegistryStoreError {
    /// A file couldn't be read or written.
    #[error("{path}: {message}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        message: String,
    },

    /// The directory isn't a registry (no `publishers.json`).
    #[error("{0} is not a skill registry: run `vak registry init` first")]
    NotARegistry(PathBuf),

    /// A package, name, version, key or request that can't be accepted.
    #[error("{0}")]
    Invalid(String),

    /// No publisher has this id.
    #[error("no publisher '{0}' in this registry")]
    UnknownPublisher(String),

    /// A publisher with this id, or this key, is already listed.
    #[error("publisher '{0}' is already in this registry")]
    PublisherExists(String),

    /// The package isn't signed by its publisher's key.
    #[error("{name} {version} is not signed by publisher '{publisher}': {reason}")]
    Signature {
        /// The skill.
        name: String,
        /// Its version.
        version: String,
        /// The publisher it was published as.
        publisher: String,
        /// Why the signature was refused.
        reason: String,
    },

    /// Another publisher owns the name.
    #[error("{name} belongs to publisher '{owner}', not '{publisher}'")]
    NotOwner {
        /// The skill.
        name: String,
        /// Its owner.
        owner: String,
        /// Who tried to publish it.
        publisher: String,
    },

    /// The version was published before. Versions are never replaced.
    #[error("{name} {version} is already published; publish a new version")]
    VersionExists {
        /// The skill.
        name: String,
        /// The version.
        version: String,
    },

    /// No such skill or version.
    #[error("{0} is not in this registry")]
    NotFound(String),

    /// A stored file no longer matches what was published.
    #[error("{name} {version}: {reason}")]
    Corrupt {
        /// The skill.
        name: String,
        /// The version.
        version: String,
        /// What doesn't match.
        reason: String,
    },
}

type Result<T> = std::result::Result<T, RegistryStoreError>;

/// A publisher: who may publish skills, and the key that must sign them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryPublisher {
    /// The id skills are published under.
    pub id: String,
    /// A display name.
    pub name: String,
    /// Hex Ed25519 public key. Every version it publishes is signed by it.
    pub public_key: String,
    /// When it was added (seconds since the epoch).
    pub added_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PublishersFile {
    publishers: Vec<RegistryPublisher>,
}

/// One published version, as the registry keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionRecord {
    /// The version.
    pub version: String,
    /// When it was published (seconds since the epoch).
    pub published_at: u64,
    /// The module's size in bytes.
    pub wasm_size: u64,
    /// The module's SHA-256, hex.
    pub wasm_hash: String,
    /// The key that signed it (its publisher's at the time).
    pub signed_by: String,
    /// The manifest's signature, hex.
    pub signature: String,
    /// The permissions the signed manifest asks for, for display. They are
    /// granted by the manifest, at install, not by this list.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Release notes.
    #[serde(default)]
    pub release_notes: Option<String>,
    /// Skills it needs, as Cargo-style version requirements.
    #[serde(default)]
    pub dependencies: Vec<SkillDependency>,
    /// Whether it was yanked. A yanked version is still served to whoever
    /// asks for it by version, but installs and ranges skip it.
    #[serde(default)]
    pub yanked: bool,
    /// Why.
    #[serde(default)]
    pub yank_reason: Option<String>,
}

/// A skill, as the registry keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillRecord {
    /// The name, which is also its tool name.
    pub name: String,
    /// The publisher that owns the name.
    pub publisher: String,
    /// From the latest published manifest.
    pub description: String,
    /// Categories.
    #[serde(default)]
    pub categories: Vec<SkillCategory>,
    /// Search tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// License.
    pub license: SkillLicense,
    /// Homepage.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Source repository.
    #[serde(default)]
    pub repository: Option<String>,
    /// When the first version was published.
    pub created_at: u64,
    /// When the last version was published or yanked.
    pub updated_at: u64,
    /// Every version ever published, oldest first.
    pub versions: Vec<VersionRecord>,
}

impl SkillRecord {
    /// The version installs should take: the highest that isn't yanked or a
    /// prerelease, else the highest that isn't yanked, else the highest.
    #[must_use]
    pub fn latest(&self) -> Option<&VersionRecord> {
        let parsed = |v: &VersionRecord| semver::Version::parse(&v.version).ok();
        let best = |filter: &dyn Fn(&VersionRecord, &semver::Version) -> bool| {
            self.versions
                .iter()
                .filter_map(|v| parsed(v).map(|p| (v, p)))
                .filter(|(v, p)| filter(v, p))
                .max_by(|a, b| a.1.cmp(&b.1))
                .map(|(v, _)| v)
        };
        best(&|v, p| !v.yanked && p.pre.is_empty())
            .or_else(|| best(&|v, _| !v.yanked))
            .or_else(|| best(&|_, _| true))
    }

    fn version(&self, version: &str) -> Option<&VersionRecord> {
        self.versions.iter().find(|v| v.version == version)
    }
}

/// What to publish a package as, beyond what its signed manifest says.
#[derive(Debug, Clone, Default)]
pub struct PublishRequest {
    /// The publisher id. The package must be signed with its key.
    pub publisher: String,
    /// Categories. Empty keeps the skill's current ones.
    pub categories: Vec<SkillCategory>,
    /// Tags. Empty keeps the skill's current ones.
    pub tags: Vec<String>,
    /// License. `None` keeps the current one (MIT for a new skill).
    pub license: Option<SkillLicense>,
    /// Release notes for this version.
    pub release_notes: Option<String>,
    /// Skills this version needs. Each must be in the registry with a
    /// version that matches and isn't yanked.
    pub dependencies: Vec<SkillDependency>,
    /// Homepage. `None` keeps the current one.
    pub homepage: Option<String>,
    /// Source repository. `None` keeps the current one.
    pub repository: Option<String>,
}

impl PublishRequest {
    /// Publish as `publisher`, with nothing else set.
    pub fn new(publisher: impl Into<String>) -> Self {
        Self {
            publisher: publisher.into(),
            ..Self::default()
        }
    }
}

/// What [`RegistryStore::check`] found wrong with one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckProblem {
    /// The skill.
    pub name: String,
    /// The version.
    pub version: String,
    /// What is wrong.
    pub problem: String,
}

/// A registry directory. Cheap to clone; clones share one write lock.
#[derive(Debug, Clone)]
pub struct RegistryStore {
    root: PathBuf,
    max_module_bytes: u64,
    write_lock: Arc<Mutex<()>>,
}

fn io_error(path: &Path, e: impl std::fmt::Display) -> RegistryStoreError {
    RegistryStoreError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Reads at most `limit` bytes of `path`, refusing a longer file.
fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|e| io_error(path, e))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, e))?;
    if bytes.len() as u64 > limit {
        return Err(RegistryStoreError::Invalid(format!(
            "{} is larger than the {limit}-byte limit",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Writes `bytes` to `path` by renaming a temporary file over it, so a
/// reader sees the old file or the new one, never part of one.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| RegistryStoreError::Invalid(format!("{} has no parent", path.display())))?;
    std::fs::create_dir_all(dir).map_err(|e| io_error(dir, e))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    std::fs::write(&tmp, bytes).map_err(|e| io_error(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_error(path, e)
    })
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| RegistryStoreError::Invalid(format!("{}: {e}", path.display())))?;
    write_atomic(path, &bytes)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|e| io_error(path, e))?;
    serde_json::from_slice(&bytes).map_err(|e| io_error(path, e))
}

fn check_name(name: &str) -> Result<()> {
    if is_safe_component(name) {
        Ok(())
    } else {
        Err(RegistryStoreError::Invalid(format!(
            "{name:?} can't be a skill name: use letters, digits, '.', '-', '_' or '+', starting with a letter or digit"
        )))
    }
}

/// A version must be semver and safe in a path.
fn check_version(version: &str) -> Result<semver::Version> {
    if !is_safe_component(version) {
        return Err(RegistryStoreError::Invalid(format!(
            "{version:?} can't be a version"
        )));
    }
    semver::Version::parse(version).map_err(|e| {
        RegistryStoreError::Invalid(format!("{version:?} is not a semver version: {e}"))
    })
}

/// A hex Ed25519 public key, normalized to lower case.
fn normalize_key(key: &str) -> Result<String> {
    let key = key.trim().to_ascii_lowercase();
    let bytes: [u8; 32] = hex::decode(&key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            RegistryStoreError::Invalid(format!(
                "'{key}' is not a hex Ed25519 public key (64 hex characters)"
            ))
        })?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| {
        RegistryStoreError::Invalid(format!("'{key}' is not a valid Ed25519 public key: {e}"))
    })?;
    Ok(key)
}

/// The signed manifest's permissions, as display strings.
fn permission_summary(manifest: &SkillManifest) -> Vec<String> {
    let p = &manifest.permissions;
    let mut out = Vec::new();
    if p.network {
        out.push("network".to_string());
    }
    out.extend(p.filesystem.iter().map(|g| format!("filesystem:{g}")));
    out.extend(p.env_vars.iter().map(|g| format!("env:{g}")));
    out.push(format!("max_memory_mb:{}", p.max_memory_mb));
    out.push(format!("max_execution_ms:{}", p.max_execution_ms));
    out
}

impl RegistryStore {
    /// Creates a registry in `root` (made if missing), or opens the one
    /// already there.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Io`] if the directory can't be made or written.
    pub fn init(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("skills")).map_err(|e| io_error(&root, e))?;
        let publishers = root.join("publishers.json");
        if !publishers.exists() {
            write_json(&publishers, &PublishersFile::default())?;
        }
        Self::open(root)
    }

    /// Opens the registry in `root`.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::NotARegistry`] if `root` has no `publishers.json`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.join("publishers.json").is_file() {
            return Err(RegistryStoreError::NotARegistry(root));
        }
        Ok(Self {
            root,
            max_module_bytes: DEFAULT_MAX_MODULE_BYTES,
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Accept modules up to `bytes` long.
    #[must_use]
    pub fn with_max_module_bytes(mut self, bytes: u64) -> Self {
        self.max_module_bytes = bytes;
        self
    }

    /// The registry's directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        // A panic while holding the lock leaves nothing half-written: every
        // write is a rename. So a poisoned lock is still safe to take.
        self.write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn skill_dir(&self, name: &str) -> PathBuf {
        self.root.join("skills").join(name)
    }

    fn record_path(&self, name: &str) -> PathBuf {
        self.skill_dir(name).join("skill.json")
    }

    fn version_dir(&self, name: &str, version: &str) -> PathBuf {
        self.skill_dir(name).join(version)
    }

    /// Every publisher.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Io`] if `publishers.json` can't be read.
    pub fn publishers(&self) -> Result<Vec<RegistryPublisher>> {
        Ok(read_json::<PublishersFile>(&self.root.join("publishers.json"))?.publishers)
    }

    /// The publisher `id`.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::UnknownPublisher`] if there is none.
    pub fn publisher(&self, id: &str) -> Result<RegistryPublisher> {
        self.publishers()?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| RegistryStoreError::UnknownPublisher(id.to_string()))
    }

    /// Adds a publisher who signs with `public_key` (hex Ed25519).
    ///
    /// # Errors
    ///
    /// - [`RegistryStoreError::Invalid`] if the id isn't a safe name or the
    ///   key isn't an Ed25519 public key;
    /// - [`RegistryStoreError::PublisherExists`] if the id or the key is
    ///   already listed: one key, one publisher, so a signature names one.
    pub fn add_publisher(
        &self,
        id: &str,
        name: &str,
        public_key: &str,
    ) -> Result<RegistryPublisher> {
        check_name(id)?;
        let public_key = normalize_key(public_key)?;
        let _guard = self.lock();
        let path = self.root.join("publishers.json");
        let mut file: PublishersFile = read_json(&path)?;
        if let Some(existing) = file
            .publishers
            .iter()
            .find(|p| p.id == id || p.public_key == public_key)
        {
            return Err(RegistryStoreError::PublisherExists(existing.id.clone()));
        }
        let publisher = RegistryPublisher {
            id: id.to_string(),
            name: name.to_string(),
            public_key,
            added_at: now_secs(),
        };
        file.publishers.push(publisher.clone());
        write_json(&path, &file)?;
        Ok(publisher)
    }

    /// The record of skill `name`, if it is published.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Invalid`] for an unsafe name;
    /// [`RegistryStoreError::Io`] if its record can't be read.
    pub fn record(&self, name: &str) -> Result<Option<SkillRecord>> {
        check_name(name)?;
        let path = self.record_path(name);
        if !path.is_file() {
            return Ok(None);
        }
        read_json(&path).map(Some)
    }

    /// Every published skill, by name.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Io`] if the skills directory or a record can't
    /// be read.
    pub fn records(&self) -> Result<Vec<SkillRecord>> {
        let dir = self.root.join("skills");
        let mut records = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(|e| io_error(&dir, e))? {
            let entry = entry.map_err(|e| io_error(&dir, e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_safe_component(&name) {
                continue;
            }
            if let Some(record) = self.record(&name)? {
                records.push(record);
            }
        }
        records.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(records)
    }

    /// Publishes the package in `package_dir` (`skill.yaml` and
    /// `{name}.wasm`, as `package_skill` writes them).
    ///
    /// # Errors
    ///
    /// Refuses, writing nothing:
    /// - a package without a manifest or module, or one over the limits;
    /// - a name that isn't safe, a version that isn't semver, a `wasm_path`
    ///   other than `{name}.wasm`;
    /// - an unknown publisher, a manifest not signed by its key, or one whose
    ///   signature doesn't cover this module ([`RegistryStoreError::Signature`]);
    /// - a name another publisher owns ([`RegistryStoreError::NotOwner`]);
    /// - a version already published, yanked or not
    ///   ([`RegistryStoreError::VersionExists`]);
    /// - a dependency on itself, or one the registry can't satisfy.
    pub fn publish(
        &self,
        package_dir: impl AsRef<Path>,
        request: &PublishRequest,
    ) -> Result<VersionRecord> {
        let package_dir = package_dir.as_ref();
        let manifest_path = package_dir.join(MANIFEST_FILE);
        let manifest_bytes = read_capped(&manifest_path, MAX_MANIFEST_BYTES as u64)?;
        let manifest_text = String::from_utf8(manifest_bytes.clone()).map_err(|_| {
            RegistryStoreError::Invalid(format!("{} isn't UTF-8", manifest_path.display()))
        })?;
        let manifest: SkillManifest = serde_saphyr::from_str(&manifest_text).map_err(|e| {
            RegistryStoreError::Invalid(format!("{}: {e}", manifest_path.display()))
        })?;
        manifest
            .validate()
            .map_err(|e| RegistryStoreError::Invalid(e.to_string()))?;
        let name = manifest.name.clone();
        let version = manifest.version.clone();
        check_name(&name)?;
        check_version(&version)?;
        let module_file = format!("{name}.wasm");
        if manifest.wasm_path != Path::new(&module_file) {
            return Err(RegistryStoreError::Invalid(format!(
                "{name} {version}: wasm_path is {}, not {module_file}; package it with `make skills` or package_skill",
                manifest.wasm_path.display()
            )));
        }
        let module = read_capped(&package_dir.join(&module_file), self.max_module_bytes)?;

        let publisher = self.publisher(&request.publisher)?;
        let signature_error = |reason: String| RegistryStoreError::Signature {
            name: name.clone(),
            version: version.clone(),
            publisher: publisher.id.clone(),
            reason,
        };
        let (Some(signed_by), Some(signature)) = (&manifest.signed_by, &manifest.signature) else {
            return Err(signature_error(
                "the manifest is unsigned; set SKILL_KEY when packaging".to_string(),
            ));
        };
        let verifier = SkillSignatureVerifier::try_new(SignatureConfig {
            trusted_keys: vec![publisher.public_key.clone()],
            ..SignatureConfig::strict()
        })
        .map_err(|e| signature_error(e.to_string()))?;
        let digest = module_digest(&module);
        verifier
            .verify(&manifest, &digest)
            .map_err(|e| signature_error(e.to_string()))?;

        for tag in &request.tags {
            if tag.is_empty() || tag.len() > 64 || tag.chars().any(char::is_control) {
                return Err(RegistryStoreError::Invalid(format!(
                    "{tag:?} can't be a tag: 1-64 characters, no control characters"
                )));
            }
        }

        let _guard = self.lock();
        let existing = self.record(&name)?;
        if let Some(record) = &existing {
            if record.publisher != publisher.id {
                return Err(RegistryStoreError::NotOwner {
                    name,
                    owner: record.publisher.clone(),
                    publisher: publisher.id,
                });
            }
            if record.version(&version).is_some() {
                return Err(RegistryStoreError::VersionExists { name, version });
            }
        }
        self.check_dependencies(&name, &request.dependencies)?;

        // The version's files first, under a temporary name, then renamed
        // into place: a version directory exists only whole.
        let version_dir = self.version_dir(&name, &version);
        if version_dir.exists() {
            // Left by a publish that failed after writing its files and
            // before its record: the record decides, and it lists no such
            // version, so replace them.
            std::fs::remove_dir_all(&version_dir).map_err(|e| io_error(&version_dir, e))?;
        }
        let staging = self
            .skill_dir(&name)
            .join(format!(".{version}.{}.tmp", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&staging).map_err(|e| io_error(&staging, e))?;
        let staged = (|| {
            std::fs::write(staging.join(&module_file), &module)
                .map_err(|e| io_error(&staging, e))?;
            std::fs::write(staging.join(MANIFEST_FILE), &manifest_bytes)
                .map_err(|e| io_error(&staging, e))?;
            std::fs::rename(&staging, &version_dir).map_err(|e| io_error(&version_dir, e))
        })();
        if let Err(e) = staged {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }

        let now = now_secs();
        let entry = VersionRecord {
            version: version.clone(),
            published_at: now,
            wasm_size: module.len() as u64,
            wasm_hash: hex::encode(digest),
            signed_by: signed_by.to_ascii_lowercase(),
            signature: signature.clone(),
            permissions: permission_summary(&manifest),
            release_notes: request.release_notes.clone(),
            dependencies: request.dependencies.clone(),
            yanked: false,
            yank_reason: None,
        };
        let mut record = existing.unwrap_or_else(|| SkillRecord {
            name: name.clone(),
            publisher: publisher.id.clone(),
            description: String::new(),
            categories: Vec::new(),
            tags: Vec::new(),
            license: SkillLicense::Mit,
            homepage: None,
            repository: None,
            created_at: now,
            updated_at: now,
            versions: Vec::new(),
        });
        record.versions.push(entry.clone());
        // The description follows the latest version's signed manifest.
        if record.latest().is_some_and(|v| v.version == version) {
            record.description = manifest.description.clone();
        }
        if !request.categories.is_empty() {
            record.categories = request.categories.clone();
        }
        if !request.tags.is_empty() {
            record.tags = request.tags.clone();
        }
        if let Some(license) = &request.license {
            record.license = license.clone();
        }
        if request.homepage.is_some() {
            record.homepage = request.homepage.clone();
        }
        if request.repository.is_some() {
            record.repository = request.repository.clone();
        }
        record.updated_at = now;
        if let Err(e) = write_json(&self.record_path(&name), &record) {
            let _ = std::fs::remove_dir_all(&version_dir);
            return Err(e);
        }
        Ok(entry)
    }

    /// Each dependency must name another skill the registry has, with a
    /// version that matches and isn't yanked, so what is published can be
    /// installed.
    fn check_dependencies(&self, name: &str, dependencies: &[SkillDependency]) -> Result<()> {
        for dep in dependencies {
            check_name(&dep.name)?;
            if dep.name == name {
                return Err(RegistryStoreError::Invalid(format!(
                    "{name} can't depend on itself"
                )));
            }
            let req = semver::VersionReq::parse(&dep.version_req).map_err(|e| {
                RegistryStoreError::Invalid(format!(
                    "dependency {} {:?} is not a version requirement: {e}",
                    dep.name, dep.version_req
                ))
            })?;
            if dep.optional {
                continue;
            }
            let satisfied = self.record(&dep.name)?.is_some_and(|record| {
                record.versions.iter().any(|v| {
                    !v.yanked && semver::Version::parse(&v.version).is_ok_and(|p| req.matches(&p))
                })
            });
            if !satisfied {
                return Err(RegistryStoreError::Invalid(format!(
                    "dependency {} {} isn't in this registry, or every matching version is yanked",
                    dep.name, dep.version_req
                )));
            }
        }
        Ok(())
    }

    /// Yanks `name` `version`, or with `reason` `None`, unyanks it.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::NotFound`] if the version isn't published.
    pub fn set_yanked(&self, name: &str, version: &str, reason: Option<&str>) -> Result<()> {
        check_name(name)?;
        let _guard = self.lock();
        let mut record = self
            .record(name)?
            .ok_or_else(|| RegistryStoreError::NotFound(name.to_string()))?;
        let entry = record
            .versions
            .iter_mut()
            .find(|v| v.version == version)
            .ok_or_else(|| RegistryStoreError::NotFound(format!("{name} {version}")))?;
        entry.yanked = reason.is_some();
        entry.yank_reason = reason.map(str::to_string);
        record.updated_at = now_secs();
        write_json(&self.record_path(name), &record)
    }

    /// Download counts, by skill. Kept apart from the records so the server,
    /// which counts, never rewrites what publishing writes.
    fn downloads(&self, name: &str) -> u64 {
        let path = self.skill_dir(name).join("downloads.json");
        read_json::<u64>(&path).unwrap_or(0)
    }

    /// Counts one download of `name`.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Io`] if the count can't be written.
    pub fn record_download(&self, name: &str) -> Result<()> {
        check_name(name)?;
        let _guard = self.lock();
        let count = self.downloads(name).saturating_add(1);
        write_json(&self.skill_dir(name).join("downloads.json"), &count)
    }

    /// The skill as the marketplace API describes it.
    ///
    /// # Errors
    ///
    /// As [`RegistryStore::record`], and [`RegistryStoreError::UnknownPublisher`]
    /// if its owner was removed from `publishers.json`.
    pub fn listing(&self, name: &str) -> Result<Option<MarketplaceSkill>> {
        let Some(record) = self.record(name)? else {
            return Ok(None);
        };
        let publishers: HashMap<String, RegistryPublisher> = self
            .publishers()?
            .into_iter()
            .map(|p| (p.id.clone(), p))
            .collect();
        self.to_listing(record, &publishers).map(Some)
    }

    fn to_listing(
        &self,
        record: SkillRecord,
        publishers: &HashMap<String, RegistryPublisher>,
    ) -> Result<MarketplaceSkill> {
        let owner = publishers
            .get(&record.publisher)
            .ok_or_else(|| RegistryStoreError::UnknownPublisher(record.publisher.clone()))?;
        let latest = record
            .latest()
            .cloned()
            .ok_or_else(|| RegistryStoreError::Corrupt {
                name: record.name.clone(),
                version: String::new(),
                reason: "no versions".to_string(),
            })?;
        let downloads = self.downloads(&record.name);
        Ok(MarketplaceSkill {
            id: record.name.clone(),
            name: record.name.clone(),
            version: latest.version.clone(),
            versions: record.versions.iter().map(|v| v.version.clone()).collect(),
            description: record.description.clone(),
            readme: None,
            categories: record.categories.clone(),
            tags: record.tags.clone(),
            license: record.license.clone(),
            publisher: Publisher {
                id: owner.id.clone(),
                name: owner.name.clone(),
                email: None,
                website: None,
                // The registry checks every version's signature against the
                // publisher's key; it never checks who holds the key.
                verified: false,
                public_key: Some(owner.public_key.clone()),
                member_since: owner.added_at,
            },
            dependencies: latest.dependencies.clone(),
            downloads,
            rating: 0.0,
            rating_count: 0,
            created_at: record.created_at,
            updated_at: record.updated_at,
            homepage: record.homepage.clone(),
            repository: record.repository.clone(),
            documentation: None,
            security_audits: Vec::new(),
            required_permissions: latest.permissions.clone(),
            wasm_size: latest.wasm_size,
            wasm_hash: latest.wasm_hash.clone(),
            signature: Some(latest.signature.clone()),
            deprecated: false,
            deprecation_message: None,
        })
    }

    /// One version, as the marketplace API describes it.
    ///
    /// # Errors
    ///
    /// As [`RegistryStore::record`].
    pub fn version(&self, name: &str, version: &str) -> Result<Option<SkillVersion>> {
        Ok(self.record(name)?.and_then(|record| {
            record.version(version).map(|v| SkillVersion {
                version: v.version.clone(),
                release_notes: v.release_notes.clone(),
                published_at: v.published_at,
                wasm_size: v.wasm_size,
                wasm_hash: v.wasm_hash.clone(),
                signature: Some(v.signature.clone()),
                yanked: v.yanked,
                yank_reason: v.yank_reason.clone(),
            })
        }))
    }

    /// The stored file `file` of a published version, if the record lists it.
    fn version_file(&self, name: &str, version: &str, file: &str) -> Result<Option<Vec<u8>>> {
        let Some(record) = self.record(name)? else {
            return Ok(None);
        };
        if record.version(version).is_none() {
            return Ok(None);
        }
        let path = self.version_dir(name, version).join(file);
        std::fs::read(&path)
            .map(Some)
            .map_err(|e| RegistryStoreError::Corrupt {
                name: name.to_string(),
                version: version.to_string(),
                reason: format!("{}: {e}", path.display()),
            })
    }

    /// A version's module, checked against the hash it was published with.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Corrupt`] if it is missing or changed since.
    pub fn module(&self, name: &str, version: &str) -> Result<Option<Vec<u8>>> {
        let Some(bytes) = self.version_file(name, version, &format!("{name}.wasm"))? else {
            return Ok(None);
        };
        let expected = self
            .record(name)?
            .and_then(|r| r.version(version).map(|v| v.wasm_hash.clone()))
            .unwrap_or_default();
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != expected {
            return Err(RegistryStoreError::Corrupt {
                name: name.to_string(),
                version: version.to_string(),
                reason: format!("the module's SHA-256 is {actual}, published as {expected}"),
            });
        }
        Ok(Some(bytes))
    }

    /// A version's signed manifest, byte for byte as published.
    ///
    /// # Errors
    ///
    /// [`RegistryStoreError::Corrupt`] if it is missing.
    pub fn manifest(&self, name: &str, version: &str) -> Result<Option<Vec<u8>>> {
        self.version_file(name, version, MANIFEST_FILE)
    }

    /// Searches the registry as `POST /skills/search` does.
    ///
    /// The query matches, ignoring case, a substring of the name, the
    /// description or a tag. Categories, tags, publisher and licenses must
    /// all match when given. `min_rating` filters out every skill, since the
    /// registry keeps no ratings. Pages hold up to [`MAX_PAGE_SIZE`].
    ///
    /// # Errors
    ///
    /// As [`RegistryStore::records`].
    pub fn search(&self, query: &SkillQuery) -> Result<SearchResults> {
        let publishers: HashMap<String, RegistryPublisher> = self
            .publishers()?
            .into_iter()
            .map(|p| (p.id.clone(), p))
            .collect();
        let needle = query
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let mut skills = Vec::new();
        for record in self.records()? {
            if let Some(needle) = &needle {
                let hit = record.name.to_lowercase().contains(needle)
                    || record.description.to_lowercase().contains(needle)
                    || record
                        .tags
                        .iter()
                        .any(|t| t.to_lowercase().contains(needle));
                if !hit {
                    continue;
                }
            }
            if let Some(categories) = &query.categories {
                if !categories.iter().all(|c| record.categories.contains(c)) {
                    continue;
                }
            }
            if let Some(tags) = &query.tags {
                if !tags.iter().all(|t| record.tags.contains(t)) {
                    continue;
                }
            }
            if let Some(publisher) = &query.publisher {
                if &record.publisher != publisher {
                    continue;
                }
            }
            if let Some(licenses) = &query.licenses {
                if !licenses.contains(&record.license) {
                    continue;
                }
            }
            if query.min_rating.is_some_and(|r| r > 0.0) {
                continue;
            }
            // A skill whose owner was removed isn't listed.
            if let Ok(listing) = self.to_listing(record, &publishers) {
                skills.push(listing);
            }
        }
        match query.sort {
            SortOrder::Relevance => {
                // An exact name first, then names that start with the query.
                let rank = |s: &MarketplaceSkill| match &needle {
                    Some(n) if s.name.to_lowercase() == *n => 0,
                    Some(n) if s.name.to_lowercase().starts_with(n.as_str()) => 1,
                    _ => 2,
                };
                skills.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.name.cmp(&b.name)));
            }
            SortOrder::Downloads => skills.sort_by_key(|s| std::cmp::Reverse(s.downloads)),
            SortOrder::Rating => {}
            SortOrder::Updated => skills.sort_by_key(|s| std::cmp::Reverse(s.updated_at)),
            SortOrder::Created => skills.sort_by_key(|s| std::cmp::Reverse(s.created_at)),
            SortOrder::Name => skills.sort_by(|a, b| a.name.cmp(&b.name)),
        }
        let page_size = match query.page_size {
            0 => DEFAULT_PAGE_SIZE,
            n => n.min(MAX_PAGE_SIZE),
        };
        let total = skills.len();
        let start = query.page.saturating_mul(page_size).min(total);
        let end = start.saturating_add(page_size).min(total);
        Ok(SearchResults {
            skills: skills.drain(start..end).collect(),
            total,
            page: query.page,
            page_size,
            has_more: end < total,
        })
    }

    /// Checks every published version: its files are there, its module
    /// matches its hash, and its manifest is for it and signed, over that
    /// module, by the key it was published with, which is still its owner's.
    ///
    /// # Errors
    ///
    /// As [`RegistryStore::records`]. Problems with versions are returned,
    /// not raised.
    pub fn check(&self) -> Result<Vec<CheckProblem>> {
        let publishers: HashMap<String, RegistryPublisher> = self
            .publishers()?
            .into_iter()
            .map(|p| (p.id.clone(), p))
            .collect();
        let mut problems = Vec::new();
        for record in self.records()? {
            let owner_key = publishers.get(&record.publisher).map(|p| &p.public_key);
            for entry in &record.versions {
                let problem = |problem: String| CheckProblem {
                    name: record.name.clone(),
                    version: entry.version.clone(),
                    problem,
                };
                let Some(owner_key) = owner_key else {
                    problems.push(problem(format!(
                        "its publisher '{}' isn't in publishers.json",
                        record.publisher
                    )));
                    continue;
                };
                if &entry.signed_by != owner_key {
                    problems.push(problem(format!(
                        "signed by {}, but its publisher's key is {owner_key}",
                        entry.signed_by
                    )));
                }
                let module = match self.module(&record.name, &entry.version) {
                    Ok(Some(module)) => module,
                    Ok(None) => continue,
                    Err(e) => {
                        problems.push(problem(e.to_string()));
                        continue;
                    }
                };
                let manifest = match self.manifest(&record.name, &entry.version) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => continue,
                    Err(e) => {
                        problems.push(problem(e.to_string()));
                        continue;
                    }
                };
                let parsed: std::result::Result<SkillManifest, String> =
                    String::from_utf8(manifest)
                        .map_err(|e| e.to_string())
                        .and_then(|t| serde_saphyr::from_str(&t).map_err(|e| e.to_string()));
                let manifest = match parsed {
                    Ok(m) => m,
                    Err(e) => {
                        problems.push(problem(format!("the manifest doesn't parse: {e}")));
                        continue;
                    }
                };
                if manifest.name != record.name || manifest.version != entry.version {
                    problems.push(problem(format!(
                        "the manifest is for {} {}",
                        manifest.name, manifest.version
                    )));
                    continue;
                }
                let verified = SkillSignatureVerifier::try_new(SignatureConfig {
                    trusted_keys: vec![entry.signed_by.clone()],
                    ..SignatureConfig::strict()
                })
                .and_then(|v| v.verify(&manifest, &module_digest(&module)));
                if let Err(e) = verified {
                    problems.push(problem(format!("signature: {e}")));
                }
            }
        }
        Ok(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::packaging::package_skill;
    use ed25519_dalek::SigningKey;

    const MODULE: &[u8] = b"(module)";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn key_hex(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    /// Packages `name` `version` into a new directory under `dir`, signed
    /// with `key` if given; returns the package directory.
    fn package(
        dir: &Path,
        name: &str,
        version: &str,
        module: &[u8],
        key: Option<&SigningKey>,
    ) -> PathBuf {
        let work = dir.join(format!("work-{name}-{version}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&work).unwrap();
        let template = work.join("skill.yaml.in");
        std::fs::write(
            &template,
            format!(
                "name: {name}\nversion: \"{version}\"\ndescription: The {name} skill\ninput_schema: {{}}\noutput_schema: {{}}\n"
            ),
        )
        .unwrap();
        let module_path = work.join("module.wasm");
        std::fs::write(&module_path, module).unwrap();
        let out = work.join("out");
        package_skill(&template, &module_path, &out, key).unwrap();
        out.join(name)
    }

    fn store(dir: &Path) -> RegistryStore {
        let store = RegistryStore::init(dir.join("registry")).unwrap();
        store
            .add_publisher("acme", "ACME", &key_hex(&key(1)))
            .unwrap();
        store
    }

    #[test]
    fn open_refuses_a_directory_that_is_not_a_registry() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            RegistryStore::open(dir.path()),
            Err(RegistryStoreError::NotARegistry(_))
        ));
        RegistryStore::init(dir.path()).unwrap();
        RegistryStore::open(dir.path()).unwrap();
        // init on an existing registry keeps its publishers.
        let store = RegistryStore::init(dir.path()).unwrap();
        store.add_publisher("a", "A", &key_hex(&key(1))).unwrap();
        assert_eq!(
            RegistryStore::init(dir.path())
                .unwrap()
                .publishers()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn publishers_need_a_unique_id_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        assert!(matches!(
            store.add_publisher("acme", "Other", &key_hex(&key(2))),
            Err(RegistryStoreError::PublisherExists(id)) if id == "acme"
        ));
        assert!(matches!(
            store.add_publisher("other", "Other", &key_hex(&key(1)).to_uppercase()),
            Err(RegistryStoreError::PublisherExists(id)) if id == "acme"
        ));
        assert!(matches!(
            store.add_publisher("other", "Other", "not hex"),
            Err(RegistryStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.add_publisher("../x", "Other", &key_hex(&key(3))),
            Err(RegistryStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.publisher("nobody"),
            Err(RegistryStoreError::UnknownPublisher(_))
        ));
    }

    #[test]
    fn a_signed_package_is_published_as_packaged() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let pkg = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(1)));
        let request = PublishRequest {
            tags: vec!["math".into()],
            categories: vec![SkillCategory::Math],
            release_notes: Some("first".into()),
            ..PublishRequest::new("acme")
        };
        let entry = store.publish(&pkg, &request).unwrap();
        assert_eq!(entry.wasm_hash, hex::encode(Sha256::digest(MODULE)));
        assert_eq!(entry.signed_by, key_hex(&key(1)));
        assert!(entry.permissions.contains(&"max_memory_mb:64".to_string()));

        assert_eq!(
            store.manifest("calc", "1.0.0").unwrap().unwrap(),
            std::fs::read(pkg.join("skill.yaml")).unwrap(),
            "the manifest is kept byte for byte"
        );
        assert_eq!(store.module("calc", "1.0.0").unwrap().unwrap(), MODULE);

        let listing = store.listing("calc").unwrap().unwrap();
        assert_eq!(listing.version, "1.0.0");
        assert_eq!(listing.versions, vec!["1.0.0"]);
        assert_eq!(listing.description, "The calc skill");
        assert_eq!(listing.publisher.id, "acme");
        assert_eq!(listing.publisher.public_key, Some(key_hex(&key(1))));
        assert!(!listing.publisher.verified);
        assert_eq!(listing.tags, vec!["math"]);

        let version = store.version("calc", "1.0.0").unwrap().unwrap();
        assert_eq!(version.release_notes.as_deref(), Some("first"));
        assert!(!version.yanked);
        assert!(store.version("calc", "2.0.0").unwrap().is_none());
        assert!(store.module("calc", "2.0.0").unwrap().is_none());
        assert!(store.listing("other").unwrap().is_none());
        assert!(store.check().unwrap().is_empty());
    }

    #[test]
    fn unsigned_or_wrongly_signed_packages_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let unsigned = package(dir.path(), "calc", "1.0.0", MODULE, None);
        assert!(matches!(
            store.publish(&unsigned, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Signature { .. })
        ));
        let other_key = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(2)));
        assert!(matches!(
            store.publish(&other_key, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Signature { .. })
        ));
        // Signed over another module.
        let swapped = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(1)));
        std::fs::write(swapped.join("calc.wasm"), b"(module (memory 1))").unwrap();
        assert!(matches!(
            store.publish(&swapped, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Signature { .. })
        ));
        // Signed, then a field changed.
        let edited = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(1)));
        let text = std::fs::read_to_string(edited.join("skill.yaml")).unwrap();
        std::fs::write(
            edited.join("skill.yaml"),
            text.replace("network: false", "network: true"),
        )
        .unwrap();
        assert!(matches!(
            store.publish(&edited, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Signature { .. })
        ));
        assert!(matches!(
            store.publish(&swapped, &PublishRequest::new("nobody")),
            Err(RegistryStoreError::UnknownPublisher(_))
        ));
        assert!(store.records().unwrap().is_empty(), "nothing was written");
    }

    #[test]
    fn packages_with_bad_names_versions_or_paths_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let pkg = package(dir.path(), "calc", "1.0", MODULE, Some(&key(1)));
        assert!(matches!(
            store.publish(&pkg, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Invalid(m)) if m.contains("semver")
        ));
        let pkg = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(1)));
        let text = std::fs::read_to_string(pkg.join("skill.yaml")).unwrap();
        std::fs::write(
            pkg.join("skill.yaml"),
            text.replace("wasm_path: calc.wasm", "wasm_path: ../calc.wasm"),
        )
        .unwrap();
        assert!(matches!(
            store.publish(&pkg, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Invalid(m)) if m.contains("wasm_path")
        ));
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(matches!(
            store.publish(&empty, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Io { .. })
        ));
        let big = package(dir.path(), "big", "1.0.0", &[0u8; 2048], Some(&key(1)));
        assert!(matches!(
            store
                .clone()
                .with_max_module_bytes(1024)
                .publish(&big, &PublishRequest::new("acme")),
            Err(RegistryStoreError::Invalid(m)) if m.contains("limit")
        ));
        let pkg = package(dir.path(), "tagged", "1.0.0", MODULE, Some(&key(1)));
        let request = PublishRequest {
            tags: vec!["bad\ntag".into()],
            ..PublishRequest::new("acme")
        };
        assert!(matches!(
            store.publish(&pkg, &request),
            Err(RegistryStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.record("../x"),
            Err(RegistryStoreError::Invalid(_))
        ));
    }

    #[test]
    fn versions_are_immutable_and_names_have_one_owner() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        store
            .add_publisher("mallory", "Mallory", &key_hex(&key(9)))
            .unwrap();
        let first = package(dir.path(), "calc", "1.0.0", MODULE, Some(&key(1)));
        store.publish(&first, &PublishRequest::new("acme")).unwrap();

        let again = package(
            dir.path(),
            "calc",
            "1.0.0",
            b"(module (memory 1))",
            Some(&key(1)),
        );
        assert!(matches!(
            store.publish(&again, &PublishRequest::new("acme")),
            Err(RegistryStoreError::VersionExists { .. })
        ));
        store.set_yanked("calc", "1.0.0", Some("bad")).unwrap();
        assert!(
            matches!(
                store.publish(&again, &PublishRequest::new("acme")),
                Err(RegistryStoreError::VersionExists { .. })
            ),
            "a yanked version isn't replaced either"
        );

        let takeover = package(dir.path(), "calc", "2.0.0", MODULE, Some(&key(9)));
        assert!(matches!(
            store.publish(&takeover, &PublishRequest::new("mallory")),
            Err(RegistryStoreError::NotOwner { owner, .. }) if owner == "acme"
        ));
        assert_eq!(store.module("calc", "1.0.0").unwrap().unwrap(), MODULE);
    }

    #[test]
    fn latest_skips_yanked_versions_and_prereleases() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        for version in ["1.0.0", "1.2.0", "2.0.0-beta.1", "1.10.0"] {
            let pkg = package(dir.path(), "calc", version, MODULE, Some(&key(1)));
            store.publish(&pkg, &PublishRequest::new("acme")).unwrap();
        }
        let latest = |store: &RegistryStore| store.listing("calc").unwrap().unwrap().version;
        assert_eq!(latest(&store), "1.10.0", "semver order, not text order");
        store.set_yanked("calc", "1.10.0", Some("broken")).unwrap();
        assert_eq!(latest(&store), "1.2.0");
        let yanked = store.version("calc", "1.10.0").unwrap().unwrap();
        assert!(yanked.yanked);
        assert_eq!(yanked.yank_reason.as_deref(), Some("broken"));
        store.set_yanked("calc", "1.10.0", None).unwrap();
        assert_eq!(latest(&store), "1.10.0");
        assert!(matches!(
            store.set_yanked("calc", "9.9.9", Some("x")),
            Err(RegistryStoreError::NotFound(_))
        ));
        assert!(matches!(
            store.set_yanked("nope", "1.0.0", Some("x")),
            Err(RegistryStoreError::NotFound(_))
        ));
    }

    #[test]
    fn dependencies_must_be_installable() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let dep = |name: &str, req: &str| SkillDependency {
            name: name.into(),
            version_req: req.into(),
            optional: false,
        };
        let app = package(dir.path(), "app", "1.0.0", MODULE, Some(&key(1)));
        let request = |deps: Vec<SkillDependency>| PublishRequest {
            dependencies: deps,
            ..PublishRequest::new("acme")
        };
        assert!(matches!(
            store.publish(&app, &request(vec![dep("mathlib", "^1")])),
            Err(RegistryStoreError::Invalid(m)) if m.contains("mathlib")
        ));
        let lib = package(dir.path(), "mathlib", "1.3.0", MODULE, Some(&key(1)));
        store.publish(&lib, &PublishRequest::new("acme")).unwrap();
        assert!(matches!(
            store.publish(&app, &request(vec![dep("mathlib", "not a req")])),
            Err(RegistryStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.publish(&app, &request(vec![dep("mathlib", "^2")])),
            Err(RegistryStoreError::Invalid(_))
        ));
        assert!(matches!(
            store.publish(&app, &request(vec![dep("app", "^1")])),
            Err(RegistryStoreError::Invalid(m)) if m.contains("itself")
        ));
        let optional = SkillDependency {
            optional: true,
            ..dep("missing", "^1")
        };
        store
            .publish(&app, &request(vec![dep("mathlib", "^1"), optional]))
            .unwrap();
        assert_eq!(store.listing("app").unwrap().unwrap().dependencies.len(), 2);
    }

    #[test]
    fn search_filters_sorts_and_pages() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        for (name, tags) in [
            ("calculator", vec!["math"]),
            ("calc-pro", vec!["math", "pro"]),
            ("hasher", vec!["crypto"]),
        ] {
            let pkg = package(dir.path(), name, "1.0.0", MODULE, Some(&key(1)));
            let request = PublishRequest {
                tags: tags.into_iter().map(String::from).collect(),
                ..PublishRequest::new("acme")
            };
            store.publish(&pkg, &request).unwrap();
        }
        store.record_download("hasher").unwrap();
        store.record_download("hasher").unwrap();
        store.record_download("calc-pro").unwrap();

        let names = |results: SearchResults| -> Vec<String> {
            results.skills.into_iter().map(|s| s.name).collect()
        };
        assert_eq!(
            names(store.search(&SkillQuery::new("CALCULATOR")).unwrap()),
            vec!["calculator"]
        );
        assert_eq!(
            names(store.search(&SkillQuery::new("calc")).unwrap()),
            vec!["calc-pro", "calculator"]
        );
        assert_eq!(
            names(store.search(&SkillQuery::new("crypto")).unwrap()),
            vec!["hasher"],
            "tags match"
        );
        assert_eq!(
            names(store.search(&SkillQuery::new("").with_tag("pro")).unwrap()),
            vec!["calc-pro"]
        );
        assert!(store
            .search(&SkillQuery::new("").with_publisher("someone"))
            .unwrap()
            .skills
            .is_empty());
        assert!(store
            .search(&SkillQuery::new("").with_min_rating(3.0))
            .unwrap()
            .skills
            .is_empty());
        assert_eq!(
            names(
                store
                    .search(&SkillQuery::new("").with_sort(SortOrder::Downloads))
                    .unwrap()
            ),
            vec!["hasher", "calc-pro", "calculator"]
        );
        let page = store
            .search(
                &SkillQuery::new("")
                    .with_sort(SortOrder::Name)
                    .with_page_size(2)
                    .with_page(1),
            )
            .unwrap();
        assert_eq!(page.total, 3);
        assert!(!page.has_more);
        assert_eq!(names(page), vec!["hasher"]);
        let first = store
            .search(&SkillQuery::new("").with_page_size(2))
            .unwrap();
        assert!(first.has_more);
        let huge = store
            .search(
                &SkillQuery::new("")
                    .with_page_size(10_000)
                    .with_page(usize::MAX),
            )
            .unwrap();
        assert_eq!(huge.page_size, MAX_PAGE_SIZE);
        assert!(huge.skills.is_empty());
        assert_eq!(store.listing("hasher").unwrap().unwrap().downloads, 2);
    }

    #[test]
    fn check_finds_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        for name in ["one", "two", "three"] {
            let pkg = package(dir.path(), name, "1.0.0", MODULE, Some(&key(1)));
            store.publish(&pkg, &PublishRequest::new("acme")).unwrap();
        }
        let root = store.root().join("skills");
        std::fs::write(root.join("one/1.0.0/one.wasm"), b"(module (memory 1))").unwrap();
        assert!(matches!(
            store.module("one", "1.0.0"),
            Err(RegistryStoreError::Corrupt { .. })
        ));
        let manifest = root.join("two/1.0.0/skill.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, text.replace("The two skill", "Changed")).unwrap();
        std::fs::remove_file(root.join("three/1.0.0/skill.yaml")).unwrap();

        let problems = store.check().unwrap();
        let named: Vec<&str> = problems.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(named, vec!["one", "three", "two"], "{problems:?}");
        assert!(problems[2].problem.contains("signature"), "{problems:?}");
    }
}
