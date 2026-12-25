//! `vak`: the Verifiable Agent Kernel from the command line.
//!
//! Every command that touches a tool call goes through the same
//! `Kernel::execute` or `Kernel::evaluate_policy` an embedder calls, built
//! from the same configuration file. Nothing here decides on its own.
//!
//! Exit codes: 0 success, 1 error, 2 bad usage, 3 refused by policy or a
//! guard, 4 the tool ran and failed, 5 verification failed.

#![deny(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vak::audit::transparency::{verify_inclusion, MerkleLog, SignedTreeHead};
use vak::kernel::config::KernelConfig;
use vak::kernel::types::{canonical_json, AuditReceipt, KernelError, PolicyDecision};
use vak::kernel::{AuditLog, FileAuditLog, Kernel, SqliteAuditLog};
use vak::prelude::{AgentId, SessionId, ToolRequest};

#[cfg(feature = "registry")]
mod registry;

const EXIT_ERROR: u8 = 1;
const EXIT_REFUSED: u8 = 3;
const EXIT_TOOL_FAILED: u8 = 4;
const EXIT_VERIFY_FAILED: u8 = 5;

#[derive(Parser)]
#[command(
    name = "vak",
    version,
    about = "Check and run agent tool calls through the Verifiable Agent Kernel, and verify what it recorded",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a new Ed25519 secret key (hex) to FILE and print its public key.
    ///
    /// Use it as the audit key (`--key`) so tree heads stay verifiable across
    /// runs, or as a skill publisher key.
    Keygen {
        /// Where to write the secret key. Never overwritten.
        file: PathBuf,
    },
    /// Print the public key of a secret key file.
    Pubkey {
        /// A secret key written by `vak keygen`.
        file: PathBuf,
    },
    /// Ask the policy whether a tool call would be allowed. Runs nothing and
    /// records nothing; `vak run` also applies admission, budget and guards.
    Check(CallArgs),
    /// Run one tool call through the kernel and print the response with its
    /// receipt.
    Run {
        #[command(flatten)]
        call: CallArgs,
        /// Secret key that signs the audit tree heads (from `vak keygen`).
        /// Without it the key is new on every run, so receipts can't be
        /// checked against a key you already trust.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Work with a durable audit log (`audit.log_path`).
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Work with receipts returned by `vak run` or `Kernel::execute`.
    Receipt {
        #[command(subcommand)]
        command: ReceiptCommand,
    },
    /// Keep a skill registry and serve it (docs/adr/0026).
    #[cfg(feature = "registry")]
    Registry {
        #[command(subcommand)]
        command: registry::RegistryCommand,
    },
    /// Package skills, and find and install them from a registry.
    #[cfg(feature = "registry")]
    Skill {
        #[command(subcommand)]
        command: registry::SkillCommand,
    },
    /// Serve the kernel's MCP server over stdio. Every `execute_skill` call
    /// goes through `Kernel::execute`.
    #[cfg(feature = "mcp")]
    Mcp {
        /// Kernel configuration file (YAML or JSON).
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Secret key that signs the audit tree heads (from `vak keygen`).
        #[arg(long)]
        key: Option<PathBuf>,
        /// The agent every call from this client runs as: a UUID, or a name
        /// mapped to a fixed UUID. Calls can't choose another, so start one
        /// `vak mcp` per agent, each with its own `audit.log_path`.
        #[arg(long, default_value = "anonymous")]
        agent: String,
    },
}

#[derive(Args)]
struct CallArgs {
    /// Kernel configuration file (YAML or JSON). Without one, the defaults
    /// apply, with `VAK_*` environment variables over them.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// The agent making the call, as a UUID. A new one is made if omitted.
    #[arg(long)]
    agent: Option<uuid::Uuid>,
    /// The tool to call, such as `calculator`.
    tool: String,
    /// The tool's arguments as JSON, such as '{"operation":"add","operands":[1,2]}'.
    #[arg(default_value = "{}")]
    args: String,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify every entry of a log and print its size and Merkle root.
    ///
    /// Entries cut off the end of a log leave the rest intact, so this only
    /// notices them when you give it a head saved earlier with `--head`.
    Verify {
        #[command(flatten)]
        log: LogArgs,
        /// A signed head from `vak audit head`: fail unless the log still
        /// holds every entry it covers, unchanged.
        #[arg(long, requires = "public_key")]
        head: Option<PathBuf>,
        /// The audit public key you trust, hex (from `vak pubkey`), which
        /// must have signed `--head`.
        #[arg(long, requires = "head")]
        public_key: Option<String>,
    },
    /// Sign the log's current tree head with your audit key, to publish it.
    Head {
        #[command(flatten)]
        log: LogArgs,
        /// Secret key that signs the head (from `vak keygen`).
        #[arg(long)]
        key: PathBuf,
    },
}

#[derive(Subcommand)]
enum ReceiptCommand {
    /// Check a receipt: its tree head is signed by a key you trust, and both
    /// of its entries are in the log under that head.
    Verify {
        /// The receipt, or a whole `vak run` response, as a JSON file. `-` reads stdin.
        receipt: PathBuf,
        #[command(flatten)]
        log: LogArgs,
        /// The audit public key you trust, hex (from `vak pubkey`).
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Args)]
struct LogArgs {
    /// The audit log: a JSONL file or a SQLite database.
    #[arg(long = "log")]
    path: PathBuf,
    /// How the log is stored. Guessed from the extension if omitted:
    /// `.db`, `.sqlite` and `.sqlite3` are SQLite, anything else JSONL.
    #[arg(long, value_enum)]
    format: Option<LogFormat>,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Jsonl,
    Sqlite,
}

/// A failure, with the exit code it maps to.
struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn error(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_ERROR,
            message: message.into(),
        }
    }

    fn verify(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_VERIFY_FAILED,
            message: message.into(),
        }
    }
}

type Outcome = Result<u8, Failure>;

#[tokio::main]
async fn main() -> ExitCode {
    // Logs only when RUST_LOG asks for them, and always to stderr: stdout
    // carries JSON results and, for `vak mcp`, the protocol itself.
    if let Ok(filter) = tracing_subscriber::EnvFilter::try_from_default_env() {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Keygen { file } => keygen(&file),
        Command::Pubkey { file } => pubkey(&file),
        Command::Check(call) => check(call).await,
        Command::Run { call, key } => run(call, key.as_deref()).await,
        Command::Audit { command } => match command {
            AuditCommand::Verify {
                log,
                head,
                public_key,
            } => audit_verify(&log, head.as_deref().zip(public_key.as_deref())).await,
            AuditCommand::Head { log, key } => audit_head(&log, &key).await,
        },
        Command::Receipt { command } => match command {
            ReceiptCommand::Verify {
                receipt,
                log,
                public_key,
            } => receipt_verify(&receipt, &log, &public_key).await,
        },
        #[cfg(feature = "registry")]
        Command::Registry { command } => registry::registry(command).await,
        #[cfg(feature = "registry")]
        Command::Skill { command } => registry::skill(command).await,
        #[cfg(feature = "mcp")]
        Command::Mcp { config, key, agent } => mcp(config.as_deref(), key.as_deref(), &agent).await,
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            eprintln!("vak: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

// Keys

fn keygen(file: &Path) -> Outcome {
    let key = vak::audit::generate_signing_key();
    write_secret(file, &hex::encode(key.to_bytes()))
        .map_err(|e| Failure::error(format!("{}: {e}", file.display())))?;
    eprintln!("secret key written to {}", file.display());
    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(0)
}

fn pubkey(file: &Path) -> Outcome {
    let key = read_secret(file)?;
    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(0)
}

/// Creates `path` (never overwriting) readable only by its owner, and writes
/// the secret to it.
fn write_secret(path: &Path, secret: &str) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    writeln!(file, "{secret}")
}

fn read_secret(path: &Path) -> Result<SigningKey, Failure> {
    let text =
        fs::read_to_string(path).map_err(|e| Failure::error(format!("{}: {e}", path.display())))?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| Failure::error(format!("{}: not a hex secret key", path.display())))?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        Failure::error(format!(
            "{}: a secret key is 32 bytes (64 hex characters)",
            path.display()
        ))
    })?;
    Ok(SigningKey::from_bytes(&array))
}

fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, Failure> {
    let bytes = hex::decode(hex_key.trim()).map_err(|_| Failure::error("--public-key: not hex"))?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        Failure::error("--public-key: a public key is 32 bytes (64 hex characters)")
    })?;
    VerifyingKey::from_bytes(&array)
        .map_err(|_| Failure::error("--public-key: not a valid Ed25519 public key"))
}

// Tool calls

fn load_config(path: Option<&Path>) -> Result<KernelConfig, Failure> {
    match path {
        Some(path) => KernelConfig::from_file(path).map_err(|e| Failure::error(e.to_string())),
        // No file: the defaults with `VAK_*` environment variables over them.
        None => KernelConfig::try_from_env().map_err(|e| Failure::error(e.to_string())),
    }
}

async fn build_kernel(config: Option<&Path>, key: Option<&Path>) -> Result<Kernel, Failure> {
    let config = load_config(config)?;
    let mut builder = Kernel::builder(config);
    if let Some(key) = key {
        builder = builder.with_audit_signing_key(read_secret(key)?);
    }
    builder
        .build()
        .await
        .map_err(|e| Failure::error(e.to_string()))
}

fn request(call: &CallArgs) -> Result<ToolRequest, Failure> {
    let args: Value = serde_json::from_str(&call.args)
        .map_err(|e| Failure::error(format!("arguments are not JSON: {e}")))?;
    Ok(ToolRequest::new(call.tool.clone(), args))
}

fn agent_id(call: &CallArgs) -> AgentId {
    call.agent.map_or_else(AgentId::new, AgentId::from_uuid)
}

fn print_json(value: &Value) -> Result<(), Failure> {
    let text = serde_json::to_string_pretty(value).map_err(|e| Failure::error(e.to_string()))?;
    println!("{text}");
    Ok(())
}

async fn check(call: CallArgs) -> Outcome {
    let kernel = build_kernel(call.config.as_deref(), None).await?;
    let request = request(&call)?;
    let agent = agent_id(&call);
    let decision = kernel.evaluate_policy(&agent, &request).await;
    let allowed = matches!(decision, PolicyDecision::Allow { .. });
    print_json(&json!({
        "agent_id": agent,
        "tool": call.tool,
        "allowed": allowed,
        "decision": decision,
    }))?;
    Ok(if allowed { 0 } else { EXIT_REFUSED })
}

async fn run(call: CallArgs, key: Option<&Path>) -> Outcome {
    let kernel = build_kernel(call.config.as_deref(), key).await?;
    let request = request(&call)?;
    let agent = agent_id(&call);
    match kernel.execute(&agent, &SessionId::new(), request).await {
        Ok(response) => {
            let success = response.success;
            print_json(&json!({
                "agent_id": agent,
                "audit_public_key": hex::encode(kernel.audit_verifying_key().to_bytes()),
                "response": response,
            }))?;
            Ok(if success { 0 } else { EXIT_TOOL_FAILED })
        }
        Err(error) => match refusal(&error) {
            Some((policy_id, reason)) => {
                print_json(&json!({
                    "agent_id": agent,
                    "tool": call.tool,
                    "refused": { "policy_id": policy_id, "reason": reason },
                }))?;
                Ok(EXIT_REFUSED)
            }
            None => Err(Failure::error(error.to_string())),
        },
    }
}

/// The policy id and reason of an error that means the kernel refused the
/// call and ran nothing, or `None` for any other error. The ids are the ones
/// the audit log records.
fn refusal(error: &KernelError) -> Option<(String, String)> {
    let (policy_id, reason) = match error {
        KernelError::PolicyViolation { policy_id, reason } => (policy_id.as_str(), reason.clone()),
        KernelError::RateLimited { .. } => ("kernel.budget", error.to_string()),
        KernelError::AgentNotFound { .. } => {
            ("security.require_registered_agents", error.to_string())
        }
        KernelError::AgentSuspended { .. } => ("kernel.admission", error.to_string()),
        KernelError::SessionConflict { .. } => ("kernel.session", error.to_string()),
        _ => return None,
    };
    Some((policy_id.to_string(), reason))
}

// Audit logs and receipts

/// Opens an existing log, which verifies every entry. Refuses a path that
/// doesn't exist rather than create an empty log there.
async fn open_log(args: &LogArgs) -> Result<Arc<dyn AuditLog>, Failure> {
    if !args.path.exists() {
        return Err(Failure::error(format!(
            "{}: no such audit log",
            args.path.display()
        )));
    }
    let format =
        args.format
            .unwrap_or_else(|| match args.path.extension().and_then(|e| e.to_str()) {
                Some("db" | "sqlite" | "sqlite3") => LogFormat::Sqlite,
                _ => LogFormat::Jsonl,
            });
    let opened: Result<Arc<dyn AuditLog>, _> = match format {
        // Read-only: the log may belong to a running server.
        LogFormat::Jsonl => FileAuditLog::open_read_only(&args.path)
            .await
            .map(|log| Arc::new(log) as Arc<dyn AuditLog>),
        LogFormat::Sqlite => SqliteAuditLog::open(&args.path)
            .await
            .map(|log| Arc::new(log) as Arc<dyn AuditLog>),
    };
    opened.map_err(|e| Failure::verify(format!("{}: {e}", args.path.display())))
}

/// The signed head in the file at `path`, checked against `public_key`.
fn read_head(path: &Path, public_key: &str) -> Result<SignedTreeHead, Failure> {
    let trusted = parse_public_key(public_key)?;
    let text =
        fs::read_to_string(path).map_err(|e| Failure::error(format!("{}: {e}", path.display())))?;
    let head: SignedTreeHead = serde_json::from_str(&text)
        .map_err(|e| Failure::error(format!("{}: not a signed head: {e}", path.display())))?;
    head.verify(&trusted)
        .map_err(|_| Failure::verify("the saved head is not signed by that key"))?;
    Ok(head)
}

async fn audit_verify(args: &LogArgs, saved: Option<(&Path, &str)>) -> Outcome {
    let saved = saved
        .map(|(path, public_key)| read_head(path, public_key))
        .transpose()?;
    let log = open_log(args).await?;
    let head = log.tree_head().await;
    let entries = log.entries().await;
    if let Some(saved) = &saved {
        let mut tree = MerkleLog::new();
        for entry in &entries {
            tree.append_leaf_hash(Kernel::audit_leaf_hash(entry));
        }
        let root = tree.root_at(saved.head.size).map_err(|_| {
            Failure::verify(format!(
                "the log has {} entries, but the saved head covers {}: entries were removed",
                tree.size(),
                saved.head.size
            ))
        })?;
        if root != saved.head.root {
            return Err(Failure::verify(format!(
                "the log's first {} entries are not the ones the saved head covers",
                saved.head.size
            )));
        }
    }
    let decisions = entries.iter().filter(|e| e.outcome.is_none()).count();
    let allowed = entries
        .iter()
        .filter(|e| e.outcome.is_none() && matches!(e.decision, PolicyDecision::Allow { .. }))
        .count();
    print_json(&json!({
        "verified": true,
        "entries": head.size,
        "root": head.root.to_hex(),
        "decisions": decisions,
        "allowed": allowed,
        "refused": decisions - allowed,
        "outcomes": entries.len() - decisions,
        // How many entries a saved head vouched for, if one was given.
        "covered_by_head": saved.map(|saved| saved.head.size),
    }))?;
    Ok(0)
}

async fn audit_head(args: &LogArgs, key: &Path) -> Outcome {
    let key = read_secret(key)?;
    let log = open_log(args).await?;
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let signed = log.tree_head().await.sign(&key, timestamp_ms);
    print_json(&serde_json::to_value(signed).map_err(|e| Failure::error(e.to_string()))?)?;
    Ok(0)
}

/// The receipt in `path`, and the result that came with it, if the file is a
/// response rather than a bare receipt.
fn read_receipt(path: &Path) -> Result<(AuditReceipt, Option<Value>), Failure> {
    let text = if path == Path::new("-") {
        std::io::read_to_string(std::io::stdin()).map_err(|e| Failure::error(e.to_string()))?
    } else {
        fs::read_to_string(path).map_err(|e| Failure::error(format!("{}: {e}", path.display())))?
    };
    let value: Value =
        serde_json::from_str(&text).map_err(|e| Failure::error(format!("receipt: {e}")))?;
    // Accept a bare receipt, a ToolResponse, or `vak run`'s output.
    let response = value.get("response").unwrap_or(&value);
    let result = response.get("result").filter(|r| !r.is_null()).cloned();
    let receipt = response.get("receipt").unwrap_or(&value);
    if receipt.is_null() {
        return Err(Failure::error(
            "receipt: the response has no receipt (the call was refused before it ran)",
        ));
    }
    let receipt = serde_json::from_value(receipt.clone())
        .map_err(|e| Failure::error(format!("receipt: not a VAK receipt: {e}")))?;
    Ok((receipt, result))
}

async fn receipt_verify(receipt: &Path, log: &LogArgs, public_key: &str) -> Outcome {
    let trusted = parse_public_key(public_key)?;
    let (receipt, result) = read_receipt(receipt)?;
    let head: &SignedTreeHead = &receipt.tree_head;
    head.verify(&trusted)
        .map_err(|_| Failure::verify("the tree head is not signed by that key"))?;

    let log = open_log(log).await?;
    let entries = log.entries().await;
    for (what, leaf) in [
        ("decision", receipt.decision_leaf),
        ("outcome", receipt.outcome_leaf),
    ] {
        let entry = usize::try_from(leaf)
            .ok()
            .and_then(|i| entries.get(i))
            .ok_or_else(|| Failure::verify(format!("the log has no {what} entry {leaf}")))?;
        let proof = log
            .inclusion_proof(leaf, head.head.size)
            .await
            .map_err(|e| Failure::verify(format!("{what} entry {leaf}: {e}")))?;
        verify_inclusion(&Kernel::audit_leaf_hash(entry), &proof, &head.head.root).map_err(
            |_| {
                Failure::verify(format!(
                    "{what} entry {leaf} is not in the log under the signed head"
                ))
            },
        )?;
    }
    let outcome = entries
        .get(usize::try_from(receipt.outcome_leaf).unwrap_or(usize::MAX))
        .and_then(|e| e.outcome.as_ref())
        .ok_or_else(|| {
            Failure::verify(format!("entry {} is not an outcome", receipt.outcome_leaf))
        })?;
    if outcome.decision_leaf != receipt.decision_leaf {
        return Err(Failure::verify(
            "the outcome entry belongs to a different decision",
        ));
    }
    // A handle stands for a result the kernel kept, so there is nothing to
    // compare it with.
    let result = result.filter(|r| vak::kernel::ifc::handle_id(r).is_none());
    if let Some(result) = &result {
        let digest = hex::encode(Sha256::digest(canonical_json(result).as_bytes()));
        if outcome.result_sha256.as_deref() != Some(digest.as_str()) {
            return Err(Failure::verify(
                "the result is not the one the log recorded for this call",
            ));
        }
    }
    print_json(&json!({
        "verified": true,
        "result_checked": result.is_some(),
        "decision_leaf": receipt.decision_leaf,
        "outcome_leaf": receipt.outcome_leaf,
        "tree_size": head.head.size,
        "root": head.head.root.to_hex(),
        "signed_at_ms": head.timestamp_ms,
    }))?;
    Ok(0)
}

// MCP

#[cfg(feature = "mcp")]
async fn mcp(config: Option<&Path>, key: Option<&Path>, agent: &str) -> Outcome {
    if agent.trim().is_empty() {
        return Err(Failure::error("--agent can't be empty"));
    }
    let kernel = Arc::new(build_kernel(config, key).await?);
    let server = vak::integrations::mcp::create_vak_mcp_server_for_agent(kernel, agent).await;
    server
        .serve_stdio()
        .await
        .map_err(|e| Failure::error(e.to_string()))?;
    Ok(0)
}
