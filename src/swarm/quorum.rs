//! Signed quorum approval for high-risk calls (`docs/adr/0026`).
//!
//! `policy.quorum` names a file that lists voters, each an agent with an
//! Ed25519 public key, and the tools whose calls need their approval. A call
//! to a listed tool runs only once enough of the tool's voters have signed an
//! approval of *that* call: the same kernel instance, agent, tool and
//! arguments.
//!
//! ```yaml
//! version: "1.0"
//! max_vote_age_secs: 600
//! voters:
//!   0190a7c4-0000-7000-8000-000000000001: 3b6a27bc...   # hex Ed25519 public key
//!   0190a7c4-0000-7000-8000-000000000002: 8a88e3dd...
//!   0190a7c4-0000-7000-8000-000000000003: d75a9801...
//! tools:
//!   - tool: "payment:*"
//!     rule: majority           # or supermajority, unanimous, bft, { at_least: 2 }
//!   - tool: delete_database
//!     voters: [0190a7c4-0000-7000-8000-000000000001, 0190a7c4-0000-7000-8000-000000000002]
//!     rule: unanimous
//! ```
//!
//! A voter signs a [`QuorumVote`] over the call's digest ([`call_digest`]),
//! its decision and the time it signed. The kernel takes it with
//! [`Kernel::submit_quorum_vote`](crate::kernel::Kernel::submit_quorum_vote),
//! which checks the signature and records the vote, signature included, in
//! the audit log, so anyone with the voters' public keys can check later who
//! approved what. [`QuorumGuard`] then decides each call to a listed tool:
//!
//! - **Pass** (assurance `checked`) when enough of the tool's voters have
//!   approved the call. The approvals are spent: the same call needs fresh
//!   votes to run again, and a spent signature is refused if submitted again.
//! - **Deny** when so many voters rejected the call that the rule can no
//!   longer be met.
//! - **Escalate** while the approvals are still short. The kernel refuses
//!   the call; the reason gives the digest the voters must sign.
//! - **Abstain** for a tool the file doesn't list.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::kernel::guard::{
    tool_pattern_matches, validate_tool_pattern, Assurance, Guard, GuardRequest, GuardVerdict,
};
use crate::kernel::types::{AgentId, ToolRequest};

/// The largest quorum file the kernel reads, in bytes.
pub const MAX_QUORUM_FILE_BYTES: u64 = 1024 * 1024;

/// How long a vote counts when the file doesn't say, in seconds.
pub const DEFAULT_MAX_VOTE_AGE_SECS: u64 = 600;

/// The longest `max_vote_age_secs` a file may set: one day.
pub const MAX_VOTE_AGE_LIMIT_SECS: u64 = 86_400;

/// How far ahead of the kernel's clock a vote's signing time may be.
pub const CLOCK_SKEW_SECS: u64 = 60;

/// The most votes the kernel holds at once, waiting for their calls.
pub const MAX_PENDING_VOTES: usize = 10_000;

/// Domain tag of a call digest.
const CALL_DOMAIN: &[u8] = b"vak-quorum-call-v1\0";

/// Domain tag of the bytes a voter signs.
const VOTE_DOMAIN: &[u8] = b"vak-quorum-vote-v1\0";

/// The name the guard is registered and recorded under.
pub const QUORUM_GUARD_NAME: &str = "quorum";

/// What a voter decides about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumDecision {
    /// Let the call run.
    Approve,
    /// Don't let it run.
    Reject,
}

impl QuorumDecision {
    fn byte(self) -> u8 {
        match self {
            QuorumDecision::Approve => 1,
            QuorumDecision::Reject => 0,
        }
    }
}

/// How many of a tool's voters must approve a call.
///
/// With `n` voters: `majority` needs more than half (`n/2 + 1`),
/// `supermajority` more than two thirds (`2n/3 + 1`), `unanimous` all `n`,
/// and `bft` tolerates `f = (n - 1) / 3` voters that sign anything: it needs
/// `ceil((n + f + 1) / 2)`, which is `2f + 1` when `n = 3f + 1`, and needs
/// `n >= 4`. `at_least: k` needs `k`, from 1 to `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuorumRule {
    /// More than half of the voters.
    Majority,
    /// More than two thirds of the voters.
    Supermajority,
    /// Every voter.
    Unanimous,
    /// A Byzantine quorum: safe while at most `(n - 1) / 3` voters misbehave.
    Bft,
    /// A fixed number of voters.
    AtLeast(usize),
}

impl QuorumRule {
    /// The approvals needed from `voters` voters.
    ///
    /// # Errors
    ///
    /// A message if the rule can't be met by, or means nothing with, that
    /// many voters.
    pub fn needed(self, voters: usize) -> Result<usize, String> {
        if voters == 0 {
            return Err("a rule needs at least one voter".to_string());
        }
        match self {
            QuorumRule::Majority => Ok(voters / 2 + 1),
            QuorumRule::Supermajority => Ok(2 * voters / 3 + 1),
            QuorumRule::Unanimous => Ok(voters),
            QuorumRule::Bft => {
                if voters < 4 {
                    return Err(format!(
                        "bft needs at least 4 voters to tolerate one faulty voter; it has {voters}"
                    ));
                }
                let faulty = (voters - 1) / 3;
                Ok((voters + faulty + 2) / 2)
            }
            QuorumRule::AtLeast(k) => {
                if k == 0 || k > voters {
                    Err(format!(
                        "at_least: {k} must be between 1 and the {voters} voters"
                    ))
                } else {
                    Ok(k)
                }
            }
        }
    }
}

/// The quorum file, as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumFile {
    version: String,
    #[serde(default)]
    max_vote_age_secs: Option<u64>,
    voters: BTreeMap<String, String>,
    tools: Vec<QuorumToolFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumToolFile {
    tool: String,
    #[serde(default)]
    voters: Option<Vec<String>>,
    rule: QuorumRule,
}

/// One tool pattern and who must approve its calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumTool {
    /// The tool pattern, as in `policy.min_assurance`.
    pub tool: String,
    /// Who votes on its calls.
    pub voters: HashSet<AgentId>,
    /// The rule, as written.
    pub rule: QuorumRule,
    /// The approvals a call needs.
    pub needed: usize,
}

/// A checked quorum file.
#[derive(Debug, Clone)]
pub struct QuorumConfig {
    max_vote_age_secs: u64,
    voters: HashMap<AgentId, VerifyingKey>,
    tools: Vec<QuorumTool>,
}

impl QuorumConfig {
    /// Reads and checks a quorum file.
    ///
    /// # Errors
    ///
    /// A message if the file can't be read, is larger than
    /// [`MAX_QUORUM_FILE_BYTES`], or fails the checks
    /// [`Self::from_yaml`] makes.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("can't read {}: {e}", path.display()))?
            .len();
        if size > MAX_QUORUM_FILE_BYTES {
            return Err(format!(
                "{} is {size} bytes; the most read is {MAX_QUORUM_FILE_BYTES}",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("can't read {}: {e}", path.display()))?;
        Self::from_yaml(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parses and checks a quorum file from YAML or JSON text.
    ///
    /// # Errors
    ///
    /// A message if the text doesn't parse or has an unknown key, the
    /// version isn't `"1.0"`, `max_vote_age_secs` is 0 or over a day, there
    /// are no voters or no tools, a voter isn't an agent id, a key isn't a
    /// valid Ed25519 public key or two voters share one, a tool pattern is
    /// malformed, a tool names a voter twice or one the file doesn't list,
    /// or a rule can't be met by the tool's voters.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        let file: QuorumFile = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        if file.version != "1.0" {
            return Err(format!(
                "version '{}' isn't known; use \"1.0\"",
                file.version
            ));
        }
        let max_vote_age_secs = file.max_vote_age_secs.unwrap_or(DEFAULT_MAX_VOTE_AGE_SECS);
        if max_vote_age_secs == 0 || max_vote_age_secs > MAX_VOTE_AGE_LIMIT_SECS {
            return Err(format!(
                "max_vote_age_secs is {max_vote_age_secs}; it must be between 1 and {MAX_VOTE_AGE_LIMIT_SECS}"
            ));
        }
        if file.voters.is_empty() {
            return Err("voters is empty, so no call could ever be approved".to_string());
        }
        if file.tools.is_empty() {
            return Err("tools is empty, so the file checks nothing".to_string());
        }

        let mut voters = HashMap::new();
        let mut keys_seen = BTreeSet::new();
        for (id, key) in &file.voters {
            let agent = parse_agent(id)?;
            let key = parse_public_key(key).map_err(|e| format!("voter {id}: {e}"))?;
            if !keys_seen.insert(key.to_bytes()) {
                return Err(format!(
                    "voter {id} shares its key with another voter, so one signer would count twice"
                ));
            }
            voters.insert(agent, key);
        }

        let mut tools = Vec::with_capacity(file.tools.len());
        for entry in file.tools {
            validate_tool_pattern(&entry.tool)
                .map_err(|e| format!("tool '{}': {e}", entry.tool))?;
            let tool_voters: HashSet<AgentId> = match &entry.voters {
                None => voters.keys().copied().collect(),
                Some(list) => {
                    let mut set = HashSet::new();
                    for id in list {
                        let agent =
                            parse_agent(id).map_err(|e| format!("tool '{}': {e}", entry.tool))?;
                        if !voters.contains_key(&agent) {
                            return Err(format!(
                                "tool '{}' names voter {id}, which isn't under voters",
                                entry.tool
                            ));
                        }
                        if !set.insert(agent) {
                            return Err(format!("tool '{}' names voter {id} twice", entry.tool));
                        }
                    }
                    set
                }
            };
            let needed = entry
                .rule
                .needed(tool_voters.len())
                .map_err(|e| format!("tool '{}': {e}", entry.tool))?;
            tools.push(QuorumTool {
                tool: entry.tool,
                voters: tool_voters,
                rule: entry.rule,
                needed,
            });
        }

        Ok(Self {
            max_vote_age_secs,
            voters,
            tools,
        })
    }

    /// How long a vote counts after it was signed, in seconds.
    #[must_use]
    pub fn max_vote_age_secs(&self) -> u64 {
        self.max_vote_age_secs
    }

    /// The tool patterns the file covers, in order.
    #[must_use]
    pub fn tools(&self) -> &[QuorumTool] {
        &self.tools
    }

    /// The public key of `voter`, if the file lists it.
    #[must_use]
    pub fn voter_key(&self, voter: &AgentId) -> Option<&VerifyingKey> {
        self.voters.get(voter)
    }

    /// The first entry whose pattern matches `tool`.
    #[must_use]
    pub fn tool_for(&self, tool: &str) -> Option<&QuorumTool> {
        self.tools
            .iter()
            .find(|entry| tool_pattern_matches(&entry.tool, tool))
    }
}

/// An agent id as a bare UUID or as the kernel prints it (`agent-<uuid>`).
fn parse_agent(id: &str) -> Result<AgentId, String> {
    let bare = id.strip_prefix("agent-").unwrap_or(id);
    AgentId::parse(bare).map_err(|e| format!("voter '{id}' isn't an agent id: {e}"))
}

fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = hex::decode(hex_key.trim())
        .map_err(|e| format!("the key isn't hex: {e}"))?
        .try_into()
        .map_err(|_| "the key isn't 32 bytes".to_string())?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|e| format!("the key isn't an Ed25519 public key: {e}"))?;
    if key.is_weak() {
        return Err("the key is a weak (small-order) Ed25519 key".to_string());
    }
    Ok(key)
}

/// The digest voters sign for one call: SHA-256 over a domain tag and the
/// kernel's scope, the agent's UUID (lowercase, hyphenated), the tool name and
/// the canonical JSON of the arguments (object keys sorted, no spaces), each
/// prefixed by its length in bytes as a big-endian `u64`.
///
/// The scope ([`QuorumBook::scope`]) is part of it, so a vote for one
/// kernel's call can't approve the same call on another, or on the same
/// kernel after a restart.
#[must_use]
pub fn call_digest(
    kernel: &str,
    agent: &AgentId,
    tool: &str,
    parameters: &serde_json::Value,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CALL_DOMAIN);
    for part in [
        kernel.as_bytes(),
        agent.as_uuid().hyphenated().to_string().as_bytes(),
        tool.as_bytes(),
        canonical_json(parameters).as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// JSON with object keys sorted and no whitespace, whatever order the value
/// holds them in.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(key.clone()).to_string());
                out.push(':');
                if let Some(inner) = map.get(key) {
                    write_canonical(inner, out);
                }
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// A voter's signed decision about one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumVote {
    /// Who voted: an agent the quorum file lists.
    pub voter: AgentId,
    /// The call's digest ([`call_digest`]), as hex.
    pub call: String,
    /// What the voter decided.
    pub decision: QuorumDecision,
    /// When the voter signed, in seconds since the Unix epoch.
    pub issued_at: u64,
    /// Ed25519 signature over [`QuorumVote::signed_bytes`], as hex.
    pub signature: String,
}

impl QuorumVote {
    /// Signs `decision` about the call with digest `call`, as `voter`, at
    /// `issued_at` (seconds since the Unix epoch).
    #[must_use]
    pub fn sign(
        key: &SigningKey,
        voter: AgentId,
        call: &[u8; 32],
        decision: QuorumDecision,
        issued_at: u64,
    ) -> Self {
        let message = signed_bytes(&voter, call, decision, issued_at);
        let signature = key.sign(&message);
        Self {
            voter,
            call: hex::encode(call),
            decision,
            issued_at,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    /// The bytes a voter signs: a domain tag, the call digest, the
    /// decision (1 approve, 0 reject), the signing time as a big-endian
    /// `u64` and the voter's id as 16 bytes.
    ///
    /// # Errors
    ///
    /// A message if `call` isn't 32 bytes of hex.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, String> {
        let call = decode_call(&self.call)?;
        Ok(signed_bytes(
            &self.voter,
            &call,
            self.decision,
            self.issued_at,
        ))
    }

    /// Checks the signature against `key`, strictly (no malleable or
    /// small-order signatures).
    ///
    /// # Errors
    ///
    /// A message if the digest or signature doesn't decode or the
    /// signature doesn't verify.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), String> {
        let message = self.signed_bytes()?;
        let signature = decode_signature(&self.signature)?;
        key.verify_strict(&message, &signature)
            .map_err(|_| format!("the signature of voter {} doesn't verify", self.voter))
    }
}

fn signed_bytes(
    voter: &AgentId,
    call: &[u8; 32],
    decision: QuorumDecision,
    issued_at: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(VOTE_DOMAIN.len() + 32 + 1 + 8 + 16);
    message.extend_from_slice(VOTE_DOMAIN);
    message.extend_from_slice(call);
    message.push(decision.byte());
    message.extend_from_slice(&issued_at.to_be_bytes());
    message.extend_from_slice(voter.as_uuid().as_bytes());
    message
}

fn decode_call(call: &str) -> Result<[u8; 32], String> {
    hex::decode(call)
        .map_err(|e| format!("the call digest isn't hex: {e}"))?
        .try_into()
        .map_err(|_| "the call digest isn't 32 bytes".to_string())
}

fn decode_signature(signature: &str) -> Result<Signature, String> {
    let bytes: [u8; 64] = hex::decode(signature)
        .map_err(|e| format!("the signature isn't hex: {e}"))?
        .try_into()
        .map_err(|_| "the signature isn't 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&bytes))
}

/// The recorded votes the kernel holds for one call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumTally {
    /// Current approvals, from any listed voter.
    pub approvals: usize,
    /// Current rejections, from any listed voter.
    pub rejections: usize,
}

/// A vote whose signature checked out, not yet counted.
#[derive(Debug, Clone)]
pub struct VerifiedVote {
    vote: QuorumVote,
    call: [u8; 32],
    signature: [u8; 64],
}

impl VerifiedVote {
    /// The vote, as submitted.
    #[must_use]
    pub fn vote(&self) -> &QuorumVote {
        &self.vote
    }
}

#[derive(Debug, Clone)]
struct HeldVote {
    decision: QuorumDecision,
    issued_at: u64,
    signature: [u8; 64],
    /// Whether the kernel has recorded the vote; only recorded votes count.
    recorded: bool,
}

#[derive(Debug, Default)]
struct BookState {
    /// Votes waiting for their call, by call digest and voter.
    pending: HashMap<[u8; 32], HashMap<AgentId, HeldVote>>,
    /// Signatures of approvals a call has used, until they would have
    /// expired anyway.
    spent: HashMap<[u8; 64], u64>,
}

impl BookState {
    fn held(&self) -> usize {
        self.pending.values().map(HashMap::len).sum()
    }
}

/// The kernel's quorum: the checked file and the votes waiting for calls.
#[derive(Debug)]
pub struct QuorumBook {
    scope: String,
    config: QuorumConfig,
    state: Mutex<BookState>,
}

impl QuorumBook {
    /// A quorum for the kernel called `kernel`, with no votes yet.
    ///
    /// Each book gets its own random [`scope`](Self::scope). The signatures
    /// already spent are only remembered in memory, so without it an old
    /// vote would count again after a restart, or on a second copy of the
    /// kernel.
    #[must_use]
    pub fn new(kernel: impl Into<String>, config: QuorumConfig) -> Self {
        Self {
            scope: format!("{}#{}", kernel.into(), uuid::Uuid::new_v4().simple()),
            config,
            state: Mutex::new(BookState::default()),
        }
    }

    /// The checked quorum file.
    #[must_use]
    pub fn config(&self) -> &QuorumConfig {
        &self.config
    }

    /// What this book's digests are bound to: the kernel name, `#`, and 32
    /// hex digits drawn when the book was made. A voter passes it to
    /// [`call_digest`] to check that a digest is for the call they were shown.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// The digest voters sign for `agent` calling `request` on this kernel.
    #[must_use]
    pub fn digest(&self, agent: &AgentId, request: &ToolRequest) -> [u8; 32] {
        call_digest(&self.scope, agent, &request.tool_name, &request.parameters)
    }

    fn lock(&self) -> MutexGuard<'_, BookState> {
        // A panic while holding the lock leaves only whole entries behind,
        // so the state is still usable.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Checks `vote` at time `now` without counting it: the voter is
    /// listed, the vote is fresh and the signature verifies.
    ///
    /// # Errors
    ///
    /// A message saying why the vote is refused.
    pub fn verify(&self, vote: QuorumVote, now: u64) -> Result<VerifiedVote, String> {
        let key = self
            .config
            .voter_key(&vote.voter)
            .ok_or_else(|| format!("{} isn't a voter in the quorum file", vote.voter))?;
        if vote.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(format!(
                "the vote was signed at {}, after the kernel's clock ({now}) allows",
                vote.issued_at
            ));
        }
        if now.saturating_sub(vote.issued_at) > self.config.max_vote_age_secs {
            return Err(format!(
                "the vote was signed at {}, more than {} seconds ago",
                vote.issued_at, self.config.max_vote_age_secs
            ));
        }
        vote.verify(key)?;
        let call = decode_call(&vote.call)?;
        let signature = decode_signature(&vote.signature)?.to_bytes();
        Ok(VerifiedVote {
            vote,
            call,
            signature,
        })
    }

    /// Holds a checked vote at time `now`, without counting it yet: it
    /// counts once [`Self::confirm`] is called, after the kernel has
    /// recorded it, and is dropped by [`Self::release`] if it can't be. A
    /// voter's newer vote on a call replaces its older one.
    ///
    /// # Errors
    ///
    /// A message if the vote has expired since it was checked, its
    /// signature was already spent on a call, the voter has a vote on the
    /// call signed at the same time or later, or the kernel already holds
    /// [`MAX_PENDING_VOTES`] votes.
    pub fn hold(&self, verified: &VerifiedVote, now: u64) -> Result<(), String> {
        let vote = &verified.vote;
        if now.saturating_sub(vote.issued_at) > self.config.max_vote_age_secs {
            return Err(format!(
                "the vote was signed at {}, more than {} seconds ago",
                vote.issued_at, self.config.max_vote_age_secs
            ));
        }
        let mut state = self.lock();
        self.prune(&mut state, now);
        if state.spent.contains_key(&verified.signature) {
            return Err("this signed vote was already used to approve a call".to_string());
        }
        let replaces = state
            .pending
            .get(&verified.call)
            .and_then(|votes| votes.get(&vote.voter))
            .map(|held| held.issued_at);
        if let Some(earlier) = replaces {
            if earlier >= vote.issued_at {
                return Err(format!(
                    "voter {} already has a vote on this call signed at {earlier}; a new one must be signed later",
                    vote.voter
                ));
            }
        } else if state.held() >= MAX_PENDING_VOTES {
            return Err(format!(
                "the kernel already holds {MAX_PENDING_VOTES} votes waiting for their calls"
            ));
        }
        state.pending.entry(verified.call).or_default().insert(
            vote.voter,
            HeldVote {
                decision: vote.decision,
                issued_at: vote.issued_at,
                signature: verified.signature,
                recorded: false,
            },
        );
        Ok(())
    }

    /// Lets a held vote count, and returns the call's votes. Does nothing
    /// if a later vote from the same voter has replaced it.
    pub fn confirm(&self, verified: &VerifiedVote) -> QuorumTally {
        let mut state = self.lock();
        let Some(votes) = state.pending.get_mut(&verified.call) else {
            return QuorumTally::default();
        };
        if let Some(held) = votes.get_mut(&verified.vote.voter) {
            if held.signature == verified.signature {
                held.recorded = true;
            }
        }
        tally(votes.values())
    }

    /// Drops a held vote that couldn't be recorded. Does nothing if a later
    /// vote from the same voter has replaced it.
    pub fn release(&self, verified: &VerifiedVote) {
        let mut state = self.lock();
        if let Some(votes) = state.pending.get_mut(&verified.call) {
            if votes
                .get(&verified.vote.voter)
                .is_some_and(|held| held.signature == verified.signature)
            {
                votes.remove(&verified.vote.voter);
            }
            if votes.is_empty() {
                state.pending.remove(&verified.call);
            }
        }
    }

    /// The votes held for the call with digest `call`.
    #[must_use]
    pub fn tally(&self, call: &[u8; 32], now: u64) -> QuorumTally {
        let mut state = self.lock();
        self.prune(&mut state, now);
        state.pending.get(call).map_or(
            QuorumTally {
                approvals: 0,
                rejections: 0,
            },
            |votes| tally(votes.values()),
        )
    }

    /// Drops votes and spent signatures past their age.
    fn prune(&self, state: &mut BookState, now: u64) {
        let max_age = self.config.max_vote_age_secs;
        state.pending.retain(|_, votes| {
            votes.retain(|_, held| now.saturating_sub(held.issued_at) <= max_age);
            !votes.is_empty()
        });
        state.spent.retain(|_, until| *until >= now);
    }

    /// Decides `agent`'s call `request` at time `now`, spending the
    /// approvals if it passes. See the module documentation.
    #[must_use]
    pub fn decide(&self, agent: &AgentId, request: &ToolRequest, now: u64) -> GuardVerdict {
        let Some(entry) = self.config.tool_for(&request.tool_name) else {
            return GuardVerdict::Abstain;
        };
        let call = self.digest(agent, request);
        let max_age = self.config.max_vote_age_secs;

        let mut state = self.lock();
        self.prune(&mut state, now);
        let (approvals, rejections) = match state.pending.get(&call) {
            None => (Vec::new(), 0),
            Some(votes) => {
                let mut approvals = Vec::new();
                let mut rejections = 0;
                for (voter, held) in votes {
                    if !held.recorded || !entry.voters.contains(voter) {
                        continue;
                    }
                    match held.decision {
                        QuorumDecision::Approve => approvals.push(held.clone()),
                        QuorumDecision::Reject => rejections += 1,
                    }
                }
                (approvals, rejections)
            }
        };

        let voters = entry.voters.len();
        if approvals.len() >= entry.needed {
            for held in &approvals {
                let until = held
                    .issued_at
                    .saturating_add(max_age)
                    .saturating_add(CLOCK_SKEW_SECS);
                state.spent.insert(held.signature, until);
            }
            state.pending.remove(&call);
            return GuardVerdict::Pass;
        }
        if rejections > voters - entry.needed {
            return GuardVerdict::deny(format!(
                "{rejections} of the {voters} voters for '{}' rejected this call, so the {} approvals it needs can't be reached",
                entry.tool, entry.needed
            ));
        }
        GuardVerdict::escalate(format!(
            "'{}' needs {} signed approvals from its {voters} voters; this call has {}. Call digest: {}",
            entry.tool,
            entry.needed,
            approvals.len(),
            hex::encode(call)
        ))
    }
}

fn tally<'a>(votes: impl Iterator<Item = &'a HeldVote>) -> QuorumTally {
    let mut out = QuorumTally::default();
    for held in votes.filter(|held| held.recorded) {
        match held.decision {
            QuorumDecision::Approve => out.approvals += 1,
            QuorumDecision::Reject => out.rejections += 1,
        }
    }
    out
}

/// Seconds since the Unix epoch, by the kernel's clock.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The Guard-stage side of `policy.quorum`: passes a call that enough
/// voters approved, and refuses the rest of the calls the file covers.
#[derive(Debug, Clone)]
pub struct QuorumGuard {
    book: Arc<QuorumBook>,
}

impl QuorumGuard {
    /// A guard that decides calls from `book`'s votes.
    #[must_use]
    pub fn new(book: Arc<QuorumBook>) -> Self {
        Self { book }
    }
}

#[async_trait]
impl Guard for QuorumGuard {
    async fn check(&self, request: &GuardRequest<'_>) -> GuardVerdict {
        self.book
            .decide(request.agent_id, request.request, unix_now())
    }

    fn name(&self) -> &str {
        QUORUM_GUARD_NAME
    }

    /// `checked`: the signatures are checked soundly, but an approval is
    /// only as good as the voters' judgement of the call.
    fn assurance(&self) -> Assurance {
        Assurance::Checked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn agent(n: u8) -> AgentId {
        AgentId::parse(&format!("0190a7c4-0000-7000-8000-0000000000{n:02}")).unwrap()
    }

    fn file(rule: &str) -> String {
        format!(
            "version: \"1.0\"\nvoters:\n  {}: {}\n  {}: {}\n  {}: {}\ntools:\n  - tool: \"payment:*\"\n    rule: {rule}\n",
            agent(1),
            hex::encode(key(1).verifying_key().to_bytes()),
            agent(2),
            hex::encode(key(2).verifying_key().to_bytes()),
            agent(3),
            hex::encode(key(3).verifying_key().to_bytes()),
        )
    }

    fn request(amount: u64) -> ToolRequest {
        ToolRequest::new("payment:send", serde_json::json!({ "amount": amount }))
    }

    fn vote(
        book: &QuorumBook,
        n: u8,
        req: &ToolRequest,
        decision: QuorumDecision,
        at: u64,
    ) -> Result<QuorumTally, String> {
        let call = book.digest(&agent(9), req);
        let v = QuorumVote::sign(&key(n), agent(n), &call, decision, at);
        let verified = book.verify(v, at)?;
        book.hold(&verified, at)?;
        Ok(book.confirm(&verified))
    }

    #[test]
    fn rules_need_what_they_say() {
        assert_eq!(QuorumRule::Majority.needed(1), Ok(1));
        assert_eq!(QuorumRule::Majority.needed(4), Ok(3));
        assert_eq!(QuorumRule::Majority.needed(5), Ok(3));
        assert_eq!(QuorumRule::Supermajority.needed(3), Ok(3));
        assert_eq!(QuorumRule::Supermajority.needed(6), Ok(5));
        assert_eq!(QuorumRule::Unanimous.needed(4), Ok(4));
        assert_eq!(QuorumRule::Bft.needed(4), Ok(3));
        assert_eq!(QuorumRule::Bft.needed(5), Ok(4));
        assert_eq!(QuorumRule::Bft.needed(7), Ok(5));
        assert!(QuorumRule::Bft.needed(3).is_err());
        assert_eq!(QuorumRule::AtLeast(2).needed(3), Ok(2));
        assert!(QuorumRule::AtLeast(0).needed(3).is_err());
        assert!(QuorumRule::AtLeast(4).needed(3).is_err());
        assert!(QuorumRule::Majority.needed(0).is_err());
    }

    #[test]
    fn bft_quorums_always_overlap_in_an_honest_voter() {
        // Two quorums share at least needed*2 - n voters; that must exceed f.
        for n in 4..=40 {
            let f = (n - 1) / 3;
            let q = QuorumRule::Bft.needed(n).unwrap();
            assert!(q <= n - f, "n={n}: honest voters alone can't reach {q}");
            assert!(
                2 * q - n > f,
                "n={n}: two quorums may share only faulty voters"
            );
        }
    }

    #[test]
    fn files_that_check_nothing_or_mislead_dont_load() {
        let good = file("majority");
        if let Err(e) = QuorumConfig::from_yaml(&good) {
            panic!("{e}\n{good}");
        }

        let k1 = hex::encode(key(1).verifying_key().to_bytes());
        let cases = [
            (good.replace("\"1.0\"", "\"2.0\""), "version"),
            (
                good.replace("rule: majority", "rule: { at_least: 4 }"),
                "at_least",
            ),
            (good.replace("rule: majority", "rule: bft"), "bft"),
            (
                good.replace("rule: majority", "rule: sometimes"),
                "sometimes",
            ),
            (format!("{good}    extra: 1\n"), "extra"),
            (
                good.replace(&hex::encode(key(2).verifying_key().to_bytes()), &k1),
                "shares its key",
            ),
            (
                good.replace(&hex::encode(key(2).verifying_key().to_bytes()), "zz"),
                "hex",
            ),
            (
                good.replace(&hex::encode(key(2).verifying_key().to_bytes()), "abcd"),
                "32 bytes",
            ),
            (good.replace(&agent(2).to_string(), "not-an-id"), "agent id"),
            (good.replace("payment:*", "pay*ment*"), "pattern"),
            (format!("{good}max_vote_age_secs: 0\n"), "max_vote_age_secs"),
            (
                format!("{good}max_vote_age_secs: 86401\n"),
                "max_vote_age_secs",
            ),
            (
                "version: \"1.0\"\nvoters: {}\ntools: []\n".to_string(),
                "voters is empty",
            ),
            (
                good.replace(
                    "    rule: majority",
                    &format!("    voters: [{}]\n    rule: majority", agent(7)),
                ),
                "isn't under voters",
            ),
            (
                good.replace(
                    "    rule: majority",
                    &format!("    voters: [{0}, {0}]\n    rule: majority", agent(1)),
                ),
                "twice",
            ),
        ];
        for (text, needle) in cases {
            let err = QuorumConfig::from_yaml(&text).expect_err(needle);
            assert!(err.contains(needle), "{needle}: {err}");
        }
        let no_tools = good.split("tools:").next().unwrap().to_string() + "tools: []\n";
        assert!(QuorumConfig::from_yaml(&no_tools)
            .unwrap_err()
            .contains("tools is empty"));
    }

    #[test]
    fn canonical_json_ignores_key_order_and_spacing() {
        let a: serde_json::Value =
            serde_json::from_str(r#"{"b": [1, {"y": 2, "x": "é"}], "a": null}"#).unwrap();
        let b: serde_json::Value =
            serde_json::from_str(r#"{"a":null,"b":[1,{"x":"é","y":2}]}"#).unwrap();
        assert_eq!(canonical_json(&a), r#"{"a":null,"b":[1,{"x":"é","y":2}]}"#);
        assert_eq!(canonical_json(&a), canonical_json(&b));
        let id = agent(1);
        assert_eq!(
            call_digest("k", &id, "t", &a),
            call_digest("k", &id, "t", &b)
        );
        assert_ne!(
            call_digest("k", &id, "t", &a),
            call_digest("other", &id, "t", &a)
        );
        assert_ne!(
            call_digest("k", &id, "t", &a),
            call_digest("k", &agent(2), "t", &a)
        );
        // Length prefixes keep fields apart.
        assert_ne!(
            call_digest("ab", &id, "c", &a),
            call_digest("a", &id, "bc", &a)
        );
    }

    #[test]
    fn a_majority_of_signed_approvals_passes_once() {
        let book = QuorumBook::new("k", QuorumConfig::from_yaml(&file("majority")).unwrap());
        let now = 1_000_000;
        let req = request(10);
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        assert_eq!(
            vote(&book, 1, &req, QuorumDecision::Approve, now)
                .unwrap()
                .approvals,
            1
        );
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        vote(&book, 2, &req, QuorumDecision::Approve, now).unwrap();
        // Another call, or another agent, isn't approved by these votes.
        assert!(matches!(
            book.decide(&agent(9), &request(11), now),
            GuardVerdict::Escalate { .. }
        ));
        assert!(matches!(
            book.decide(&agent(8), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        assert_eq!(book.decide(&agent(9), &req, now), GuardVerdict::Pass);
        // Spent.
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        // An unlisted tool is left to others.
        let other = ToolRequest::new("echo", serde_json::json!({}));
        assert_eq!(book.decide(&agent(9), &other, now), GuardVerdict::Abstain);
    }

    #[test]
    fn spent_and_stale_votes_are_refused() {
        let book = QuorumBook::new(
            "k",
            QuorumConfig::from_yaml(&file("{ at_least: 1 }")).unwrap(),
        );
        let now = 2_000_000;
        let req = request(5);
        let call = book.digest(&agent(9), &req);
        let signed = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now);
        let verified = book.verify(signed.clone(), now).unwrap();
        book.hold(&verified, now).unwrap();
        book.confirm(&verified);
        assert_eq!(book.decide(&agent(9), &req, now), GuardVerdict::Pass);
        let again = book.verify(signed, now + 1).unwrap();
        assert!(book
            .hold(&again, now + 1)
            .unwrap_err()
            .contains("already used"));

        let old = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now - 601);
        assert!(book.verify(old, now).unwrap_err().contains("seconds ago"));
        let future = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now + 61);
        assert!(book.verify(future, now).unwrap_err().contains("clock"));

        // A vote held past its age stops counting.
        vote(&book, 2, &req, QuorumDecision::Approve, now).unwrap();
        assert!(matches!(
            book.decide(&agent(9), &req, now + 601),
            GuardVerdict::Escalate { .. }
        ));
    }

    #[test]
    fn forged_and_unlisted_votes_are_refused() {
        let book = QuorumBook::new("k", QuorumConfig::from_yaml(&file("majority")).unwrap());
        let now = 3_000_000;
        let call = book.digest(&agent(9), &request(1));
        // Voter 1's id, voter 2's key.
        let forged = QuorumVote::sign(&key(2), agent(1), &call, QuorumDecision::Approve, now);
        assert!(book
            .verify(forged, now)
            .unwrap_err()
            .contains("doesn't verify"));
        // A signature over an approval doesn't carry a rejection, or another time.
        let mut flipped = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Reject, now);
        flipped.decision = QuorumDecision::Approve;
        assert!(book.verify(flipped, now).is_err());
        let mut moved =
            QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now - 500);
        moved.issued_at = now;
        assert!(book.verify(moved, now).is_err());
        let stranger = QuorumVote::sign(&key(7), agent(7), &call, QuorumDecision::Approve, now);
        assert!(book
            .verify(stranger, now)
            .unwrap_err()
            .contains("isn't a voter"));
        let mut bad_hex = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now);
        bad_hex.call = "nothex".into();
        assert!(book.verify(bad_hex, now).is_err());
    }

    #[test]
    fn rejections_that_make_the_rule_unreachable_deny() {
        let book = QuorumBook::new("k", QuorumConfig::from_yaml(&file("majority")).unwrap());
        let now = 4_000_000;
        let req = request(7);
        vote(&book, 1, &req, QuorumDecision::Reject, now).unwrap();
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        vote(&book, 2, &req, QuorumDecision::Reject, now).unwrap();
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Deny { .. }
        ));
        // A voter changes its mind with a later vote, not an earlier or equal one.
        assert!(vote(&book, 2, &req, QuorumDecision::Approve, now).is_err());
        vote(&book, 2, &req, QuorumDecision::Approve, now + 1).unwrap();
        vote(&book, 3, &req, QuorumDecision::Approve, now + 1).unwrap();
        assert_eq!(book.decide(&agent(9), &req, now + 1), GuardVerdict::Pass);
    }

    #[test]
    fn only_a_tools_own_voters_count() {
        let text = file("unanimous").replace(
            "    rule: unanimous",
            &format!(
                "    voters: [{}, {}]\n    rule: unanimous",
                agent(1),
                agent(2)
            ),
        );
        let book = QuorumBook::new("k", QuorumConfig::from_yaml(&text).unwrap());
        let now = 5_000_000;
        let req = request(3);
        vote(&book, 1, &req, QuorumDecision::Approve, now).unwrap();
        vote(&book, 3, &req, QuorumDecision::Approve, now).unwrap();
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        vote(&book, 2, &req, QuorumDecision::Approve, now).unwrap();
        assert_eq!(book.decide(&agent(9), &req, now), GuardVerdict::Pass);
    }

    #[test]
    fn a_vote_counts_only_once_recorded() {
        let book = QuorumBook::new(
            "k",
            QuorumConfig::from_yaml(&file("{ at_least: 1 }")).unwrap(),
        );
        let now = 6_000_000;
        let req = request(4);
        let call = book.digest(&agent(9), &req);
        let signed = QuorumVote::sign(&key(1), agent(1), &call, QuorumDecision::Approve, now);
        let verified = book.verify(signed, now).unwrap();
        book.hold(&verified, now).unwrap();
        assert!(matches!(
            book.decide(&agent(9), &req, now),
            GuardVerdict::Escalate { .. }
        ));
        book.release(&verified);
        assert_eq!(book.tally(&call, now), QuorumTally::default());
        book.hold(&verified, now).unwrap();
        assert_eq!(book.confirm(&verified).approvals, 1);
        assert_eq!(book.decide(&agent(9), &req, now), GuardVerdict::Pass);
    }

    #[test]
    fn signed_bytes_are_stable() {
        // Pinned so a voter's signer outside Rust can be checked against it.
        let call = [7u8; 32];
        let v = QuorumVote::sign(
            &key(1),
            agent(1),
            &call,
            QuorumDecision::Approve,
            1_700_000_000,
        );
        let bytes = v.signed_bytes().unwrap();
        assert_eq!(&bytes[..VOTE_DOMAIN.len()], VOTE_DOMAIN);
        assert_eq!(bytes.len(), VOTE_DOMAIN.len() + 32 + 1 + 8 + 16);
        assert_eq!(bytes[VOTE_DOMAIN.len() + 32], 1);
        assert!(v.verify(&key(1).verifying_key()).is_ok());
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["decision"], "approve");
        let back: QuorumVote = serde_json::from_value(json).unwrap();
        assert_eq!(back, v);
    }
}
