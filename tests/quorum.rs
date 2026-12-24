//! Signed quorum approval on the call path (docs/adr/0026).
//!
//! `policy.quorum` names a file of voters and the tools whose calls need
//! their signed approval. Each test drives `Kernel::execute` and
//! `Kernel::submit_quorum_vote`.
#![cfg(feature = "swarm")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use vak::kernel::custom_handlers::{FunctionHandler, HandlerFuture};
use vak::kernel::guard::Assurance;
use vak::kernel::types::{
    AgentId, KernelError, PolicyDecision, SessionId, ToolRequest, ToolResponse,
};
use vak::kernel::{AgentRecord, Kernel, KernelConfig, ToolHandler};
use vak::swarm::quorum::{call_digest, unix_now, QuorumDecision, QuorumTally, QuorumVote};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn voter(n: u8) -> AgentId {
    AgentId::parse(&format!("0190a7c4-0000-7000-8000-0000000000{n:02}")).unwrap()
}

/// Voters 1 to 3; `transfer_funds` needs a majority of them.
fn quorum_file(dir: &Path, rule: &str) -> PathBuf {
    let mut text = String::from("version: \"1.0\"\nvoters:\n");
    for n in 1..=3 {
        text.push_str(&format!(
            "  {}: {}\n",
            voter(n).as_uuid(),
            hex::encode(key(n).verifying_key().to_bytes())
        ));
    }
    text.push_str(&format!(
        "tools:\n  - tool: transfer_funds\n    rule: {rule}\n"
    ));
    let path = dir.join("quorum.yaml");
    std::fs::write(&path, text).unwrap();
    path
}

/// A tool named `name` that counts its runs.
fn counting(name: &'static str, runs: Arc<AtomicUsize>) -> impl ToolHandler + 'static {
    FunctionHandler::new(name, move |req: &ToolRequest, _agent: &AgentId| {
        let runs = runs.clone();
        let id = req.request_id;
        Box::pin(async move {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(ToolResponse::success(id, serde_json::json!("ran"), 0))
        }) as HandlerFuture
    })
}

struct Setup {
    kernel: Kernel,
    agent: AgentId,
    runs: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}

async fn setup(rule: &str, tweak: impl FnOnce(&mut KernelConfig)) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let mut config = KernelConfig::default();
    config.security.allowed_tools = vec!["transfer_funds".into(), "echo_back".into()];
    config.policy.quorum = Some(quorum_file(dir.path(), rule));
    tweak(&mut config);
    let kernel = Kernel::builder(config)
        .with_tool(counting("transfer_funds", runs.clone()))
        .with_tool(counting("echo_back", runs.clone()))
        .build()
        .await
        .unwrap();
    let agent = AgentId::new();
    kernel
        .register_agent(AgentRecord::new(agent, "worker"))
        .await
        .unwrap();
    Setup {
        kernel,
        agent,
        runs,
        _dir: dir,
    }
}

fn transfer(amount: u64) -> ToolRequest {
    ToolRequest::new(
        "transfer_funds",
        serde_json::json!({ "amount": amount, "to": "acct-7" }),
    )
}

impl Setup {
    async fn run(&self, request: ToolRequest) -> Result<ToolResponse, KernelError> {
        self.kernel
            .execute(&self.agent, &SessionId::new(), request)
            .await
    }

    fn signed(&self, n: u8, request: &ToolRequest, decision: QuorumDecision) -> QuorumVote {
        let digest = self
            .kernel
            .quorum_call_digest(&self.agent, request)
            .expect("the tool is covered");
        let call: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
        QuorumVote::sign(&key(n), voter(n), &call, decision, unix_now())
    }

    async fn vote(
        &self,
        n: u8,
        request: &ToolRequest,
        decision: QuorumDecision,
    ) -> Result<QuorumTally, KernelError> {
        self.kernel
            .submit_quorum_vote(self.signed(n, request, decision))
            .await
    }
}

fn refused_by(result: &Result<impl std::fmt::Debug, KernelError>, policy_id: &str) -> String {
    match result {
        Err(KernelError::PolicyViolation {
            policy_id: id,
            reason,
        }) => {
            assert_eq!(id, policy_id, "{reason}");
            reason.clone()
        }
        other => panic!("expected {policy_id} to refuse, got {other:?}"),
    }
}

#[tokio::test]
async fn an_approved_call_runs_once() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(500);
    let digest = s.kernel.quorum_call_digest(&s.agent, &request).unwrap();

    let reason = refused_by(&s.run(request.clone()).await, "guard.quorum");
    assert!(reason.contains("needs 2 signed approvals"), "{reason}");
    assert!(
        reason.contains(&digest),
        "the refusal names the digest to sign: {reason}"
    );

    let tally = s.vote(1, &request, QuorumDecision::Approve).await.unwrap();
    assert_eq!(tally.approvals, 1);
    refused_by(&s.run(request.clone()).await, "guard.quorum");

    s.vote(2, &request, QuorumDecision::Approve).await.unwrap();
    // The approvals are for this call only: another amount, or another
    // agent asking for the same transfer, isn't approved.
    refused_by(&s.run(transfer(501)).await, "guard.quorum");
    let other = AgentId::new();
    s.kernel
        .register_agent(AgentRecord::new(other, "worker"))
        .await
        .unwrap();
    refused_by(
        &s.kernel
            .execute(&other, &SessionId::new(), request.clone())
            .await,
        "guard.quorum",
    );
    assert_eq!(s.runs.load(Ordering::SeqCst), 0);

    // A new request id with the same tool and arguments is the same call.
    assert!(s.run(transfer(500)).await.unwrap().success);
    assert_eq!(s.runs.load(Ordering::SeqCst), 1);

    // Spent: running it again needs fresh votes, and the old ones can't be
    // submitted again.
    refused_by(&s.run(transfer(500)).await, "guard.quorum");
    assert_eq!(s.runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_spent_vote_cant_be_replayed() {
    let s = setup("{ at_least: 1 }", |_| {}).await;
    let request = transfer(10);
    let vote = s.signed(1, &request, QuorumDecision::Approve);
    s.kernel.submit_quorum_vote(vote.clone()).await.unwrap();
    assert!(s.run(request.clone()).await.unwrap().success);

    let reason = refused_by(&s.kernel.submit_quorum_vote(vote).await, "quorum.vote");
    assert!(reason.contains("already used"), "{reason}");
    refused_by(&s.run(request).await, "guard.quorum");
    assert_eq!(s.runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_vote_doesnt_count_on_another_copy_of_the_kernel() {
    // Two kernels built alike, as after a restart.
    let first = setup("{ at_least: 1 }", |_| {}).await;
    let second = setup("{ at_least: 1 }", |_| {}).await;
    second
        .kernel
        .register_agent(AgentRecord::new(first.agent, "worker"))
        .await
        .unwrap();
    let request = transfer(10);
    let vote = first.signed(1, &request, QuorumDecision::Approve);
    first.kernel.submit_quorum_vote(vote.clone()).await.unwrap();
    assert!(first.run(request.clone()).await.unwrap().success);

    // The signature is good, so the vote is taken, but it approves nothing.
    second.kernel.submit_quorum_vote(vote).await.unwrap();
    let replayed = second
        .kernel
        .execute(&first.agent, &SessionId::new(), request.clone())
        .await;
    refused_by(&replayed, "guard.quorum");
    assert_eq!(second.runs.load(Ordering::SeqCst), 0);

    // A voter can recompute the digest from the call and the scope.
    let scope = first.kernel.quorum_scope().unwrap();
    let digest = call_digest(scope, &first.agent, "transfer_funds", &request.parameters);
    assert_eq!(
        first.kernel.quorum_call_digest(&first.agent, &request),
        Some(hex::encode(digest))
    );
}

#[tokio::test]
async fn enough_rejections_deny_the_call() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(9_000);
    s.vote(1, &request, QuorumDecision::Reject).await.unwrap();
    let reason = refused_by(&s.run(request.clone()).await, "guard.quorum");
    assert!(reason.contains("asked for approval"), "{reason}");

    s.vote(2, &request, QuorumDecision::Reject).await.unwrap();
    let reason = refused_by(&s.run(request.clone()).await, "guard.quorum");
    assert!(reason.contains("denied"), "{reason}");
    assert!(reason.contains("2 of the 3 voters"), "{reason}");

    // One approval can't outweigh them.
    s.vote(3, &request, QuorumDecision::Approve).await.unwrap();
    refused_by(&s.run(request).await, "guard.quorum");
    assert_eq!(s.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bad_votes_are_refused_and_recorded() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(1);

    // A voter the file doesn't list.
    let digest = s.kernel.quorum_call_digest(&s.agent, &request).unwrap();
    let call: [u8; 32] = hex::decode(&digest).unwrap().try_into().unwrap();
    let stranger = QuorumVote::sign(
        &key(9),
        voter(9),
        &call,
        QuorumDecision::Approve,
        unix_now(),
    );
    let reason = refused_by(&s.kernel.submit_quorum_vote(stranger).await, "quorum.vote");
    assert!(reason.contains("isn't a voter"), "{reason}");

    // Voter 1's name on voter 2's signature.
    let forged = QuorumVote::sign(
        &key(2),
        voter(1),
        &call,
        QuorumDecision::Approve,
        unix_now(),
    );
    let reason = refused_by(&s.kernel.submit_quorum_vote(forged).await, "quorum.vote");
    assert!(reason.contains("doesn't verify"), "{reason}");

    // Signed too long ago, and ahead of the kernel's clock.
    for issued_at in [unix_now() - 3_600, unix_now() + 3_600] {
        let vote = QuorumVote::sign(&key(1), voter(1), &call, QuorumDecision::Approve, issued_at);
        refused_by(&s.kernel.submit_quorum_vote(vote).await, "quorum.vote");
    }

    let refused: Vec<_> = s
        .kernel
        .get_audit_log()
        .await
        .into_iter()
        .filter(|e| e.action == "quorum.vote")
        .collect();
    assert_eq!(refused.len(), 4);
    assert!(refused
        .iter()
        .all(|e| matches!(e.decision, PolicyDecision::Deny { .. })));

    refused_by(&s.run(request).await, "guard.quorum");
    assert_eq!(s.runs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_recorded_vote_can_be_checked_later() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(77);
    let vote = s.signed(3, &request, QuorumDecision::Approve);
    s.kernel.submit_quorum_vote(vote.clone()).await.unwrap();

    let entry = s
        .kernel
        .get_audit_log()
        .await
        .into_iter()
        .find(|e| e.action == "quorum.vote")
        .unwrap();
    assert_eq!(entry.agent_id, voter(3));
    let PolicyDecision::Allow { reason, .. } = &entry.decision else {
        panic!("the vote was taken: {:?}", entry.decision);
    };
    let recorded: serde_json::Value = serde_json::from_str(reason).unwrap();
    let rebuilt = QuorumVote {
        voter: entry.agent_id,
        call: recorded["call"].as_str().unwrap().to_string(),
        decision: serde_json::from_value(recorded["decision"].clone()).unwrap(),
        issued_at: recorded["issued_at"].as_u64().unwrap(),
        signature: recorded["signature"].as_str().unwrap().to_string(),
    };
    assert_eq!(rebuilt, vote);
    rebuilt.verify(&key(3).verifying_key()).unwrap();
    assert!(s.kernel.verify_audit_chain().await.is_ok());
}

#[tokio::test]
async fn the_quorum_meets_a_checked_floor_and_leaves_other_tools_alone() {
    let s = setup("unanimous", |config| {
        config.policy.min_assurance =
            BTreeMap::from([("transfer_funds".to_string(), Assurance::Checked)]);
    })
    .await;

    // Not covered: no digest, and the call runs without votes.
    let echo = ToolRequest::new("echo_back", serde_json::json!({ "amount": 1 }));
    assert!(s.kernel.quorum_call_digest(&s.agent, &echo).is_none());
    assert!(s.run(echo).await.unwrap().success);

    let request = transfer(3);
    for n in 1..=3 {
        s.vote(n, &request, QuorumDecision::Approve).await.unwrap();
    }
    assert!(s.run(request).await.unwrap().success);
    assert_eq!(s.runs.load(Ordering::SeqCst), 2);

    let entry = s
        .kernel
        .get_audit_log()
        .await
        .into_iter()
        .rev()
        .find(|e| e.action == "transfer_funds" && e.guards.is_some())
        .unwrap();
    let checks = entry.guards.unwrap();
    let quorum = checks
        .checks
        .iter()
        .find(|c| c.guard == "quorum")
        .expect("the quorum guard ran");
    assert_eq!(quorum.assurance, Assurance::Checked);
}

#[tokio::test]
async fn concurrent_copies_of_an_approved_call_run_once() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(250);
    s.vote(1, &request, QuorumDecision::Approve).await.unwrap();
    s.vote(2, &request, QuorumDecision::Approve).await.unwrap();

    let results = futures::future::join_all((0..8).map(|_| s.run(transfer(250)))).await;
    let ran = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(ran, 1, "{results:?}");
    assert_eq!(s.runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_voter_can_change_its_mind_with_a_later_vote() {
    let s = setup("majority", |_| {}).await;
    let request = transfer(40);
    let call: [u8; 32] = hex::decode(s.kernel.quorum_call_digest(&s.agent, &request).unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let now = unix_now();
    let reject = QuorumVote::sign(&key(1), voter(1), &call, QuorumDecision::Reject, now - 10);
    let approve = QuorumVote::sign(&key(1), voter(1), &call, QuorumDecision::Approve, now - 5);
    s.kernel.submit_quorum_vote(reject.clone()).await.unwrap();
    let tally = s.kernel.submit_quorum_vote(approve).await.unwrap();
    assert_eq!((tally.approvals, tally.rejections), (1, 0));
    // The earlier vote can't come back.
    refused_by(&s.kernel.submit_quorum_vote(reject).await, "quorum.vote");
    s.vote(2, &request, QuorumDecision::Approve).await.unwrap();
    assert!(s.run(request).await.unwrap().success);
}

#[tokio::test]
async fn a_quorum_file_that_cant_be_used_stops_the_build() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (dir.path().join("missing.yaml"), "can't read"),
        (
            {
                let path = dir.path().join("bad.yaml");
                std::fs::write(&path, "version: \"1.0\"\nvoters: {}\ntools: []\n").unwrap();
                path
            },
            "voters is empty",
        ),
        (
            {
                let path = quorum_file(dir.path(), "bft");
                path
            },
            "bft needs at least 4 voters",
        ),
    ];
    for (path, needle) in cases {
        let mut config = KernelConfig::default();
        config.policy.quorum = Some(path);
        match Kernel::new(config).await {
            Err(KernelError::InvalidConfiguration { message }) => {
                assert!(message.starts_with("policy.quorum:"), "{message}");
                assert!(message.contains(needle), "{needle}: {message}");
            }
            Err(other) => panic!("{needle}: {other:?}"),
            Ok(_) => panic!("{needle}: the kernel built"),
        }
    }
}

#[tokio::test]
async fn a_kernel_without_a_quorum_takes_no_votes() {
    let kernel = Kernel::new(KernelConfig::default()).await.unwrap();
    let agent = AgentId::new();
    assert!(kernel.quorum_call_digest(&agent, &transfer(1)).is_none());
    let vote = QuorumVote::sign(
        &key(1),
        voter(1),
        &[0; 32],
        QuorumDecision::Approve,
        unix_now(),
    );
    assert!(matches!(
        kernel.submit_quorum_vote(vote).await,
        Err(KernelError::InvalidConfiguration { .. })
    ));
}
