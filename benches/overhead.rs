//! What the kernel adds to one tool call.
//!
//! The tool does nothing, so the time measured is the kernel's own: admit,
//! budget, policy decision, guards, the audit record before the call, the
//! call itself, the outcome record and the receipt. Each sample starts a fresh
//! kernel, so the audit log doesn't grow across the whole run.
//!
//! ```sh
//! cargo bench --bench overhead
//! ```

use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use tokio::runtime::Runtime;

use vak::kernel::config::{AuditLogFormat, KernelConfig};
use vak::kernel::custom_handlers::HandlerFuture;
use vak::kernel::types::{AgentId, SessionId, ToolRequest, ToolResponse};
use vak::kernel::{FunctionHandler, Kernel};

const TOOL: &str = "noop";

/// Where the kernel keeps its audit log for a run.
#[derive(Clone, Copy)]
enum Store {
    Memory,
    Jsonl,
    Sqlite,
}

fn config(store: Store, dir: &std::path::Path) -> KernelConfig {
    let mut config = KernelConfig::default();
    config.security.allowed_tools.push(TOOL.to_string());
    // One agent makes every call; the default 60 a minute would refuse most.
    config.security.enable_rate_limiting = false;
    match store {
        Store::Memory => {}
        Store::Jsonl => {
            config.audit.log_path = Some(dir.join("audit.jsonl"));
            config.audit.format = AuditLogFormat::Jsonl;
        }
        Store::Sqlite => {
            config.audit.log_path = Some(dir.join("audit.db"));
            config.audit.format = AuditLogFormat::Sqlite;
        }
    }
    config
}

async fn kernel(store: Store, dir: &std::path::Path) -> Kernel {
    let noop = FunctionHandler::new(TOOL, |req: &ToolRequest, _agent: &AgentId| {
        let id = req.request_id;
        Box::pin(async move { Ok(ToolResponse::success(id, serde_json::json!("ok"), 0)) })
            as HandlerFuture
    });
    Kernel::builder(config(store, dir))
        .with_tool(noop)
        .build()
        .await
        .expect("kernel starts")
}

/// Time `iters` calls of `tool` on a kernel started just for this sample.
fn time_calls(rt: &Runtime, store: Store, tool: &'static str, iters: u64) -> Duration {
    let dir = tempfile::tempdir().expect("temp dir");
    rt.block_on(async {
        let kernel = kernel(store, dir.path()).await;
        let (agent, session) = (AgentId::new(), SessionId::new());
        let start = Instant::now();
        for _ in 0..iters {
            let request = ToolRequest::new(tool, serde_json::json!({"city": "Lahore"}));
            let _ = black_box(kernel.execute(&agent, &session, request).await);
        }
        start.elapsed()
    })
}

fn bench_overhead(c: &mut Criterion) {
    let rt = Runtime::new().expect("runtime");
    let mut group = c.benchmark_group("overhead");
    group.measurement_time(Duration::from_secs(5));

    for (name, store) in [
        ("allowed_call_memory_log", Store::Memory),
        ("allowed_call_jsonl_log", Store::Jsonl),
        ("allowed_call_sqlite_log", Store::Sqlite),
    ] {
        group.bench_function(name, |b| {
            b.iter_custom(|iters| time_calls(&rt, store, TOOL, iters))
        });
    }
    // A refused call stops after the decision is recorded.
    group.bench_function("denied_call_memory_log", |b| {
        b.iter_custom(|iters| time_calls(&rt, Store::Memory, "not_allowed", iters))
    });
    group.finish();
}

criterion_group!(benches, bench_overhead);
criterion_main!(benches);
