//! Any text sent to the MCP server: refused or answered, never a crash.
#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use vak::integrations::mcp::{create_vak_mcp_server_for_agent, McpServer};
use vak::kernel::{Kernel, KernelConfig};

fn setup() -> &'static (tokio::runtime::Runtime, McpServer) {
    static SETUP: OnceLock<(tokio::runtime::Runtime, McpServer)> = OnceLock::new();
    SETUP.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let server = runtime.block_on(async {
            let kernel = Arc::new(
                Kernel::new(KernelConfig::default())
                    .await
                    .expect("a kernel"),
            );
            create_vak_mcp_server_for_agent(kernel, "fuzz-agent").await
        });
        (runtime, server)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (runtime, server) = setup();
    let _ = runtime.block_on(server.process_message(text));
});
