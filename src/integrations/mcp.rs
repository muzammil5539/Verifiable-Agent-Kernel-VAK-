//! Model Context Protocol (MCP) Server Implementation (INT-001, INT-002)
//!
//! Provides MCP server functionality to expose VAK capabilities to external
//! clients like IDEs, Chat UIs, and other MCP-compatible tools. The MCP server
//! bridges JSON-RPC requests to internal VAK actions.
//!
//! # Overview
//!
//! The MCP server enables:
//! - Standard MCP protocol for ecosystem interoperability
//! - Bidirectional communication with MCP clients
//! - Tool execution with policy enforcement
//!
//! # Protocol
//!
//! MCP uses JSON-RPC 2.0 over stdin/stdout or WebSocket:
//! - `tools/list`: List available tools
//! - `tools/call`: Execute a tool
//! - `resources/list`: List registered resources
//!
//! The server holds no content for a resource, so `resources/read` is refused
//! and the capability is off by default.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::sync::Arc;
//! use vak::integrations::mcp::create_vak_mcp_server;
//! use vak::kernel::{Kernel, KernelConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // `execute_skill` runs skills through this kernel: its policy, audit
//! // log, skill registry and sandbox.
//! let kernel = Arc::new(Kernel::new(KernelConfig::default()).await?);
//! let server = create_vak_mcp_server(kernel).await;
//!
//! // Start the server
//! server.serve_stdio().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # References
//!
//! - Model Context Protocol: https://modelcontextprotocol.io
//! - Gap Analysis Section 3.3: MCP Compliance
//! - Gap Analysis Phase 5.1: MCP Server Implementation

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{debug, info};

use crate::kernel::ifc::{self, Label, Labeled};
use crate::kernel::types::{AgentId, KernelError, SessionId, ToolRequest as KernelToolRequest};
use crate::kernel::Kernel;

// Error Types

/// Errors that can occur during MCP operations
#[derive(Debug, Error)]
pub enum McpError {
    /// JSON parsing error
    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),

    /// IO error
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    /// Method not found
    #[error("Method not found: {0}")]
    MethodNotFound(String),

    /// Invalid params
    #[error("Invalid params: {0}")]
    InvalidParams(String),

    /// Tool not found
    #[error("Tool not found: {0}")]
    ToolNotFound(String),

    /// Resource not found
    #[error("Resource not found: {0}")]
    ResourceNotFound(String),

    /// Execution error
    #[error("Execution error: {0}")]
    ExecutionError(String),

    /// Protocol error
    #[error("Protocol error: {0}")]
    ProtocolError(String),

    /// Internal error
    #[error("Internal error: {0}")]
    InternalError(String),
}

/// Result type for MCP operations
pub type McpResult<T> = Result<T, McpError>;

// JSON-RPC Types

/// JSON-RPC 2.0 request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// JSON-RPC version (always "2.0")
    pub jsonrpc: String,
    /// Request ID
    pub id: serde_json::Value,
    /// Method name
    pub method: String,
    /// Parameters
    #[serde(default)]
    pub params: serde_json::Value,
}

/// JSON-RPC 2.0 response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// JSON-RPC version (always "2.0")
    pub jsonrpc: String,
    /// Request ID (matches request)
    pub id: serde_json::Value,
    /// Result (on success)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Error (on failure)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC 2.0 error
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Error code
    pub code: i32,
    /// Error message
    pub message: String,
    /// Additional data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl JsonRpcResponse {
    /// Create a success response
    pub fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Create an error response
    pub fn error(id: serde_json::Value, code: i32, message: String) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message,
                data: None,
            }),
        }
    }

    /// Create a method not found error
    pub fn method_not_found(id: serde_json::Value, method: &str) -> Self {
        Self::error(id, -32601, format!("Method not found: {}", method))
    }

    /// Create an invalid params error
    pub fn invalid_params(id: serde_json::Value, message: &str) -> Self {
        Self::error(id, -32602, format!("Invalid params: {}", message))
    }

    /// Create an internal error
    pub fn internal_error(id: serde_json::Value, message: &str) -> Self {
        Self::error(id, -32603, message.to_string())
    }
}

// MCP Types

/// MCP server information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    /// Server name
    pub name: String,
    /// Server version
    pub version: String,
    /// Protocol version supported
    #[serde(rename = "protocolVersion")]
    pub protocol_version: String,
    /// Server capabilities
    pub capabilities: ServerCapabilities,
}

/// Server capabilities
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCapabilities {
    /// Tool capabilities
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolCapabilities>,
    /// Resource capabilities
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceCapabilities>,
    /// Prompt capabilities
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompts: Option<PromptCapabilities>,
}

/// Tool capabilities
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolCapabilities {
    /// Whether tool list can change
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

/// Resource capabilities
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceCapabilities {
    /// Whether subscription is supported
    pub subscribe: bool,
    /// Whether list can change
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

/// Prompt capabilities
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PromptCapabilities {
    /// Whether list can change
    #[serde(rename = "listChanged")]
    pub list_changed: bool,
}

/// MCP tool definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpTool {
    /// Tool name
    pub name: String,
    /// Tool description
    pub description: String,
    /// Input schema (JSON Schema)
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

/// MCP resource definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpResource {
    /// Resource URI
    pub uri: String,
    /// Resource name
    pub name: String,
    /// Resource description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// MIME type
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Tool call result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallResult {
    /// Result content
    pub content: Vec<ContentItem>,
    /// Whether this is an error
    #[serde(rename = "isError", default)]
    pub is_error: bool,
}

/// Content item in tool result
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ContentItem {
    /// Text content
    #[serde(rename = "text")]
    Text {
        /// Text content
        text: String,
    },
    /// Image content
    #[serde(rename = "image")]
    Image {
        /// Base64 encoded image data
        data: String,
        /// MIME type
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

// Configuration

/// Configuration for MCP server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    /// Server name
    pub name: String,
    /// Server version
    pub version: String,
    /// Enable tools capability
    pub enable_tools: bool,
    /// Enable resources capability
    pub enable_resources: bool,
    /// Enable prompts capability
    pub enable_prompts: bool,
    /// Maximum request size in bytes
    pub max_request_size: usize,
    /// Request timeout in seconds
    pub timeout_secs: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            name: "VAK MCP Server".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            enable_tools: true,
            enable_resources: false,
            enable_prompts: false,
            max_request_size: 10 * 1024 * 1024, // 10MB
            timeout_secs: 60,
        }
    }
}

// Tool Handler Trait

/// Trait for implementing tool handlers
#[async_trait::async_trait]
pub trait ToolHandler: Send + Sync {
    /// Execute the tool with given arguments
    async fn execute(&self, args: serde_json::Value) -> McpResult<ToolCallResult>;

    /// Get the tool definition
    fn definition(&self) -> McpTool;
}

// MCP Server

/// MCP Server implementation
pub struct McpServer {
    /// Configuration
    config: McpConfig,
    /// Registered tools
    tools: Arc<RwLock<HashMap<String, Arc<dyn ToolHandler>>>>,
    /// Registered resources
    resources: Arc<RwLock<HashMap<String, McpResource>>>,
    /// Server info
    server_info: ServerInfo,
}

impl std::fmt::Debug for McpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServer")
            .field("config", &self.config)
            .field("server_info", &self.server_info)
            .finish_non_exhaustive()
    }
}

impl McpServer {
    /// Create a new MCP server
    pub fn new(config: McpConfig) -> Self {
        let capabilities = ServerCapabilities {
            tools: if config.enable_tools {
                Some(ToolCapabilities {
                    list_changed: false,
                })
            } else {
                None
            },
            resources: if config.enable_resources {
                Some(ResourceCapabilities {
                    subscribe: false,
                    list_changed: false,
                })
            } else {
                None
            },
            prompts: if config.enable_prompts {
                Some(PromptCapabilities {
                    list_changed: false,
                })
            } else {
                None
            },
        };

        let server_info = ServerInfo {
            name: config.name.clone(),
            version: config.version.clone(),
            protocol_version: "2024-11-05".to_string(),
            capabilities,
        };

        Self {
            config,
            tools: Arc::new(RwLock::new(HashMap::new())),
            resources: Arc::new(RwLock::new(HashMap::new())),
            server_info,
        }
    }

    /// Register a tool handler
    pub async fn register_tool_handler(&self, handler: Arc<dyn ToolHandler>) {
        let tool = handler.definition();
        let name = tool.name.clone();
        let mut tools = self.tools.write().await;
        tools.insert(name.clone(), handler);
        info!(tool = %name, "Registered MCP tool");
    }

    /// Register a simple tool
    pub async fn register_simple_tool(
        &self,
        name: &str,
        description: &str,
        schema: serde_json::Value,
    ) {
        let tool = SimpleToolHandler {
            name: name.to_string(),
            description: description.to_string(),
            schema,
        };
        self.register_tool_handler(Arc::new(tool)).await;
    }

    /// Register a resource, so `resources/list` names it. Its content can't
    /// be read through this server.
    pub async fn register_resource(&self, resource: McpResource) {
        let uri = resource.uri.clone();
        let mut resources = self.resources.write().await;
        resources.insert(uri.clone(), resource);
        info!(uri = %uri, "Registered MCP resource");
    }

    /// Handle a JSON-RPC request
    pub async fn handle_request(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        debug!(method = %request.method, "Handling MCP request");

        match request.method.as_str() {
            "initialize" => self.handle_initialize(request).await,
            "initialized" => JsonRpcResponse::success(request.id, serde_json::Value::Null),
            "tools/list" => self.handle_tools_list(request).await,
            "tools/call" => self.handle_tools_call(request).await,
            "resources/list" => self.handle_resources_list(request).await,
            "resources/read" => self.handle_resources_read(request).await,
            "ping" => JsonRpcResponse::success(request.id, serde_json::json!({})),
            _ => JsonRpcResponse::method_not_found(request.id, &request.method),
        }
    }

    /// Handle initialize request
    async fn handle_initialize(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let result = serde_json::json!({
            "protocolVersion": self.server_info.protocol_version,
            "capabilities": self.server_info.capabilities,
            "serverInfo": {
                "name": self.server_info.name,
                "version": self.server_info.version,
            }
        });
        JsonRpcResponse::success(request.id, result)
    }

    /// Handle tools/list request
    async fn handle_tools_list(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let tools = self.tools.read().await;
        let tool_list: Vec<McpTool> = tools.values().map(|h| h.definition()).collect();

        let result = serde_json::json!({
            "tools": tool_list
        });
        JsonRpcResponse::success(request.id, result)
    }

    /// Handle tools/call request
    async fn handle_tools_call(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        #[derive(Deserialize)]
        struct ToolCallParams {
            name: String,
            #[serde(default)]
            arguments: serde_json::Value,
        }

        let params: ToolCallParams = match serde_json::from_value(request.params.clone()) {
            Ok(p) => p,
            Err(e) => return JsonRpcResponse::invalid_params(request.id, &e.to_string()),
        };

        let tools = self.tools.read().await;
        let handler = match tools.get(&params.name) {
            Some(h) => h.clone(),
            None => {
                return JsonRpcResponse::error(
                    request.id,
                    -32602,
                    format!("Tool not found: {}", params.name),
                );
            }
        };
        drop(tools);

        match handler.execute(params.arguments).await {
            Ok(result) => {
                let response = serde_json::to_value(result).unwrap_or_default();
                JsonRpcResponse::success(request.id, response)
            }
            Err(e) => {
                let error_result = ToolCallResult {
                    content: vec![ContentItem::Text {
                        text: e.to_string(),
                    }],
                    is_error: true,
                };
                let response = serde_json::to_value(error_result).unwrap_or_default();
                JsonRpcResponse::success(request.id, response)
            }
        }
    }

    /// Handle resources/list request
    async fn handle_resources_list(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        let resources = self.resources.read().await;
        let resource_list: Vec<&McpResource> = resources.values().collect();

        let result = serde_json::json!({
            "resources": resource_list
        });
        JsonRpcResponse::success(request.id, result)
    }

    /// Handle resources/read request
    async fn handle_resources_read(&self, request: JsonRpcRequest) -> JsonRpcResponse {
        #[derive(Deserialize)]
        struct ResourceReadParams {
            uri: String,
        }

        let params: ResourceReadParams = match serde_json::from_value(request.params.clone()) {
            Ok(p) => p,
            Err(e) => return JsonRpcResponse::invalid_params(request.id, &e.to_string()),
        };

        let resources = self.resources.read().await;
        if resources.contains_key(&params.uri) {
            // Never answer with made-up text: a client would take it for
            // the resource.
            JsonRpcResponse::error(
                request.id,
                -32603,
                format!(
                    "Reading resources is not supported, so {} has no content",
                    params.uri
                ),
            )
        } else {
            JsonRpcResponse::error(
                request.id,
                -32602,
                format!("Resource not found: {}", params.uri),
            )
        }
    }

    /// Serve MCP protocol over stdio
    pub async fn serve_stdio(&self) -> McpResult<()> {
        info!(name = %self.config.name, "Starting MCP server on stdio");

        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        let reader = BufReader::new(stdin.lock());

        for line in reader.lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }

            let response = match self.answer(&line).await {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(e) => JsonRpcResponse::error(
                    serde_json::Value::Null,
                    -32700,
                    format!("Parse error: {}", e),
                ),
            };
            writeln!(stdout, "{}", serde_json::to_string(&response)?)?;
            stdout.flush()?;
        }

        Ok(())
    }

    /// Process a single JSON-RPC message.
    ///
    /// Returns an empty string for a notification (a message with a method
    /// and no `id`): JSON-RPC says it gets no reply, and it isn't run.
    pub async fn process_message(&self, message: &str) -> McpResult<String> {
        match self.answer(message).await? {
            Some(response) => Ok(serde_json::to_string(&response)?),
            None => Ok(String::new()),
        }
    }

    /// The reply to one message, or `None` for a notification.
    async fn answer(&self, message: &str) -> Result<Option<JsonRpcResponse>, serde_json::Error> {
        let notification = serde_json::from_str::<serde_json::Value>(message).is_ok_and(|value| {
            value.get("id").is_none()
                && value
                    .get("method")
                    .is_some_and(serde_json::Value::is_string)
        });
        if notification {
            return Ok(None);
        }
        let request: JsonRpcRequest = serde_json::from_str(message)?;
        Ok(Some(self.handle_request(request).await))
    }
}

// Built-in Tool Handlers

/// Simple tool handler for basic tools
struct SimpleToolHandler {
    name: String,
    description: String,
    schema: serde_json::Value,
}

#[async_trait::async_trait]
impl ToolHandler for SimpleToolHandler {
    async fn execute(&self, args: serde_json::Value) -> McpResult<ToolCallResult> {
        // Default implementation just echoes the arguments
        Ok(ToolCallResult {
            content: vec![ContentItem::Text {
                text: format!(
                    "Tool '{}' called with arguments: {}",
                    self.name,
                    serde_json::to_string_pretty(&args).unwrap_or_default()
                ),
            }],
            is_error: false,
        })
    }

    fn definition(&self) -> McpTool {
        McpTool {
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.schema.clone(),
        }
    }
}

/// The agent an MCP server acts for when none is given.
pub const DEFAULT_MCP_AGENT: &str = "anonymous";

/// Checks the `agent_id` a caller sent against the agent the server is
/// bound to. An empty `agent_id`, the same name, or a name or UUID that maps
/// to the same [`AgentId`] is accepted; anything else is refused, so a client
/// can't rename itself to shed its budget, labels or audit trail.
fn check_claimed_agent(bound: &str, claimed: &str) -> Result<(), String> {
    if claimed.is_empty() || claimed == bound || mcp_agent_id(claimed) == mcp_agent_id(bound) {
        Ok(())
    } else {
        Err(format!(
            "this server acts for agent '{bound}', so agent_id '{claimed}' is refused; \
             the agent is set when the server starts (vak mcp --agent), not per call"
        ))
    }
}

/// VAK verify_plan tool handler - integrates with the SafetyEngine.
///
/// The agent the plan is checked for is the one the server was started for,
/// not one the caller names.
#[derive(Debug, Clone)]
pub struct VerifyPlanToolHandler {
    agent: String,
}

impl VerifyPlanToolHandler {
    /// A handler that checks plans for the agent named `agent`.
    #[must_use]
    pub fn new(agent: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
        }
    }
}

impl Default for VerifyPlanToolHandler {
    fn default() -> Self {
        Self::new(DEFAULT_MCP_AGENT)
    }
}

#[async_trait::async_trait]
impl ToolHandler for VerifyPlanToolHandler {
    async fn execute(&self, args: serde_json::Value) -> McpResult<ToolCallResult> {
        #[derive(Deserialize)]
        struct VerifyPlanArgs {
            #[serde(default)]
            plan: Vec<String>,
            #[serde(default)]
            agent_id: String,
            #[serde(default)]
            targets: Vec<String>,
        }

        let params: VerifyPlanArgs =
            serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;

        if params.plan.is_empty() {
            return Ok(ToolCallResult {
                content: vec![ContentItem::Text {
                    text: "No plan steps provided to verify.".to_string(),
                }],
                is_error: true,
            });
        }

        if let Err(text) = check_claimed_agent(&self.agent, &params.agent_id) {
            return Ok(ToolCallResult {
                content: vec![ContentItem::Text { text }],
                is_error: true,
            });
        }

        // Build a SafetyEngine and verify the plan
        let mut engine = crate::reasoner::datalog::SafetyEngine::new();
        let agent_id = self.agent.as_str();

        // Build action-target pairs from plan steps and optional targets
        let plan_pairs: Vec<(&str, &str)> = params
            .plan
            .iter()
            .enumerate()
            .map(|(i, action)| {
                let target = params.targets.get(i).map(|s| s.as_str()).unwrap_or("*");
                (action.as_str(), target)
            })
            .collect();

        let verdict = engine.verify_plan(&plan_pairs, agent_id);

        let (result_text, is_error) = if verdict.is_safe() {
            (
                format!(
                    "Plan verification for agent '{}': {} steps analyzed. All steps pass safety checks.",
                    agent_id,
                    params.plan.len()
                ),
                false,
            )
        } else if verdict.is_violation() {
            let violations = verdict.violations().unwrap_or(&[]);
            let violation_details: Vec<String> = violations
                .iter()
                .map(|v| {
                    format!(
                        "  - [{}] {} (action: '{}', target: '{}', severity: {:.2})",
                        v.rule_id, v.description, v.action, v.target, v.severity
                    )
                })
                .collect();
            (
                format!(
                    "Plan verification FAILED for agent '{}': {} violation(s) found in {} steps:\n{}",
                    agent_id,
                    violations.len(),
                    params.plan.len(),
                    violation_details.join("\n")
                ),
                true,
            )
        } else if verdict.is_warning() {
            let msg = match &verdict {
                crate::reasoner::datalog::SafetyVerdict::Warning {
                    message,
                    risk_score,
                } => format!(
                    "Plan verification WARNING for agent '{}': {} (risk score: {:.2})",
                    agent_id, message, risk_score
                ),
                _ => format!(
                    "Plan verification completed with warnings for agent '{}'.",
                    agent_id
                ),
            };
            (msg, false)
        } else {
            (
                format!(
                    "Plan verification for agent '{}': {} steps analyzed. Result: {:?}",
                    agent_id,
                    params.plan.len(),
                    verdict
                ),
                false,
            )
        };

        Ok(ToolCallResult {
            content: vec![ContentItem::Text { text: result_text }],
            is_error,
        })
    }

    fn definition(&self) -> McpTool {
        McpTool {
            name: "verify_plan".to_string(),
            description: "Verify an agent's proposed plan against safety rules and policies"
                .to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "plan": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of planned actions to verify"
                    },
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Target resources for each action (parallel to plan)"
                    }
                },
                "required": ["plan"]
            }),
        }
    }
}

/// The `execute_skill` tool: runs a skill through [`Kernel::execute`].
///
/// The kernel's agent registry, policy decision point, audit log and skill
/// registry (signed skills only, unless configured otherwise) decide whether
/// the call runs, and its sandbox runs it. The answer carries the skill's
/// result and the kernel's receipt, or says why nothing ran. (Finding I3:
/// this tool used to report success without running anything, after loading
/// unsigned skills from `./skills` outside the kernel.)
///
/// The Datalog safety engine is consulted first, as before, and can only
/// refuse a call the kernel would otherwise decide.
///
/// Every call runs as the agent the handler was made for, which whoever
/// starts the server chooses (`vak mcp --agent NAME`), never the caller. A
/// caller may still send `agent_id`, but a call that names another agent is
/// refused, so a client can't shed its budget, labels or audit trail by
/// renaming itself. A name that is a UUID is used as the [`AgentId`]; any
/// other name, including the default "anonymous", is mapped to a fixed UUID
/// derived from it ([`mcp_agent_id`]). Each call is its own session.
///
/// With `policy.labels.enabled` (docs/adr/0014) the result carries its
/// `label`, and `hold: true` keeps a successful result in the kernel
/// (docs/adr/0028): `result` is then a handle, `{"$vak_handle": "h-..."}`,
/// and the agent's label doesn't rise. A handle anywhere in a later call's
/// `input` reaches the skill as the value it names; `read_handle` and
/// `release_handle` ([`HandleToolHandler`]) read and drop held values.
#[derive(Debug, Clone)]
pub struct ExecuteSkillToolHandler {
    kernel: Arc<Kernel>,
    agent: String,
}

impl ExecuteSkillToolHandler {
    /// A handler that runs skills on `kernel` as [`DEFAULT_MCP_AGENT`].
    #[must_use]
    pub fn new(kernel: Arc<Kernel>) -> Self {
        Self::for_agent(kernel, DEFAULT_MCP_AGENT)
    }

    /// A handler that runs skills on `kernel` as the agent named `agent`.
    #[must_use]
    pub fn for_agent(kernel: Arc<Kernel>, agent: impl Into<String>) -> Self {
        Self {
            kernel,
            agent: agent.into(),
        }
    }
}

/// The [`AgentId`] the MCP server uses for an agent named `name`: `name`
/// itself if it is a UUID, otherwise a version 8 UUID from the first 16
/// bytes of SHA-256 over a fixed prefix and `name`.
///
/// The mapping is part of the audit record: changing the prefix would give
/// every named agent a new identity, cutting it off from its earlier
/// entries and budgets.
#[must_use]
pub fn mcp_agent_id(name: &str) -> AgentId {
    if let Ok(id) = AgentId::parse(name) {
        return id;
    }
    let digest = Sha256::digest(format!("vak.mcp.agent:{name}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    AgentId::from_uuid(uuid::Builder::from_custom_bytes(bytes).into_uuid())
}

#[async_trait::async_trait]
impl ToolHandler for ExecuteSkillToolHandler {
    async fn execute(&self, args: serde_json::Value) -> McpResult<ToolCallResult> {
        #[derive(Deserialize)]
        struct ExecuteSkillArgs {
            skill_id: String,
            #[serde(default)]
            input: serde_json::Value,
            #[serde(default)]
            agent_id: String,
            #[serde(default)]
            hold: bool,
        }

        let params: ExecuteSkillArgs =
            serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;

        let failed = |text: String| {
            Ok(ToolCallResult {
                content: vec![ContentItem::Text { text }],
                is_error: true,
            })
        };

        if let Err(text) = check_claimed_agent(&self.agent, &params.agent_id) {
            return failed(text);
        }
        let tracking = self.kernel.config().policy.labels.enabled;
        if params.hold && !tracking {
            return failed(
                "information-flow labels are off; set policy.labels.enabled to hold a result"
                    .to_string(),
            );
        }

        // Safety check before execution
        let mut safety_engine = crate::reasoner::datalog::SafetyEngine::new();
        let agent_name = self.agent.as_str();

        let verdict =
            safety_engine.check_action_with_agent("execute_skill", &params.skill_id, agent_name);

        if verdict.is_violation() {
            let violations = verdict.violations().unwrap_or(&[]);
            let details: Vec<String> = violations.iter().map(|v| v.description.clone()).collect();
            return failed(format!(
                "Skill execution blocked by safety engine: {}",
                details.join("; ")
            ));
        }

        let agent = mcp_agent_id(agent_name);
        let session = SessionId::new();
        let request = KernelToolRequest::new(params.skill_id.clone(), params.input);
        let outcome = if tracking {
            let request = Labeled::new(request, Label::default());
            let labeled = if params.hold {
                self.kernel.execute_held(&agent, &session, request).await
            } else {
                self.kernel.execute_labeled(&agent, &session, request).await
            };
            labeled.map(|labeled| {
                let (response, label) = labeled.into_parts();
                (response, Some(label))
            })
        } else {
            self.kernel
                .execute(&agent, &session, request)
                .await
                .map(|response| (response, None))
        };
        self.kernel.end_session(&session).await;

        match outcome {
            Ok((response, label)) if response.success => {
                let mut body = serde_json::json!({
                    "result": response.result,
                    "receipt": response.receipt,
                });
                if let Some(label) = label {
                    body["label"] = serde_json::json!(label);
                }
                let text = serde_json::to_string_pretty(&body)?;
                Ok(ToolCallResult {
                    content: vec![ContentItem::Text { text }],
                    is_error: false,
                })
            }
            Ok((response, _)) => failed(format!(
                "Skill '{}' failed: {}",
                params.skill_id,
                response.error.unwrap_or_default()
            )),
            Err(e) => failed(format!("Skill '{}' did not run: {e}", params.skill_id)),
        }
    }

    fn definition(&self) -> McpTool {
        McpTool {
            name: "execute_skill".to_string(),
            description: "Execute a WASM skill in the VAK sandbox with safety checks".to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "skill_id": {
                        "type": "string",
                        "description": "Skill identifier or name"
                    },
                    "input": {
                        "type": "object",
                        "description": "Input data for the skill. A handle, {\"$vak_handle\": id}, anywhere in it is replaced by the value it names"
                    },
                    "hold": {
                        "type": "boolean",
                        "description": "With information-flow labels on, keep the result in the kernel and return a handle to it"
                    }
                },
                "required": ["skill_id"]
            }),
        }
    }
}

/// The MCP tools `read_handle` and `release_handle` (docs/adr/0028): read
/// or drop a value the kernel holds for the server's agent after
/// `execute_skill` with `hold: true`.
///
/// `read_handle` returns the value and its label and raises the agent's
/// label, since the agent now holds the data. `release_handle` drops the
/// value, so later calls naming it are refused. `handle` is the handle,
/// `{"$vak_handle": id}`, or its id. As with `execute_skill`, the agent is
/// the server's, never one the caller names.
#[derive(Debug, Clone)]
pub struct HandleToolHandler {
    kernel: Arc<Kernel>,
    agent: String,
    release: bool,
}

impl HandleToolHandler {
    /// The `read_handle` tool, for the agent named `agent`.
    #[must_use]
    pub fn read(kernel: Arc<Kernel>, agent: impl Into<String>) -> Self {
        Self {
            kernel,
            agent: agent.into(),
            release: false,
        }
    }

    /// The `release_handle` tool, for the agent named `agent`.
    #[must_use]
    pub fn release(kernel: Arc<Kernel>, agent: impl Into<String>) -> Self {
        Self {
            kernel,
            agent: agent.into(),
            release: true,
        }
    }
}

#[async_trait::async_trait]
impl ToolHandler for HandleToolHandler {
    async fn execute(&self, args: serde_json::Value) -> McpResult<ToolCallResult> {
        #[derive(Deserialize)]
        struct HandleArgs {
            handle: serde_json::Value,
            #[serde(default)]
            agent_id: String,
        }

        let params: HandleArgs =
            serde_json::from_value(args).map_err(|e| McpError::InvalidParams(e.to_string()))?;
        let failed = |text: String| {
            Ok(ToolCallResult {
                content: vec![ContentItem::Text { text }],
                is_error: true,
            })
        };
        if let Err(text) = check_claimed_agent(&self.agent, &params.agent_id) {
            return failed(text);
        }
        let id = match &params.handle {
            serde_json::Value::String(id) => id.clone(),
            other => match ifc::handle_id(other) {
                Some(id) => id,
                None => {
                    return Err(McpError::InvalidParams(format!(
                        "handle must be a handle, {{\"{}\": id}}, or its id",
                        ifc::HANDLE_KEY
                    )))
                }
            },
        };

        let agent = mcp_agent_id(&self.agent);
        let body = if self.release {
            let released = self.kernel.release_handle(&agent, &id).await;
            serde_json::json!({ "released": released })
        } else {
            match self.kernel.read_handle(&agent, &id).await {
                Ok(read) => {
                    let (value, label) = read.into_parts();
                    serde_json::json!({ "value": value, "label": label })
                }
                Err(KernelError::PolicyViolation { reason, .. }) => return failed(reason),
                Err(e) => return failed(e.to_string()),
            }
        };
        Ok(ToolCallResult {
            content: vec![ContentItem::Text {
                text: serde_json::to_string_pretty(&body)?,
            }],
            is_error: false,
        })
    }

    fn definition(&self) -> McpTool {
        let (name, description) = if self.release {
            (
                "release_handle",
                "Drop a value the kernel holds for this agent; later calls naming its handle are refused",
            )
        } else {
            (
                "read_handle",
                "Read a value the kernel holds for this agent; the agent's information-flow label rises by the value's label",
            )
        };
        McpTool {
            name: name.to_string(),
            description: description.to_string(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "handle": {
                        "description": "The handle, {\"$vak_handle\": id}, or its id",
                        "type": ["object", "string"]
                    }
                },
                "required": ["handle"]
            }),
        }
    }
}

// Factory Functions

/// Create a fully configured MCP server with VAK tools, acting for
/// [`DEFAULT_MCP_AGENT`]. `execute_skill` runs skills through `kernel`.
pub async fn create_vak_mcp_server(kernel: Arc<Kernel>) -> McpServer {
    create_vak_mcp_server_for_agent(kernel, DEFAULT_MCP_AGENT).await
}

/// Create a fully configured MCP server with VAK tools, acting for the
/// agent named `agent` (a UUID, or a name mapped by [`mcp_agent_id`]).
///
/// With `policy.labels.enabled`, it also offers `read_handle` and
/// `release_handle` ([`HandleToolHandler`]) for values `execute_skill`
/// holds.
///
/// The agent is bound to the server, and so to the one client a stdio
/// server talks to: tool calls can't choose another. Start one server per
/// agent.
pub async fn create_vak_mcp_server_for_agent(kernel: Arc<Kernel>, agent: &str) -> McpServer {
    let config = McpConfig::default();
    let server = McpServer::new(config);

    // Register VAK tools
    server
        .register_tool_handler(Arc::new(VerifyPlanToolHandler::new(agent)))
        .await;
    let holds_values = kernel.config().policy.labels.enabled;
    server
        .register_tool_handler(Arc::new(ExecuteSkillToolHandler::for_agent(
            kernel.clone(),
            agent,
        )))
        .await;
    if holds_values {
        server
            .register_tool_handler(Arc::new(HandleToolHandler::read(kernel.clone(), agent)))
            .await;
        server
            .register_tool_handler(Arc::new(HandleToolHandler::release(kernel, agent)))
            .await;
    }

    server
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_server_creation() {
        let config = McpConfig::default();
        let server = McpServer::new(config);

        assert_eq!(server.server_info.name, "VAK MCP Server");
    }

    #[tokio::test]
    async fn test_initialize_request() {
        let server = McpServer::new(McpConfig::default());

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(1),
            method: "initialize".to_string(),
            params: serde_json::json!({}),
        };

        let response = server.handle_request(request).await;
        assert!(response.result.is_some());
        assert!(response.error.is_none());
    }

    #[tokio::test]
    async fn test_tools_list() {
        let kernel = Kernel::new(crate::kernel::KernelConfig::default())
            .await
            .unwrap();
        let server = create_vak_mcp_server(Arc::new(kernel)).await;

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(2),
            method: "tools/list".to_string(),
            params: serde_json::json!({}),
        };

        let response = server.handle_request(request).await;
        assert!(response.result.is_some());

        let result = response.result.unwrap();
        let tools = result.get("tools").unwrap().as_array().unwrap();
        assert!(tools.len() >= 2);
    }

    #[tokio::test]
    async fn test_method_not_found() {
        let server = McpServer::new(McpConfig::default());

        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(3),
            method: "nonexistent/method".to_string(),
            params: serde_json::json!({}),
        };

        let response = server.handle_request(request).await;
        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32601);
    }

    #[tokio::test]
    async fn a_notification_gets_no_reply_and_runs_nothing() {
        struct Counts(Arc<std::sync::atomic::AtomicUsize>);

        #[async_trait::async_trait]
        impl ToolHandler for Counts {
            async fn execute(&self, _args: serde_json::Value) -> McpResult<ToolCallResult> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(ToolCallResult {
                    content: Vec::new(),
                    is_error: false,
                })
            }

            fn definition(&self) -> McpTool {
                McpTool {
                    name: "counts".to_string(),
                    description: "Counts its runs".to_string(),
                    input_schema: serde_json::json!({ "type": "object" }),
                }
            }
        }

        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = McpServer::new(McpConfig::default());
        server
            .register_tool_handler(Arc::new(Counts(Arc::clone(&runs))))
            .await;

        for message in [
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"counts"}}"#,
        ] {
            assert_eq!(server.process_message(message).await.unwrap(), "");
        }
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 0);

        // A null id is still a request.
        let reply = server
            .process_message(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
            .await
            .unwrap();
        assert!(reply.contains(r#""result""#), "{reply}");
    }

    #[tokio::test]
    async fn reading_a_resource_never_returns_made_up_content() {
        let server = McpServer::new(McpConfig::default());
        assert!(server.server_info.capabilities.resources.is_none());
        server
            .register_resource(McpResource {
                uri: "vak://policies".to_string(),
                name: "VAK Policies".to_string(),
                description: None,
                mime_type: None,
            })
            .await;
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(1),
            method: "resources/read".to_string(),
            params: serde_json::json!({"uri": "vak://policies"}),
        };
        let response = server.handle_request(request).await;
        assert!(response.result.is_none());
        let error = response.error.unwrap();
        assert!(error.message.contains("not supported"), "{}", error.message);
    }
}
