use std::collections::BTreeMap;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, Extensions},
    schemars, tool, tool_router,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    api::Fault,
    catalogue::{Kind, Operation},
    tools::AutharieTools,
};

const MAX_RESULT_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct SearchArgs {
    #[schemars(
        description = "Words to look for, all of them, in the operation id, path, summary and tag. Empty lists the first operations."
    )]
    pub query: String,
    #[schemars(
        description = "Only operations with this HTTP method: GET, POST, PUT, PATCH or DELETE."
    )]
    pub method: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct DescribeArgs {
    #[schemars(description = "Operation id, as returned by search_operations.")]
    pub operation_id: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallReadArgs {
    #[schemars(description = "Operation id of a GET operation; see search_operations.")]
    pub operation_id: String,
    #[schemars(description = "Path parameters by name, as strings; see describe_operation.")]
    pub path_params: Option<BTreeMap<String, String>>,
    #[schemars(description = "Query parameters by name: strings, numbers or booleans.")]
    pub query: Option<Map<String, Value>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct CallWriteArgs {
    #[schemars(
        description = "Operation id of a POST, PUT, PATCH or DELETE operation; see search_operations."
    )]
    pub operation_id: String,
    #[schemars(description = "Path parameters by name, as strings; see describe_operation.")]
    pub path_params: Option<BTreeMap<String, String>>,
    #[schemars(description = "Query parameters by name: strings, numbers or booleans.")]
    pub query: Option<Map<String, Value>>,
    #[schemars(description = "JSON request body, shaped as describe_operation shows.")]
    pub body: Option<Value>,
}

fn finish_capped(outcome: Result<Value, Fault>) -> CallToolResult {
    match outcome {
        Ok(value) => CallToolResult::success(vec![ContentBlock::text(capped(value.to_string()))]),
        Err(fault) => CallToolResult::error(vec![ContentBlock::text(fault.to_string())]),
    }
}

fn capped(text: String) -> String {
    if text.len() <= MAX_RESULT_BYTES {
        return text;
    }
    let total = text.len();
    let note = format!("\n[truncated: the result was {total} bytes, cut to fit]");
    let mut end = MAX_RESULT_BYTES - note.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{note}", &text[..end])
}

fn expect_kind(operation: &Operation, wanted: Kind, tool: &str, other: &str) -> Result<(), Fault> {
    if operation.kind() == wanted {
        return Ok(());
    }
    Err(Fault::new(format!(
        "{} is a {} operation; use {other}, not {tool}",
        operation.operation_id,
        operation.method.as_str()
    )))
}

impl AutharieTools {
    async fn invoke(
        &self,
        extensions: &Extensions,
        wanted: Kind,
        tool: &str,
        call: Call,
    ) -> Result<Value, Fault> {
        let token = self.tokens.token(extensions).await?;
        let catalogue = self.api.catalogue().await?;
        let operation = catalogue.find(&call.operation_id)?;
        let other = if wanted == Kind::Read {
            "call_write"
        } else {
            "call_read"
        };
        expect_kind(operation, wanted, tool, other)?;
        let path = operation.url_path(&call.path_params)?;
        let query = operation.query_pairs(&call.query)?;
        let query: Vec<(&str, String)> = query
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone()))
            .collect();
        self.api
            .send(
                operation.method.clone(),
                &token,
                &path,
                &query,
                call.body.as_ref(),
            )
            .await
    }
}

struct Call {
    operation_id: String,
    path_params: BTreeMap<String, String>,
    query: Map<String, Value>,
    body: Option<Value>,
}

#[tool_router(router = operation_router, vis = "pub(crate)")]
impl AutharieTools {
    #[tool(
        description = "Search the Autharie API operations by words, for example `feature flag` or `webhook`. Returns up to 25 operations with their operation_id, method, path, summary and whether they read or write. Pass an operation_id to describe_operation, call_read or call_write.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search_operations(&self, Parameters(args): Parameters<SearchArgs>) -> CallToolResult {
        finish_capped(
            async {
                let catalogue = self.api.catalogue().await?;
                Ok(catalogue.search(&args.query, args.method.as_deref()))
            }
            .await,
        )
    }

    #[tool(
        description = "Describe one Autharie API operation: method, path, summary, description, parameters (name, in, required, schema) and the request body schema.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn describe_operation(
        &self,
        Parameters(args): Parameters<DescribeArgs>,
    ) -> CallToolResult {
        finish_capped(
            async {
                let catalogue = self.api.catalogue().await?;
                let operation = catalogue.find(&args.operation_id)?;
                Ok(catalogue.describe(operation))
            }
            .await,
        )
    }

    #[tool(
        description = "Call a GET operation of the Autharie API by operation_id, with its path and query parameters, and return the API's JSON. Find operations with search_operations. Results over 256 KiB are cut.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn call_read(
        &self,
        Parameters(args): Parameters<CallReadArgs>,
        extensions: Extensions,
    ) -> CallToolResult {
        let call = Call {
            operation_id: args.operation_id,
            path_params: args.path_params.unwrap_or_default(),
            query: args.query.unwrap_or_default(),
            body: None,
        };
        finish_capped(
            self.invoke(&extensions, Kind::Read, "call_read", call)
                .await,
        )
    }

    #[tool(
        description = "Call a POST, PUT, PATCH or DELETE operation of the Autharie API by operation_id, with its path parameters, query and JSON body, and return the API's JSON. This changes data with the caller's own rights and may be irreversible. Find operations with search_operations. Results over 256 KiB are cut.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn call_write(
        &self,
        Parameters(args): Parameters<CallWriteArgs>,
        extensions: Extensions,
    ) -> CallToolResult {
        let call = Call {
            operation_id: args.operation_id,
            path_params: args.path_params.unwrap_or_default(),
            query: args.query.unwrap_or_default(),
            body: args.body,
        };
        finish_capped(
            self.invoke(&extensions, Kind::Write, "call_write", call)
                .await,
        )
    }
}
