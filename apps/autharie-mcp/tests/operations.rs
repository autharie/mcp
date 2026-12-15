use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use autharie_mcp::{ApiClient, TOOL_NAMES, router};
use axum::{
    Router,
    body::Bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use rmcp::{
    ClientHandler, ClientLifecycleMode, ClientServiceExt,
    model::{CallToolRequestParams, CallToolResult, ProtocolVersion},
    service::{RoleClient, RunningService},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};

const ORG: &str = "11111111-1111-4111-8111-111111111111";
const DEPLOYMENT: &str = "22222222-2222-4222-8222-222222222222";
const TOKEN: &str = "exchanged-token";
const DOCUMENT: &str = include_str!("fixtures/openapi.json");
const DOCUMENT_PATH: &str = "/api-docs/openapi.json";
const MAX_RESULT_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    query: HashMap<String, String>,
    authorization: String,
    body: Value,
}

#[derive(Clone, Default)]
struct Fake {
    log: Arc<Mutex<Vec<Seen>>>,
    replies: Arc<Mutex<HashMap<String, (u16, Value)>>>,
}

impl Fake {
    fn reply(&self, method: &str, path: &str, status: u16, body: Value) {
        self.replies
            .lock()
            .unwrap()
            .insert(format!("{method} {path}"), (status, body));
    }

    fn calls(&self) -> Vec<Seen> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path != DOCUMENT_PATH)
            .cloned()
            .collect()
    }

    fn only(&self) -> Seen {
        let calls = self.calls();
        assert_eq!(calls.len(), 1, "expected one API call, saw {calls:?}");
        calls[0].clone()
    }
}

async fn record(State(fake): State<Fake>, request: Request) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    if method == "GET" && path == DOCUMENT_PATH {
        let document: Value = serde_json::from_str(DOCUMENT).unwrap();
        return axum::Json(document).into_response();
    }
    let query = request.uri().query().map(url_pairs).unwrap_or_default();
    let authorization = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes: Bytes = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    fake.log.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        query,
        authorization,
        body,
    });
    let reply = fake
        .replies
        .lock()
        .unwrap()
        .get(&format!("{method} {path}"))
        .cloned();
    match reply {
        Some((status, body)) => {
            (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"code": "E_NOT_FOUND", "status": 404, "message": "no such route"})),
        )
            .into_response(),
    }
}

fn url_pairs(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_owned(), decode(v)))
        .collect()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap()
}

#[derive(Clone, Default)]
struct Probe;

impl ClientHandler for Probe {}

struct Harness {
    fake: Fake,
    client: RunningService<RoleClient, Probe>,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

async fn harness() -> Harness {
    let fake = Fake::default();
    let api = serve(Router::new().fallback(record).with_state(fake.clone())).await;
    let mcp = serve(router(ApiClient::new(api))).await;
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(format!("{mcp}/mcp")).auth_header(TOKEN),
    );
    let client = Probe
        .serve_with_lifecycle(
            transport,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await
        .unwrap();
    Harness { fake, client }
}

impl Harness {
    async fn call(&self, tool: &'static str, arguments: Value) -> CallToolResult {
        let params = CallToolRequestParams::new(tool)
            .with_arguments(arguments.as_object().cloned().unwrap_or_default());
        self.client.call_tool(params).await.unwrap()
    }
}

fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .map(|block| {
            serde_json::to_value(block).unwrap()["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn data(result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "tool error: {}", text(result));
    serde_json::from_str(&text(result)).unwrap()
}

fn refused(result: &CallToolResult) -> String {
    assert_eq!(result.is_error, Some(true), "expected a refusal");
    text(result)
}

fn ids(listing: &Value) -> Vec<String> {
    let mut ids: Vec<String> = listing["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["operation_id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort_unstable();
    ids
}

/// @spec-apicov-1
#[tokio::test]
async fn tools_list_holds_the_ten_curated_tools_and_the_four_generic_ones() {
    let h = harness().await;
    let tools = h.client.list_all_tools().await.unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    let mut expected = TOOL_NAMES.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected);
    assert_eq!(names.len(), 14);

    let hints = |name: &str| {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        let a = tool.annotations.clone().unwrap();
        (a.read_only_hint, a.destructive_hint)
    };
    for read in ["search_operations", "describe_operation", "call_read"] {
        assert_eq!(hints(read).0, Some(true), "{read}");
    }
    assert_eq!(hints("call_write"), (Some(false), Some(true)));
    let write = tools.iter().find(|t| t.name == "call_write").unwrap();
    assert_eq!(
        write.annotations.clone().unwrap().idempotent_hint,
        Some(false)
    );
}

/// @spec-apicov-2
#[tokio::test]
async fn search_operations_finds_the_feature_flag_operations_and_no_machine_one() {
    let h = harness().await;
    let found = data(
        &h.call("search_operations", json!({"query": "feature flag"}))
            .await,
    );
    assert_eq!(
        ids(&found),
        [
            "list_platform_features_handler",
            "list_tenant_features_handler",
            "set_feature_default_handler",
            "set_tenant_feature_handler",
        ]
    );
    let put = found["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["operation_id"] == "set_tenant_feature_handler")
        .unwrap();
    assert_eq!(put["method"], "PUT");
    assert_eq!(
        put["path"],
        "/platform/organisations/{organisation_id}/features/{key}"
    );
    assert_eq!(put["kind"], "write");

    let everything = data(&h.call("search_operations", json!({"query": ""})).await);
    let all = ids(&everything);
    for machine in [
        "heartbeat_handler",
        "claim_actions_handler",
        "provider_events_handler",
        "portal_image_handler",
        "announcement_image_handler",
        "upload_portal_image_handler",
    ] {
        assert!(!all.iter().any(|id| id == machine), "{machine} is listed");
    }
    assert!(all.iter().any(|id| id == "get_organisation_handler"));

    let gets = data(
        &h.call(
            "search_operations",
            json!({"query": "feature", "method": "get"}),
        )
        .await,
    );
    assert_eq!(
        ids(&gets),
        [
            "list_platform_features_handler",
            "list_tenant_features_handler"
        ]
    );
    assert!(h.fake.calls().is_empty());
}

/// @spec-apicov-3
#[tokio::test]
async fn describe_operation_resolves_the_body_and_lists_required_path_parameters() {
    let h = harness().await;
    let described = data(
        &h.call(
            "describe_operation",
            json!({"operation_id": "create_webhook_handler"}),
        )
        .await,
    );
    assert_eq!(described["method"], "POST");
    assert_eq!(
        described["path"],
        "/organisations/{organisation_id}/deployments/{deployment_id}/webhooks"
    );
    assert_eq!(described["summary"], "create a webhook on a deployment");
    assert!(
        described["description"]
            .as_str()
            .unwrap()
            .contains("Pending")
    );

    let parameters = described["parameters"].as_array().unwrap();
    let path_names: Vec<&str> = parameters
        .iter()
        .filter(|p| p["in"] == "path")
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(path_names, ["organisation_id", "deployment_id"]);
    assert!(
        parameters
            .iter()
            .filter(|p| p["in"] == "path")
            .all(|p| p["required"] == true && p["schema"]["type"] == "string")
    );

    let body = &described["request_body"];
    assert_eq!(body["type"], "object");
    assert_eq!(
        body["properties"]["headers"]["items"]["properties"]["name"]["type"],
        "string"
    );
    assert!(!body.to_string().contains("$ref"));
}

/// @spec-apicov-4
#[tokio::test]
async fn call_read_sends_the_encoded_path_the_bearer_and_the_query() {
    let h = harness().await;
    let path = format!("/organisations/{ORG}/audit-log");
    h.fake
        .reply("GET", &path, 200, json!({"entries": [{"id": 1}]}));
    let result = h
        .call(
            "call_read",
            json!({
                "operation_id": "list_audit_log_handler",
                "path_params": {"organisation_id": ORG},
                "query": {"limit": 5, "cursor": "a b"}
            }),
        )
        .await;
    assert_eq!(data(&result), json!({"entries": [{"id": 1}]}));
    let seen = h.fake.only();
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.path, path);
    assert_eq!(seen.authorization, format!("Bearer {TOKEN}"));
    assert_eq!(seen.query["limit"], "5");
    assert_eq!(seen.query["cursor"], "a b");
}

/// @spec-apicov-4
#[tokio::test]
async fn a_missing_path_parameter_is_named_and_nothing_is_called() {
    let h = harness().await;
    let result = h
        .call(
            "call_read",
            json!({"operation_id": "get_organisation_handler"}),
        )
        .await;
    assert!(refused(&result).contains("organisation_id"));
    assert!(h.fake.calls().is_empty());
}

/// @spec-apicov-5
#[tokio::test]
async fn each_call_tool_refuses_the_other_kind_without_calling_the_api() {
    let h = harness().await;
    let read_on_post = h
        .call(
            "call_read",
            json!({
                "operation_id": "create_webhook_handler",
                "path_params": {"organisation_id": ORG, "deployment_id": DEPLOYMENT}
            }),
        )
        .await;
    refused(&read_on_post);
    let write_on_get = h
        .call(
            "call_write",
            json!({
                "operation_id": "get_organisation_handler",
                "path_params": {"organisation_id": ORG}
            }),
        )
        .await;
    refused(&write_on_get);
    assert!(h.fake.calls().is_empty());
}

/// @spec-apicov-6
#[tokio::test]
async fn a_path_parameter_with_slashes_stays_in_one_segment() {
    let h = harness().await;
    let encoded = format!("/platform/organisations/{ORG}/features/a%2F..%2Fb");
    h.fake.reply("PUT", &encoded, 200, json!({"ok": true}));
    let result = h
        .call(
            "call_write",
            json!({
                "operation_id": "set_tenant_feature_handler",
                "path_params": {"organisation_id": ORG, "key": "a/../b"},
                "body": {"enabled": true}
            }),
        )
        .await;
    assert_eq!(data(&result), json!({"ok": true}));
    assert_eq!(h.fake.only().path, encoded);

    let dots = h
        .call(
            "call_write",
            json!({
                "operation_id": "set_tenant_feature_handler",
                "path_params": {"organisation_id": ORG, "key": ".."},
                "body": {"enabled": true}
            }),
        )
        .await;
    refused(&dots);
    assert_eq!(h.fake.calls().len(), 1);
}

/// @spec-apicov-7
#[tokio::test]
async fn call_write_sends_the_method_the_body_and_the_bearer() {
    let h = harness().await;
    let put = format!("/platform/organisations/{ORG}/features/mcp");
    h.fake.reply("PUT", &put, 200, json!({"key": "mcp"}));
    let result = h
        .call(
            "call_write",
            json!({
                "operation_id": "set_tenant_feature_handler",
                "path_params": {"organisation_id": ORG, "key": "mcp"},
                "body": {"enabled": true}
            }),
        )
        .await;
    assert_eq!(data(&result), json!({"key": "mcp"}));
    let seen = h.fake.only();
    assert_eq!(seen.method, "PUT");
    assert_eq!(seen.path, put);
    assert_eq!(seen.body, json!({"enabled": true}));
    assert_eq!(seen.authorization, format!("Bearer {TOKEN}"));

    let patch = format!("/organisations/{ORG}");
    h.fake.reply("PATCH", &patch, 200, json!({"id": ORG}));
    let patched = h
        .call(
            "call_write",
            json!({
                "operation_id": "update_organisation_handler",
                "path_params": {"organisation_id": ORG},
                "body": {"mcp_enabled": false}
            }),
        )
        .await;
    data(&patched);
    let delete = format!("/organisations/{ORG}/deployments/{DEPLOYMENT}/webhooks/w1");
    h.fake
        .reply("DELETE", &delete, 200, json!({"deleted": true}));
    let deleted = h
        .call(
            "call_write",
            json!({
                "operation_id": "delete_webhook_handler",
                "path_params": {
                    "organisation_id": ORG, "deployment_id": DEPLOYMENT, "webhook_id": "w1"
                }
            }),
        )
        .await;
    data(&deleted);
    let methods: Vec<String> = h.fake.calls().into_iter().map(|s| s.method).collect();
    assert_eq!(methods, ["PUT", "PATCH", "DELETE"]);
}

/// @spec-apicov-8
#[tokio::test]
async fn unknown_and_machine_operations_are_refused_naming_search_operations() {
    let h = harness().await;
    for operation_id in [
        "no_such_handler",
        "heartbeat_handler",
        "claim_actions_handler",
        "provider_events_handler",
        "portal_image_handler",
        "upload_portal_image_handler",
    ] {
        let arguments = json!({
            "operation_id": operation_id,
            "path_params": {"dataplane_id": ORG, "key": "k"}
        });
        for tool in ["call_read", "call_write", "describe_operation"] {
            let message = refused(&h.call(tool, arguments.clone()).await);
            assert!(
                message.contains("search_operations"),
                "{tool} {operation_id}: {message}"
            );
        }
    }
    assert!(h.fake.calls().is_empty());
}

/// @spec-apicov-9
#[tokio::test]
async fn an_api_refusal_comes_back_as_a_tool_error_without_the_token() {
    let h = harness().await;
    let path = format!("/platform/organisations/{ORG}/features");
    h.fake.reply(
        "GET",
        &path,
        403,
        json!({"message": format!("this needs act_on_tenant, got {TOKEN}")}),
    );
    let result = h
        .call(
            "call_read",
            json!({
                "operation_id": "list_tenant_features_handler",
                "path_params": {"organisation_id": ORG}
            }),
        )
        .await;
    let message = refused(&result);
    assert!(message.contains("403"));
    assert!(message.contains("this needs act_on_tenant"));
    assert!(!message.contains(TOKEN));
}

/// @spec-apicov-10
#[tokio::test]
async fn a_result_over_256_kib_is_cut_and_says_so() {
    let h = harness().await;
    let path = format!("/organisations/{ORG}/audit-log");
    h.fake
        .reply("GET", &path, 200, json!({"blob": "x".repeat(300 * 1024)}));
    let result = h
        .call(
            "call_read",
            json!({
                "operation_id": "list_audit_log_handler",
                "path_params": {"organisation_id": ORG}
            }),
        )
        .await;
    assert_ne!(result.is_error, Some(true));
    let body = text(&result);
    assert!(body.len() <= MAX_RESULT_BYTES, "{} bytes", body.len());
    assert!(body.contains("truncated"));
    assert!(body.starts_with("{\"blob\":\"xxx"));
}
