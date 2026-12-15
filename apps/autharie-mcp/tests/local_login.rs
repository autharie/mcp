use std::{
    io::Write,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use autharie_mcp::{ApiClient, AutharieTools, Clock, LoginConfig, TokenSource};
use axum::{
    Router,
    extract::{Request, State},
    response::IntoResponse,
    routing::{any, post},
};
use rmcp::{ClientHandler, ServiceExt, model::CallToolRequestParams};
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

const PASSWORD: &str = "s3cr3t-pw-9f2";

#[derive(Clone, Default)]
struct Probe;

impl ClientHandler for Probe {}

#[derive(Clone, Default)]
struct Issuer {
    issued: Arc<AtomicUsize>,
    forms: Arc<Mutex<Vec<String>>>,
}

async fn issue(State(issuer): State<Issuer>, request: Request) -> impl IntoResponse {
    let bytes = axum::body::to_bytes(request.into_body(), 1 << 16)
        .await
        .unwrap();
    issuer
        .forms
        .lock()
        .unwrap()
        .push(String::from_utf8(bytes.to_vec()).unwrap());
    let n = issuer.issued.fetch_add(1, Ordering::SeqCst) + 1;
    axum::Json(json!({"access_token": format!("local-token-{n}"), "expires_in": 40}))
}

#[derive(Clone, Default)]
struct Api {
    bearers: Arc<Mutex<Vec<String>>>,
}

async fn organisations(State(api): State<Api>, request: Request) -> impl IntoResponse {
    let bearer = request.headers()["authorization"]
        .to_str()
        .unwrap()
        .to_owned();
    api.bearers.lock().unwrap().push(bearer);
    axum::Json(json!([]))
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

struct Sink(Captured);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Sink;

    fn make_writer(&'a self) -> Sink {
        Sink(self.clone())
    }
}

/// @spec-apicov-12
#[tokio::test]
async fn local_login_reuses_a_token_then_refreshes_it_before_it_expires() {
    let logs = Captured::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    );
    let issuer = Issuer::default();
    let realm = serve(
        Router::new()
            .route("/token", post(issue))
            .with_state(issuer.clone()),
    )
    .await;
    let api_state = Api::default();
    let api = serve(
        Router::new()
            .fallback(any(organisations))
            .with_state(api_state.clone()),
    )
    .await;
    let clock = Clock::manual();
    let tokens = TokenSource::local_login(
        LoginConfig::new(
            format!("{realm}/token"),
            "autharie-dev",
            "dev@example.test",
            PASSWORD,
        ),
        clock.clone(),
    );
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let tools = AutharieTools::with_tokens(ApiClient::new(api), tokens);
    tokio::spawn(async move {
        tools
            .serve(tokio::io::split(server_io))
            .await
            .unwrap()
            .waiting()
            .await
    });
    let client = Probe.serve(tokio::io::split(client_io)).await.unwrap();
    let call = || client.call_tool(CallToolRequestParams::new("list_organisations"));

    assert_ne!(call().await.unwrap().is_error, Some(true));
    assert_ne!(call().await.unwrap().is_error, Some(true));
    assert_eq!(issuer.issued.load(Ordering::SeqCst), 1);

    clock.advance(Duration::from_secs(20));
    assert_ne!(call().await.unwrap().is_error, Some(true));
    assert_eq!(issuer.issued.load(Ordering::SeqCst), 2);

    assert_eq!(
        *api_state.bearers.lock().unwrap(),
        [
            "Bearer local-token-1",
            "Bearer local-token-1",
            "Bearer local-token-2"
        ]
    );
    let form = issuer.forms.lock().unwrap()[0].clone();
    for pair in [
        "grant_type=password",
        "client_id=autharie-dev",
        "username=dev%40example.test",
        &format!("password={PASSWORD}"),
    ] {
        assert!(form.split('&').any(|p| p == pair), "{pair} not in {form}");
    }
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!logged.is_empty());
    assert!(!logged.contains(PASSWORD));
    assert!(!logged.contains("local-token-"));
}

fn run(args: &[&str], api_url: &str, token_url: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_autharie-mcp"))
        .args(args)
        .args(["--listen", "127.0.0.1:0", "--api-url", api_url])
        .env("AUTHARIE_MCP_TOKEN_URL", token_url)
        .env("AUTHARIE_MCP_CLIENT_ID", "autharie-dev")
        .env("AUTHARIE_MCP_USERNAME", "dev@example.test")
        .env("AUTHARIE_MCP_PASSWORD", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("the process kept running");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.stdout.is_empty(), "stdout must stay clean");
    (output.status.success(), stderr)
}

/// @spec-apicov-11
#[test]
fn local_login_refuses_a_non_loopback_api_url() {
    let (ok, stderr) = run(
        &["--stdio", "--local-login"],
        "http://api.example.com",
        "http://127.0.0.1:8080/token",
    );
    assert!(!ok);
    assert!(stderr.contains("loopback"), "{stderr}");
    assert!(!stderr.contains(PASSWORD));
}

/// @spec-apicov-11
#[test]
fn local_login_refuses_a_non_loopback_token_endpoint() {
    let (ok, stderr) = run(
        &["--stdio", "--local-login"],
        "http://localhost:3333",
        "https://auth.example.com/token",
    );
    assert!(!ok);
    assert!(stderr.contains("loopback"), "{stderr}");
}

/// @spec-apicov-11
#[test]
fn local_login_without_stdio_exits_with_an_error() {
    let (ok, stderr) = run(
        &["--local-login"],
        "http://localhost:3333",
        "http://localhost:8080/token",
    );
    assert!(!ok);
    assert!(stderr.contains("--stdio"), "{stderr}");
}

/// @spec-apicov-11
#[test]
fn local_login_accepts_every_loopback_spelling() {
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let url = format!("http://{host}:3333");
        assert!(
            TokenSource::check_local_login(true, &url, &url).is_ok(),
            "{host}"
        );
    }
    assert!(TokenSource::check_local_login(true, "http://127.0.0.2", "http://localhost").is_err());
    assert!(
        TokenSource::check_local_login(true, "http://localhost.evil.test", "http://localhost")
            .is_err()
    );
    assert!(TokenSource::check_local_login(true, "not a url", "http://localhost").is_err());
}
