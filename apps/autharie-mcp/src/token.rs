use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use http::request::Parts;
use rmcp::model::Extensions;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::api::Fault;

const REFRESH_MARGIN_MS: u64 = 30_000;
const DEFAULT_LIFETIME_SECS: u64 = 60;
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

pub fn bearer(parts: &Parts) -> Option<&str> {
    let header = parts
        .headers
        .get(http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let (scheme, token) = header.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then_some(token.trim())
}

#[derive(Clone)]
pub enum TokenSource {
    Forwarded,
    LocalLogin(Arc<LocalLogin>),
}

impl TokenSource {
    pub fn local_login(config: LoginConfig, clock: Clock) -> Self {
        Self::LocalLogin(Arc::new(LocalLogin::new(config, clock)))
    }

    pub fn local_login_from_env(stdio: bool, api_url: &str) -> Result<Self, Fault> {
        let config = LoginConfig::from_env()?;
        Self::check_local_login(stdio, api_url, &config.token_url)?;
        Ok(Self::local_login(config, Clock::system()))
    }

    pub fn check_local_login(stdio: bool, api_url: &str, token_url: &str) -> Result<(), Fault> {
        if !stdio {
            return Err(Fault::new("--local-login requires --stdio"));
        }
        for (label, url) in [("API URL", api_url), ("token endpoint", token_url)] {
            if !is_loopback(url) {
                return Err(Fault::new(format!(
                    "--local-login needs a loopback {label} (localhost, 127.0.0.1 or ::1)"
                )));
            }
        }
        Ok(())
    }

    pub async fn token(&self, extensions: &Extensions) -> Result<String, Fault> {
        match self {
            Self::Forwarded => extensions
                .get::<Parts>()
                .and_then(bearer)
                .map(str::to_owned)
                .ok_or_else(|| Fault::new("access token missing")),
            Self::LocalLogin(login) => login.token().await,
        }
    }
}

fn is_loopback(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(|host| LOOPBACK_HOSTS.contains(&host)))
        .unwrap_or(false)
}

pub struct LoginConfig {
    token_url: String,
    client_id: String,
    username: String,
    password: String,
}

impl LoginConfig {
    pub fn new(
        token_url: impl Into<String>,
        client_id: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            token_url: token_url.into(),
            client_id: client_id.into(),
            username: username.into(),
            password: password.into(),
        }
    }

    fn from_env() -> Result<Self, Fault> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| Fault::new(format!("--local-login needs {name}")))
        };
        Ok(Self::new(
            var("AUTHARIE_MCP_TOKEN_URL")?,
            var("AUTHARIE_MCP_CLIENT_ID")?,
            var("AUTHARIE_MCP_USERNAME")?,
            var("AUTHARIE_MCP_PASSWORD")?,
        ))
    }
}

#[derive(Clone)]
pub enum Clock {
    System(Instant),
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn system() -> Self {
        Self::System(Instant::now())
    }

    pub fn manual() -> Self {
        Self::Manual(Arc::new(AtomicU64::new(0)))
    }

    pub fn advance(&self, by: Duration) {
        if let Self::Manual(elapsed) = self {
            elapsed.fetch_add(millis(by), Ordering::SeqCst);
        }
    }

    fn now_ms(&self) -> u64 {
        match self {
            Self::System(start) => millis(start.elapsed()),
            Self::Manual(elapsed) => elapsed.load(Ordering::SeqCst),
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

struct Issued {
    token: String,
    refresh_at_ms: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

pub struct LocalLogin {
    http: reqwest::Client,
    config: LoginConfig,
    clock: Clock,
    issued: Mutex<Option<Issued>>,
}

impl LocalLogin {
    fn new(config: LoginConfig, clock: Clock) -> Self {
        Self {
            http: reqwest::Client::new(),
            config,
            clock,
            issued: Mutex::new(None),
        }
    }

    async fn token(&self) -> Result<String, Fault> {
        let mut issued = self.issued.lock().await;
        let now = self.clock.now_ms();
        if let Some(current) = issued.as_ref()
            && now < current.refresh_at_ms
        {
            return Ok(current.token.clone());
        }
        let fresh = self.request(now).await?;
        let token = fresh.token.clone();
        *issued = Some(fresh);
        Ok(token)
    }

    async fn request(&self, now: u64) -> Result<Issued, Fault> {
        let form = [
            ("grant_type", "password"),
            ("client_id", self.config.client_id.as_str()),
            ("username", self.config.username.as_str()),
            ("password", self.config.password.as_str()),
        ];
        let response = self
            .http
            .post(&self.config.token_url)
            .form(&form)
            .send()
            .await
            .map_err(|_| Fault::new("the token endpoint is unreachable"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(Fault::new(format!(
                "the token endpoint refused the local login with status {}",
                status.as_u16()
            )));
        }
        let body: TokenResponse = response
            .json()
            .await
            .map_err(|_| Fault::new("the token endpoint answered without an access token"))?;
        let lifetime = body.expires_in.unwrap_or(DEFAULT_LIFETIME_SECS);
        tracing::info!(expires_in = lifetime, "local login token issued");
        let lifetime_ms = lifetime.saturating_mul(1000);
        Ok(Issued {
            token: body.access_token,
            refresh_at_ms: now.saturating_add(lifetime_ms.saturating_sub(REFRESH_MARGIN_MS)),
        })
    }
}
