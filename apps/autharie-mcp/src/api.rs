use std::{fmt, sync::Arc};

use http::Method;
use reqwest::StatusCode;
use serde_json::Value;

use crate::catalogue::{Catalogue, CatalogueCache};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub message: String,
}

impl Fault {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Fault {}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    catalogue: CatalogueCache,
}

impl ApiClient {
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base.into().trim_end_matches('/').to_owned(),
            catalogue: CatalogueCache::default(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path.trim_start_matches('/'))
    }

    pub async fn get(
        &self,
        token: &str,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, Fault> {
        self.send(Method::GET, token, path, query, None).await
    }

    pub async fn post(&self, token: &str, path: &str, body: &Value) -> Result<Value, Fault> {
        self.send(Method::POST, token, path, &[], Some(body)).await
    }

    pub async fn put(&self, token: &str, path: &str, body: &Value) -> Result<Value, Fault> {
        self.send(Method::PUT, token, path, &[], Some(body)).await
    }

    pub async fn patch(&self, token: &str, path: &str, body: &Value) -> Result<Value, Fault> {
        self.send(Method::PATCH, token, path, &[], Some(body)).await
    }

    pub async fn delete(&self, token: &str, path: &str) -> Result<Value, Fault> {
        self.send(Method::DELETE, token, path, &[], None).await
    }

    pub async fn send(
        &self,
        method: Method,
        token: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, Fault> {
        let mut request = self.http.request(method, self.url(path)).query(query);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .bearer_auth(token)
            .send()
            .await
            .map_err(unreachable_api)?;
        let status = response.status();
        if !status.is_success() {
            return Err(refusal(status, response, token).await);
        }
        let text = response.text().await.map_err(unreachable_api)?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text)
            .map_err(|_| Fault::new("the Autharie API answered with a body that is not JSON"))
    }

    pub async fn catalogue(&self) -> Result<Arc<Catalogue>, Fault> {
        self.catalogue
            .get_or_load(|| async { self.document().await.map(|doc| Catalogue::parse(&doc)) })
            .await
    }

    async fn document(&self) -> Result<Value, Fault> {
        let response = self
            .http
            .get(self.url("api-docs/openapi.json"))
            .send()
            .await
            .map_err(unreachable_api)?;
        let status = response.status();
        if !status.is_success() {
            return Err(Fault::new(format!(
                "the Autharie API's OpenAPI document answered {}",
                status.as_u16()
            )));
        }
        response
            .json()
            .await
            .map_err(|_| Fault::new("the Autharie API's OpenAPI document is not JSON"))
    }
}

fn unreachable_api(error: reqwest::Error) -> Fault {
    tracing::warn!(%error, "Autharie API call failed");
    Fault::new("the Autharie API is unreachable")
}

async fn refusal(status: StatusCode, response: reqwest::Response, token: &str) -> Fault {
    let body: Value = response.json().await.unwrap_or(Value::Null);
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| "no detail given".to_owned());
    let message = format!("Autharie API {}: {message}", status.as_u16());
    Fault::new(redact(message, token))
}

fn redact(message: String, token: &str) -> String {
    if token.is_empty() {
        return message;
    }
    message.replace(token, "[redacted]")
}
