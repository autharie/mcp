use std::{
    collections::BTreeMap,
    fmt::Write,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use http::Method;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use crate::api::Fault;

const MAX_REF_DEPTH: usize = 4;
const CACHE_LIFETIME: Duration = Duration::from_secs(600);
const MAX_SEARCH_RESULTS: usize = 25;
const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
const MACHINE_OPERATIONS: [&str; 14] = [
    "ack_dataplane_actions_handler",
    "claim_actions_handler",
    "ack_actions_handler",
    "heartbeat_handler",
    "set_service_handler",
    "report_archive_handler",
    "report_drill_outcome_handler",
    "report_dump_restore_handler",
    "push_logs_handler",
    "report_outcome_handler",
    "report_usage_metrics_handler",
    "provider_events_handler",
    "announcement_image_handler",
    "portal_image_handler",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    Path,
    Query,
}

impl Location {
    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
        }
    }
}

#[derive(Debug, Clone)]
struct Parameter {
    name: String,
    location: Location,
    required: bool,
    schema: Value,
}

#[derive(Debug, Clone)]
pub struct Operation {
    pub operation_id: String,
    pub method: Method,
    pub path: String,
    summary: String,
    description: String,
    tag: String,
    parameters: Vec<Parameter>,
    body: Option<Value>,
}

#[derive(Debug, Default)]
pub struct Catalogue {
    operations: Vec<Operation>,
    reference: Value,
}

impl Operation {
    pub fn kind(&self) -> Kind {
        if self.method == Method::GET {
            Kind::Read
        } else {
            Kind::Write
        }
    }

    pub fn url_path(&self, path_params: &BTreeMap<String, String>) -> Result<String, Fault> {
        self.reject_unknown(path_params.keys(), Location::Path)?;
        let mut path = String::with_capacity(self.path.len());
        let mut rest = self.path.as_str();
        while let Some((before, after)) = rest.split_once('{') {
            let (name, tail) = after
                .split_once('}')
                .ok_or_else(|| Fault::new("the operation's path template is malformed"))?;
            let value = path_params
                .get(name)
                .ok_or_else(|| Fault::new(format!("path parameter `{name}` is required")))?;
            path.push_str(before);
            path.push_str(&encode_segment(name, value)?);
            rest = tail;
        }
        path.push_str(rest);
        Ok(path)
    }

    pub fn query_pairs(&self, query: &Map<String, Value>) -> Result<Vec<(String, String)>, Fault> {
        self.reject_unknown(query.keys(), Location::Query)?;
        if let Some(missing) = self
            .parameters_in(Location::Query)
            .find(|p| p.required && !query.contains_key(&p.name))
        {
            return Err(Fault::new(format!(
                "query parameter `{}` is required",
                missing.name
            )));
        }
        query
            .iter()
            .map(|(name, value)| Ok((name.clone(), scalar(name, value)?)))
            .collect()
    }

    fn parameters_in(&self, location: Location) -> impl Iterator<Item = &Parameter> {
        self.parameters
            .iter()
            .filter(move |p| p.location == location)
    }

    fn reject_unknown<'a>(
        &self,
        names: impl Iterator<Item = &'a String>,
        location: Location,
    ) -> Result<(), Fault> {
        for name in names {
            if !self.parameters_in(location).any(|p| &p.name == name) {
                return Err(Fault::new(format!(
                    "`{name}` is not a {} parameter of {}; see describe_operation",
                    location.as_str(),
                    self.operation_id
                )));
            }
        }
        Ok(())
    }

    fn matches(&self, words: &[String]) -> bool {
        let haystack = format!(
            "{} {} {} {}",
            self.operation_id, self.path, self.summary, self.tag
        )
        .to_lowercase();
        words.iter().all(|word| haystack.contains(word))
    }

    fn listing(&self) -> Value {
        json!({
            "operation_id": self.operation_id,
            "method": self.method.as_str(),
            "path": self.path,
            "summary": self.summary,
            "kind": self.kind().as_str(),
        })
    }
}

impl Catalogue {
    pub fn parse(document: &Value) -> Self {
        let mut operations = Vec::new();
        let empty = Map::new();
        let paths = document["paths"].as_object().unwrap_or(&empty);
        for (path, item) in paths {
            for method in METHODS {
                let Some(operation) = item.get(method) else {
                    continue;
                };
                if let Some(parsed) = parse_operation(document, path, item, method, operation) {
                    operations.push(parsed);
                }
            }
        }
        Self {
            operations,
            reference: json!({"components": document["components"]}),
        }
    }

    pub fn find(&self, operation_id: &str) -> Result<&Operation, Fault> {
        self.operations
            .iter()
            .find(|op| op.operation_id == operation_id)
            .ok_or_else(|| {
                Fault::new(format!(
                    "unknown operation `{operation_id}`; use search_operations to find one"
                ))
            })
    }

    pub fn search(&self, query: &str, method: Option<&str>) -> Value {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let found: Vec<&Operation> = self
            .operations
            .iter()
            .filter(|op| method.is_none_or(|m| op.method.as_str().eq_ignore_ascii_case(m)))
            .filter(|op| op.matches(&words))
            .collect();
        json!({
            "total": found.len(),
            "operations": found
                .iter()
                .take(MAX_SEARCH_RESULTS)
                .map(|op| op.listing())
                .collect::<Vec<_>>(),
        })
    }

    pub fn describe(&self, operation: &Operation) -> Value {
        let parameters: Vec<Value> = operation
            .parameters
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "in": p.location.as_str(),
                    "required": p.required,
                    "schema": self.resolve(&p.schema, 0),
                })
            })
            .collect();
        let mut described = operation.listing();
        described["description"] = json!(operation.description);
        described["tag"] = json!(operation.tag);
        described["parameters"] = Value::Array(parameters);
        described["request_body"] = operation
            .body
            .as_ref()
            .map_or(Value::Null, |schema| self.resolve(schema, 0));
        described
    }

    fn resolve(&self, value: &Value, depth: usize) -> Value {
        match value {
            Value::Object(map) => match map.get("$ref").and_then(Value::as_str) {
                Some(target) => self.follow(value, target, depth),
                None => Value::Object(
                    map.iter()
                        .map(|(key, inner)| (key.clone(), self.resolve(inner, depth)))
                        .collect(),
                ),
            },
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.resolve(item, depth)).collect())
            }
            other => other.clone(),
        }
    }

    fn follow(&self, original: &Value, target: &str, depth: usize) -> Value {
        let found = target
            .strip_prefix('#')
            .and_then(|pointer| self.reference.pointer(pointer));
        match found {
            Some(schema) if depth < MAX_REF_DEPTH => self.resolve(schema, depth + 1),
            _ => original.clone(),
        }
    }
}

fn parse_operation(
    document: &Value,
    path: &str,
    item: &Value,
    method: &str,
    operation: &Value,
) -> Option<Operation> {
    let operation_id = operation["operationId"].as_str()?;
    if MACHINE_OPERATIONS.contains(&operation_id) {
        return None;
    }
    let body = match operation.get("requestBody") {
        None => None,
        Some(request_body) => Some(json_body(document, request_body)?),
    };
    let shared = item["parameters"].as_array();
    let own = operation["parameters"].as_array();
    let parameters = shared
        .into_iter()
        .chain(own)
        .flatten()
        .filter_map(|raw| parameter(document, raw))
        .collect();
    let text = |key: &str| operation[key].as_str().unwrap_or_default().to_owned();
    Some(Operation {
        operation_id: operation_id.to_owned(),
        method: Method::from_bytes(method.to_uppercase().as_bytes()).ok()?,
        path: path.to_owned(),
        summary: text("summary"),
        description: text("description"),
        tag: operation["tags"][0].as_str().unwrap_or_default().to_owned(),
        parameters,
        body,
    })
}

fn json_body(document: &Value, request_body: &Value) -> Option<Value> {
    let request_body = deref(document, request_body);
    let media = request_body["content"].get("application/json")?;
    Some(media.get("schema").cloned().unwrap_or(Value::Null))
}

fn parameter(document: &Value, raw: &Value) -> Option<Parameter> {
    let raw = deref(document, raw);
    let location = match raw["in"].as_str()? {
        "path" => Location::Path,
        "query" => Location::Query,
        _ => return None,
    };
    Some(Parameter {
        name: raw["name"].as_str()?.to_owned(),
        location,
        required: location == Location::Path || raw["required"].as_bool().unwrap_or(false),
        schema: raw.get("schema").cloned().unwrap_or(Value::Null),
    })
}

fn deref<'a>(document: &'a Value, value: &'a Value) -> &'a Value {
    value
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|target| target.strip_prefix('#'))
        .and_then(|pointer| document.pointer(pointer))
        .unwrap_or(value)
}

fn scalar(name: &str, value: &Value) -> Result<String, Fault> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Bool(flag) => Ok(flag.to_string()),
        _ => Err(Fault::new(format!(
            "query parameter `{name}` must be a string, a number or a boolean"
        ))),
    }
}

fn encode_segment(name: &str, value: &str) -> Result<String, Fault> {
    if value.is_empty() || value == "." || value == ".." {
        return Err(Fault::new(format!(
            "path parameter `{name}` must not be empty, `.` or `..`"
        )));
    }
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    Ok(encoded)
}

type Loaded = Option<(Instant, Arc<Catalogue>)>;

#[derive(Clone, Default)]
pub struct CatalogueCache {
    slot: Arc<Mutex<Loaded>>,
}

impl CatalogueCache {
    pub async fn get_or_load<F, Fut>(&self, load: F) -> Result<Arc<Catalogue>, Fault>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Catalogue, Fault>>,
    {
        let mut slot = self.slot.lock().await;
        if let Some((loaded, catalogue)) = slot.as_ref()
            && loaded.elapsed() < CACHE_LIFETIME
        {
            return Ok(Arc::clone(catalogue));
        }
        let fresh = Arc::new(load().await?);
        *slot = Some((Instant::now(), Arc::clone(&fresh)));
        Ok(fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> Catalogue {
        let document = json!({
            "paths": {"/x": {"post": {
                "operationId": "chain_handler",
                "requestBody": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/L1"}
                }}}
            }}},
            "components": {"schemas": {
                "L1": {"properties": {"next": {"$ref": "#/components/schemas/L2"}}},
                "L2": {"properties": {"next": {"$ref": "#/components/schemas/L3"}}},
                "L3": {"properties": {"next": {"$ref": "#/components/schemas/L4"}}},
                "L4": {"properties": {"next": {"$ref": "#/components/schemas/L5"}}},
                "L5": {"type": "string"}
            }}
        });
        Catalogue::parse(&document)
    }

    #[test]
    fn references_deeper_than_four_levels_stay_as_references() {
        let catalogue = chain();
        let described = catalogue.describe(catalogue.find("chain_handler").unwrap());
        let level4 = &described["request_body"]["properties"]["next"]["properties"]["next"]["properties"]
            ["next"];
        assert_eq!(
            level4["properties"]["next"],
            json!({"$ref": "#/components/schemas/L5"})
        );
    }

    #[test]
    fn a_body_that_is_not_json_drops_the_operation() {
        let document = json!({"paths": {"/up": {"post": {
            "operationId": "upload_handler",
            "requestBody": {"content": {"application/octet-stream": {}}}
        }}}});
        assert!(Catalogue::parse(&document).find("upload_handler").is_err());
    }
}
