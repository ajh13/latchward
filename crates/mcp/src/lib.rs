#![forbid(unsafe_code)]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request as Http, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use latchward_core::{Endpoint, Request};
use rmcp::{
    ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::{RequestContext, RoleServer},
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

struct Server<E>(Arc<E>);
impl<E: Endpoint> ServerHandler for Server<E> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        let tools = [
            ("issue.list", "List issue numbers", vec!["repo", "key"]),
            (
                "pull_request.create",
                "Request approval to open a PR",
                vec!["repo", "head", "base", "title", "key"],
            ),
        ]
        .into_iter()
        .map(|(name, desc, fields)| {
            let mut properties = serde_json::Map::new();
            for f in &fields {
                properties.insert(
                    (*f).to_owned(),
                    json!({"type":"string","minLength":1,"maxLength":160}),
                );
            }
            let mut schema = serde_json::Map::new();
            schema.insert("type".into(), json!("object"));
            schema.insert("additionalProperties".into(), json!(false));
            schema.insert("properties".into(), Value::Object(properties));
            schema.insert("required".into(), json!(fields));
            Tool::new(name, desc, schema)
        })
        .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }
    async fn call_tool(
        &self,
        p: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, rmcp::ErrorData> {
        let invalid = || rmcp::ErrorData::invalid_params("invalid request", None);
        let args =
            serde_json::from_value::<Arguments>(Value::Object(p.arguments.ok_or_else(invalid)?))
                .map_err(|_| invalid())?;
        let (req, key) = args.parse(&p.name).ok_or_else(invalid)?;
        let reply = self.0.call(req, key).await;
        Ok(CallToolResult::structured(json!(reply)).into())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    repo: String,
    key: String,
    head: Option<String>,
    base: Option<String>,
    title: Option<String>,
}
impl Arguments {
    fn parse(self, verb: &str) -> Option<(Request, String)> {
        let Self {
            repo,
            key,
            head,
            base,
            title,
        } = self;
        for s in [
            Some(&repo),
            Some(&key),
            head.as_ref(),
            base.as_ref(),
            title.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if s.is_empty()
                || s.len() > 160
                || s.chars().any(|c| {
                    c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                })
            {
                return None;
            }
        }
        let req = match verb {
            "issue.list" if head.is_none() && base.is_none() && title.is_none() => {
                Request::Issues { repo }
            }
            "pull_request.create" => Request::Pull {
                repo,
                head: head?,
                base: base?,
                title: title?,
            },
            _ => return None,
        };
        Some((req, key))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    arguments: Arguments,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    jsonrpc: String,
    id: u32,
    method: String,
    params: Call,
}
// Keep control messages typed too. A Value-only fallback loses duplicate keys.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Initialize {
    protocol_version: String,
    client_info: Client,
    #[serde(rename = "capabilities")]
    _capabilities: Empty,
}

#[derive(Deserialize)]
#[serde(tag = "method", deny_unknown_fields)]
enum Control {
    #[serde(rename = "tools/list")]
    List {
        jsonrpc: String,
        id: u32,
        #[serde(default, rename = "params")]
        _params: Empty,
    },
    #[serde(rename = "notifications/initialized")]
    Ready {
        jsonrpc: String,
        #[serde(default, rename = "params")]
        _params: Empty,
    },
    #[serde(rename = "initialize")]
    Init {
        jsonrpc: String,
        id: u32,
        params: Initialize,
    },
}

/// Validate before rmcp converts raw JSON to maps and loses duplicate keys.
pub fn valid_frame(bytes: &[u8]) -> bool {
    if bytes.len() > 8192 {
        return false;
    }
    // Serde accepts positional arrays for structs and null for absent Options.
    // This profile has only named objects with string values and a numeric id.
    fn named(v: &Value) -> bool {
        match v {
            Value::Object(fields) => fields.values().all(named),
            Value::String(_) | Value::Number(_) => true,
            _ => false,
        }
    }
    if !serde_json::from_slice::<Value>(bytes).is_ok_and(|v| named(&v)) {
        return false;
    }
    if let Ok(f) = serde_json::from_slice::<Frame>(bytes) {
        return f.id <= i32::MAX as u32
            && f.jsonrpc == "2.0"
            && f.method == "tools/call"
            && f.params.arguments.parse(&f.params.name).is_some();
    }
    match serde_json::from_slice::<Control>(bytes) {
        Ok(Control::List { jsonrpc, id, .. }) => jsonrpc == "2.0" && id <= i32::MAX as u32,
        Ok(Control::Ready { jsonrpc, .. }) => jsonrpc == "2.0",
        Ok(Control::Init {
            jsonrpc,
            id,
            params,
        }) => {
            jsonrpc == "2.0"
                && id <= i32::MAX as u32
                && !params.protocol_version.is_empty()
                && !params.client_info.name.is_empty()
                && !params.client_info.version.is_empty()
        }
        Err(_) => false,
    }
}
async fn guard<E: Endpoint>(e: Arc<E>, req: Http<Body>, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 8192).await;
    let valid = parts.method == "POST" && bytes.as_ref().is_ok_and(|b| valid_frame(b));
    if !e.admit_frame(valid).await || !valid {
        return if parts.method == "GET" {
            StatusCode::METHOD_NOT_ALLOWED
        } else {
            StatusCode::FORBIDDEN
        }
        .into_response();
    }
    match bytes {
        Ok(b) => next.run(Http::from_parts(parts, Body::from(b))).await,
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}
pub fn router<E: Endpoint>(endpoint: Arc<E>) -> Router {
    let e = endpoint.clone();
    let service = StreamableHttpService::new(
        move || Ok(Server(e.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(["gateway.test"])
            .with_allowed_origins(["https://gateway.test"]),
    );
    Router::new()
        .route_service("/mcp", service)
        .layer(middleware::from_fn(move |req, next| {
            guard(endpoint.clone(), req, next)
        }))
}
