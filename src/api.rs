//! HTTP API and router. The same server also serves the static web UI.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::header::{HeaderValue, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::model::{EntityKind, Props};
use crate::store::Store;
use crate::transforms::{Ctx, Registry};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub registry: Arc<Registry>,
    pub ctx: Arc<Ctx>,
}

type ApiError = (StatusCode, String);

fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

pub fn router(state: AppState, web_dir: PathBuf) -> Router {
    Router::new()
        .route("/api/graph", get(get_graph))
        .route("/api/graph/clear", post(clear_graph))
        .route("/api/transforms", get(list_all_transforms))
        .route("/api/settings", get(get_settings).post(set_setting))
        .route("/api/entities", post(create_entity))
        .route("/api/entities/:id", delete(delete_entity))
        .route("/api/entities/:id/link", post(add_linked_entity))
        .route("/api/entities/:id/transforms", get(list_transforms))
        .route("/api/entities/:id/run/:tid", post(run_transform))
        .with_state(state)
        .fallback_service(ServeDir::new(web_dir))
        .layer(axum::middleware::map_response(ensure_utf8))
        .layer(TraceLayer::new_for_http())
}

/// Declare UTF-8 explicitly on textual responses (served HTML/CSS/JS) that
/// don't already name a charset, so non-ASCII content renders correctly
/// regardless of the client's charset guessing.
async fn ensure_utf8(mut res: Response) -> Response {
    let patched = match res.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        Some(ct) if ct.starts_with("text/") && !ct.to_ascii_lowercase().contains("charset") => {
            HeaderValue::from_str(&format!("{ct}; charset=utf-8")).ok()
        }
        _ => None,
    };
    if let Some(v) = patched {
        res.headers_mut().insert(CONTENT_TYPE, v);
    }
    res
}

async fn get_graph(State(st): State<AppState>) -> Json<Value> {
    let s = st.store.lock().unwrap();
    Json(serde_json::to_value(s.graph()).unwrap_or_else(|_| json!({})))
}

async fn clear_graph(State(st): State<AppState>) -> Result<Json<Value>, ApiError> {
    let mut s = st.store.lock().unwrap();
    s.clear();
    s.save().map_err(internal)?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_all_transforms(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "transforms": st.registry.all(&st.ctx.config) }))
}

async fn get_settings(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "keys": st.ctx.config.status() }))
}

#[derive(Deserialize)]
struct SetKeyReq {
    env: String,
    #[serde(default)]
    value: String,
}

async fn set_setting(
    State(st): State<AppState>,
    Json(req): Json<SetKeyReq>,
) -> Result<Json<Value>, ApiError> {
    st.ctx.config.set(&req.env, &req.value).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::InvalidInput {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        (code, e.to_string())
    })?;
    Ok(Json(json!({ "keys": st.ctx.config.status() })))
}

#[derive(Deserialize)]
struct NewEntityReq {
    kind: String,
    value: String,
    #[serde(default)]
    label: Option<String>,
}

async fn create_entity(
    State(st): State<AppState>,
    Json(req): Json<NewEntityReq>,
) -> Result<Json<Value>, ApiError> {
    let kind = EntityKind::parse(&req.kind)
        .ok_or((StatusCode::BAD_REQUEST, format!("unknown entity kind: {}", req.kind)))?;
    let value = req.value.trim().to_string();
    if value.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "value is required".into()));
    }

    let mut s = st.store.lock().unwrap();
    let (id, is_new) = s.upsert_entity(kind, &value, req.label.as_deref(), &Props::new(), "manual");
    s.save().map_err(internal)?;
    let entity = s.get_entity(&id).cloned();
    Ok(Json(json!({ "id": id, "is_new": is_new, "entity": entity })))
}

#[derive(Deserialize)]
struct LinkReq {
    kind: String,
    value: String,
    #[serde(default)]
    label: Option<String>,
    /// "to" (default): source → new node. "from": new node → source.
    #[serde(default)]
    direction: Option<String>,
}

/// Manually add a new entity and connect it to an existing one.
async fn add_linked_entity(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<LinkReq>,
) -> Result<Json<Value>, ApiError> {
    let kind = EntityKind::parse(&req.kind)
        .ok_or((StatusCode::BAD_REQUEST, format!("unknown entity kind: {}", req.kind)))?;
    let value = req.value.trim().to_string();
    if value.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "value is required".into()));
    }
    let label = req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("related")
        .to_string();

    let mut s = st.store.lock().unwrap();
    if s.get_entity(&id).is_none() {
        return Err((StatusCode::NOT_FOUND, "source entity not found".into()));
    }
    let (new_id, is_new) = s.upsert_entity(kind, &value, None, &Props::new(), "manual");
    if new_id == id {
        return Err((StatusCode::BAD_REQUEST, "cannot link an entity to itself".into()));
    }
    let (src, tgt) = if req.direction.as_deref() == Some("from") {
        (new_id.as_str(), id.as_str())
    } else {
        (id.as_str(), new_id.as_str())
    };
    let (_, rel_new) = s.upsert_relationship(src, tgt, &label, &Props::new(), "manual");
    s.save().map_err(internal)?;
    let graph = serde_json::to_value(s.graph()).unwrap_or_else(|_| json!({}));
    Ok(Json(json!({ "new_id": new_id, "is_new": is_new, "rel_new": rel_new, "graph": graph })))
}

async fn delete_entity(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let mut s = st.store.lock().unwrap();
    let removed = s.delete_entity(&id);
    s.save().map_err(internal)?;
    Ok(Json(json!({ "removed": removed })))
}

async fn list_transforms(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let entity = {
        let s = st.store.lock().unwrap();
        s.get_entity(&id).cloned()
    }
    .ok_or((StatusCode::NOT_FOUND, "entity not found".into()))?;
    Ok(Json(json!({ "transforms": st.registry.applicable(&entity, &st.ctx.config) })))
}

async fn run_transform(
    State(st): State<AppState>,
    Path((id, tid)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    // Clone the entity, then release the lock before doing network I/O.
    let entity = {
        let s = st.store.lock().unwrap();
        s.get_entity(&id).cloned()
    }
    .ok_or((StatusCode::NOT_FOUND, "entity not found".into()))?;

    let transform = st
        .registry
        .get(&tid)
        .ok_or((StatusCode::NOT_FOUND, format!("unknown transform: {tid}")))?;
    if !transform.matches(&entity) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("transform '{tid}' does not apply to this {}", entity.kind.as_str()),
        ));
    }
    if let Some(rk) = transform.required_key() {
        if !st.ctx.config.has(rk.env) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("{} requires the {} environment variable to be set.", transform.name(), rk.env),
            ));
        }
    }

    let output = transform
        .run(&entity, st.ctx.as_ref())
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("transform error: {e}")))?;

    let (summary, graph) = {
        let mut s = st.store.lock().unwrap();
        let summary = s.apply(&id, &tid, output);
        s.save().map_err(internal)?;
        let graph = serde_json::to_value(s.graph()).unwrap_or_else(|_| json!({}));
        (summary, graph)
    };

    Ok(Json(json!({ "summary": summary, "graph": graph })))
}
