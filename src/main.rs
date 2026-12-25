//! Skein — an open-source OSINT link-analysis platform.
//!
//! Start one piece of information (a domain, IP, email, ...), run transforms to
//! pull related data from public sources, and watch the relationship graph grow.

mod api;
mod config;
mod model;
mod store;
mod transforms;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use tracing_subscriber::EnvFilter;

use crate::api::AppState;
use crate::config::Config;
use crate::store::Store;
use crate::transforms::{Ctx, Registry};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("skein=info,tower_http=warn")),
        )
        .init();

    let port: u16 = std::env::var("SKEIN_PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(8088);
    let data_path = std::env::var("SKEIN_DATA").unwrap_or_else(|_| "data/graph.json".to_string());
    let settings_path =
        std::env::var("SKEIN_SETTINGS").unwrap_or_else(|_| "data/settings.json".to_string());
    let web_dir: PathBuf = std::env::var("SKEIN_WEB_DIR")
        .unwrap_or_else(|_| format!("{}/web", env!("CARGO_MANIFEST_DIR")))
        .into();

    let http = reqwest::Client::builder()
        .user_agent("skein-osint/0.1")
        .timeout(Duration::from_secs(25))
        .build()?;

    // Prefer the system resolver; fall back to Cloudflare DNS if unavailable.
    let resolver = match TokioAsyncResolver::tokio_from_system_conf() {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("system DNS config unavailable ({e}); using Cloudflare DNS");
            TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default())
        }
    };

    let config = Arc::new(Config::load(&settings_path));
    let ctx = Arc::new(Ctx { http, resolver: Arc::new(resolver), config: config.clone() });
    let registry = Arc::new(Registry::default_set());
    let store = Arc::new(Mutex::new(Store::load(&data_path)?));

    let state = AppState { store, registry, ctx };
    let app = api::router(state, web_dir);

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("\n  Skein OSINT  →  http://{addr}");
    println!("  graph data   →  {data_path}");
    let keys = config.configured();
    if keys.is_empty() {
        println!("  key sources  →  none (add Shodan / VirusTotal keys in the app's ⚙ Settings)\n");
    } else {
        println!("  key sources  →  {}\n", keys.join(", "));
    }
    axum::serve(listener, app).await?;
    Ok(())
}
