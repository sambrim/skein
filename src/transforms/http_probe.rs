//! HTTP probe transform: fetch the site and capture status, server banner,
//! redirect target and page title. A light-touch way to confirm a domain hosts
//! a live website and grab a technology fingerprint.

use async_trait::async_trait;
use serde_json::json;

use crate::model::{Entity, EntityKind};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, Transform};

pub struct HttpProbe;

#[async_trait]
impl Transform for HttpProbe {
    fn id(&self) -> &'static str {
        "http_probe"
    }
    fn name(&self) -> &'static str {
        "HTTP probe"
    }
    fn description(&self) -> &'static str {
        "Fetch the site over HTTPS and capture status, server banner and page title."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Domain | EntityKind::Url)
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let target = match input.kind {
            EntityKind::Url => input.value.trim().to_string(),
            _ => format!("https://{}/", clean_host(&input.value)),
        };

        let resp = match ctx.http.get(&target).send().await {
            Ok(r) => r,
            Err(e) => {
                out.note(format!("HTTP request failed: {e}"));
                return Ok(out);
            }
        };

        let status = resp.status().as_u16();
        let final_url = resp.url().to_string();
        let header = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|h| h.to_str().ok())
                .map(|s| s.to_string())
        };
        let server = header("server");
        let powered = header("x-powered-by");
        let body = resp.text().await.unwrap_or_default();
        let title = extract_title(&body);

        let mut node = NodeSpec::new(EntityKind::Url, final_url.clone())
            .label(title.clone().unwrap_or_else(|| final_url.clone()))
            .prop("status", json!(status));
        if let Some(s) = &server {
            node = node.prop("server", json!(s));
        }
        if let Some(p) = &powered {
            node = node.prop("x_powered_by", json!(p));
        }
        if let Some(t) = &title {
            node = node.prop("title", json!(t));
        }
        out.add_from_source(node, "website");

        out.set_source_prop("http_status", json!(status));
        if let Some(s) = server {
            out.set_source_prop("http_server", json!(s));
        }
        Ok(out)
    }
}

fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let gt = lower[start..].find('>')? + start + 1;
    let end = lower[gt..].find("</title>")? + gt;
    let title = html.get(gt..end)?.trim();
    if title.is_empty() {
        None
    } else {
        Some(title.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect())
    }
}
