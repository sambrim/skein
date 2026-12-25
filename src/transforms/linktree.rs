//! Deep Linktree support (keyless).
//!
//! Fetches a `linktr.ee/<handle>` profile and extracts every outbound link the
//! account has added, linking each destination into the graph. Linktree is a
//! Next.js app, so the links live in the embedded `__NEXT_DATA__` JSON; we parse
//! that (with an href-scan fallback) rather than trying to render JavaScript.

use std::collections::HashSet;

use async_trait::async_trait;
use serde_json::Value;

use crate::model::{Entity, EntityKind};
use crate::transforms::platforms::{host_of, is_asset_host, node_for_url};
use crate::transforms::{Ctx, Output, Transform};

pub struct LinktreeLinks;

const MAX_LINKS: usize = 60;

#[async_trait]
impl Transform for LinktreeLinks {
    fn id(&self) -> &'static str {
        "linktree_links"
    }
    fn name(&self) -> &'static str {
        "Linktree links"
    }
    fn description(&self) -> &'static str {
        "Fetch a linktr.ee profile and add every outbound link the account lists."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::SocialProfile | EntityKind::Url)
    }
    /// Only applies when the entity actually points at a linktr.ee profile.
    fn matches(&self, entity: &Entity) -> bool {
        self.applies_to(entity.kind) && linktree_url(entity).is_some()
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let Some(url) = linktree_url(input) else {
            out.note("Not a linktr.ee profile.");
            return Ok(out);
        };

        let resp = match ctx.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                out.note(format!("Request failed: {e}"));
                return Ok(out);
            }
        };
        if !resp.status().is_success() {
            out.note(format!("linktr.ee returned HTTP {}.", resp.status().as_u16()));
            return Ok(out);
        }
        let html = resp.text().await.unwrap_or_default();

        let mut seen = HashSet::new();
        let mut added = 0;
        for (dest, title) in extract_links(&html) {
            if added >= MAX_LINKS {
                break;
            }
            let Some(host) = host_of(&dest) else { continue };
            if host.ends_with("linktr.ee") || host.ends_with("linktree.com") || is_asset_host(&host) {
                continue;
            }
            if !seen.insert(dest.clone()) {
                continue;
            }
            out.add_from_source(node_for_url(&dest, title.as_deref()), "linktree_link");
            added += 1;
        }

        if added == 0 {
            out.note("No outbound links found on this Linktree.");
        }
        Ok(out)
    }
}

/// The linktr.ee URL for an entity, if it is one.
fn linktree_url(e: &Entity) -> Option<String> {
    let cand = match e.kind {
        EntityKind::SocialProfile => e
            .props
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| e.value.clone()),
        EntityKind::Url => e.value.clone(),
        _ => return None,
    };
    if cand.contains("linktr.ee") {
        Some(if cand.starts_with("http") { cand } else { format!("https://{cand}") })
    } else {
        None
    }
}

/// Collect (url, title) pairs from the profile HTML.
fn extract_links(html: &str) -> Vec<(String, Option<String>)> {
    if let Some(json) = next_data(html) {
        if let Ok(v) = serde_json::from_str::<Value>(json) {
            let mut acc = Vec::new();
            collect_urls(&v, &mut acc);
            if !acc.is_empty() {
                return acc;
            }
        }
    }
    // Fallback: scan raw hrefs.
    let mut acc = Vec::new();
    let mut rest = html;
    while let Some(p) = rest.find("href=\"http") {
        rest = &rest[p + 6..];
        let end = rest.find('"').unwrap_or(rest.len());
        acc.push((rest[..end].to_string(), None));
        rest = &rest[end..];
    }
    acc
}

/// Recursively collect every object carrying an http(s) `url` field (with its
/// `title`/`text` if present). Robust to Linktree's changing JSON shape.
fn collect_urls(v: &Value, acc: &mut Vec<(String, Option<String>)>) {
    match v {
        Value::Object(map) => {
            if let Some(Value::String(u)) = map.get("url") {
                if u.starts_with("http") {
                    let title = map
                        .get("title")
                        .and_then(|t| t.as_str())
                        .or_else(|| map.get("text").and_then(|t| t.as_str()))
                        .map(str::to_string);
                    acc.push((u.clone(), title));
                }
            }
            for val in map.values() {
                collect_urls(val, acc);
            }
        }
        Value::Array(a) => a.iter().for_each(|it| collect_urls(it, acc)),
        _ => {}
    }
}

/// Extract the body of the `__NEXT_DATA__` script tag. The tag carries extra
/// attributes (e.g. `crossorigin`), so match on the id and the next `>`.
fn next_data(html: &str) -> Option<&str> {
    let i = html.find(r#"id="__NEXT_DATA__""#)?;
    let open = html[i..].find('>')? + i + 1;
    let close = html[open..].find("</script>")? + open;
    Some(&html[open..close])
}

