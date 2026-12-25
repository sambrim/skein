//! Website / page scan (keyless).
//!
//! Fetches a URL (or a domain's home page) and walks its static HTML for pivots:
//! internal pages / directories (relative and same-site links), nav section
//! anchors (`#id`s), `mailto:` and `tel:` contacts, person names, and links out
//! to other domains. Best-effort: JavaScript-rendered sites expose little in the
//! initial HTML. Only the public page is requested.

use std::collections::HashSet;

use async_trait::async_trait;

use crate::model::{Entity, EntityKind};
use crate::transforms::htmlutil::{
    dedup, extract_emails, extract_fragments, extract_hrefs, extract_mailto, extract_relative_paths, extract_tel,
    looks_like_real_name, page_title, parse_meta, same_registrable,
};
use crate::transforms::platforms::{host_of, is_asset_host};
use crate::transforms::{Ctx, NodeSpec, Output, Transform};

pub struct SiteScan;

const BROWSER_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0";
const MAX_PAGES: usize = 25;
const MAX_EXTERNAL: usize = 25;

#[async_trait]
impl Transform for SiteScan {
    fn id(&self) -> &'static str {
        "site_scan"
    }
    fn name(&self) -> &'static str {
        "Scan website"
    }
    fn description(&self) -> &'static str {
        "Fetch the page and extract directories/links, nav anchors, emails, phone numbers, names, and outbound domains."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Url | EntityKind::Domain)
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();

        // Build the URL to fetch, then fetch (for a domain, try https then http).
        let (html, url) = match fetch(ctx, input).await {
            Some(ok) => ok,
            None => {
                out.note("Could not fetch the page (host unreachable or blocking requests).");
                return Ok(out);
            }
        };
        let base = reqwest::Url::parse(&url).ok();
        let self_host = host_of(&url).unwrap_or_default();

        if let Some(t) = page_title(&html) {
            out.set_source_prop("title", serde_json::json!(t));
        }

        // --- Names (author meta) ---
        let meta = parse_meta(&html);
        if let Some(author) = meta.get("author").map(|s| s.trim().to_string()).filter(|s| looks_like_real_name(s)) {
            out.add_from_source(NodeSpec::new(EntityKind::Person, &author).label(&author), "author");
        }

        // --- Contacts: mailto: (with display names) ---
        let mut emails = Vec::new();
        for (email, text) in extract_mailto(&html) {
            emails.push(email.clone());
            if let Some(name) = text.filter(|t| looks_like_real_name(t)) {
                out.add_from_source(NodeSpec::new(EntityKind::Person, &name).label(&name), "contact");
            }
        }
        emails.extend(extract_emails(&html));
        for email in dedup(emails) {
            out.add_from_source(NodeSpec::new(EntityKind::Email, &email).label(&email), "email");
        }

        // --- Contacts: tel: ---
        for tel in dedup(extract_tel(&html)) {
            out.add_from_source(NodeSpec::new(EntityKind::Phone, &tel).label(&tel), "phone");
        }

        // --- Nav section anchors (#ids) kept as a prop ---
        let sections = extract_fragments(&html);
        if !sections.is_empty() {
            out.set_source_prop("sections", serde_json::json!(cap(&sections, 30).join(", ")));
        }

        // --- Internal pages / directories ---
        let mut internal: Vec<(String, String)> = Vec::new(); // (absolute url, path)
        for path in extract_relative_paths(&html) {
            if let Some(abs) = base.as_ref().and_then(|b| b.join(&path).ok()) {
                internal.push((abs.to_string(), abs.path().to_string()));
            }
        }
        let mut external: Vec<String> = Vec::new();
        for link in extract_hrefs(&html) {
            let Some(host) = host_of(&link) else { continue };
            if host == self_host || same_registrable(&host, &self_host) {
                if let Ok(u) = reqwest::Url::parse(&link) {
                    internal.push((link.clone(), u.path().to_string()));
                }
            } else if !is_asset_host(&host) {
                external.push(link);
            }
        }

        // Internal pages: one node per unique path, collect top-level directories.
        let mut seen_path = HashSet::new();
        let mut dirs = Vec::new();
        let mut pages = 0;
        for (abs, path) in internal {
            if path == "/" || path.is_empty() || is_asset_path(&path) {
                continue;
            }
            if !seen_path.insert(path.clone()) {
                continue;
            }
            if let Some(dir) = path.trim_matches('/').split('/').next().filter(|d| !d.is_empty()) {
                dirs.push(dir.to_string());
            }
            if pages < MAX_PAGES {
                out.add_from_source(NodeSpec::new(EntityKind::Url, &abs).label(&path).prop("url", serde_json::json!(abs)), "page");
                pages += 1;
            }
        }
        let dirs = dedup(dirs);
        if !dirs.is_empty() {
            out.set_source_prop("directories", serde_json::json!(cap(&dirs, 40).join(", ")));
        }

        // External domains: one node per host.
        let mut seen_host = HashSet::new();
        let mut ext = 0;
        for link in external {
            if ext >= MAX_EXTERNAL {
                break;
            }
            let Some(host) = host_of(&link) else { continue };
            if !seen_host.insert(host.clone()) {
                continue;
            }
            out.add_from_source(NodeSpec::new(EntityKind::Domain, &host).label(&host), "links_to");
            ext += 1;
        }

        out.note(format!(
            "Scanned {url}: {pages} internal page(s) across {} director{}, {ext} external domain(s).",
            dirs.len(),
            if dirs.len() == 1 { "y" } else { "ies" }
        ));
        Ok(out)
    }
}

/// Fetch the entity's page, returning (html, final_url). For a domain, try
/// https first then http.
async fn fetch(ctx: &Ctx, input: &Entity) -> Option<(String, String)> {
    let candidates = match input.kind {
        EntityKind::Url => vec![input.value.clone()],
        EntityKind::Domain => {
            let d = input.value.trim_end_matches('/');
            vec![format!("https://{d}/"), format!("http://{d}/")]
        }
        _ => return None,
    };
    for url in candidates {
        if !url.starts_with("http") {
            continue;
        }
        if let Ok(resp) = ctx.http.get(&url).header("User-Agent", BROWSER_UA).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await {
                    return Some((body, url));
                }
            }
        }
    }
    None
}

fn cap(v: &[String], n: usize) -> Vec<String> {
    v.iter().take(n).cloned().collect()
}

/// Links to stylesheets, scripts, images, fonts, feeds — not real pages.
fn is_asset_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    const EXT: &[&str] = &[
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
        ".woff", ".woff2", ".ttf", ".eot", ".map", ".json", ".xml", ".rss", ".atom", ".mp4",
        ".webm", ".mp3", ".zip", ".gz",
    ];
    EXT.iter().any(|e| file.ends_with(e))
}
