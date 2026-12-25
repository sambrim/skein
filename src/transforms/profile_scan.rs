//! Social-profile page scan (keyless).
//!
//! Once a `SocialProfile` is on the graph, this fetches the page and mines its
//! static HTML for pivots: emails, a real/display name, the handle, an
//! organization, links to other social platforms, and outbound websites/domains.
//!
//! It reads OpenGraph/Twitter/`name` meta tags, any `schema.org` JSON-LD blocks
//! (`name`, `sameAs`, `email`, `worksFor`), and raw `href`s. Best-effort: many
//! platforms gate their profiles behind JavaScript or a login wall, so a scan can
//! come back thin. Only public page content is requested.

use std::collections::HashSet;

use async_trait::async_trait;
use regex::Regex;
use serde_json::Value;

use crate::model::{Entity, EntityKind};
use crate::transforms::htmlutil::{
    decode_entities, dedup, extract_emails, extract_hrefs, looks_like_real_name, parse_meta, same_registrable,
};
use crate::transforms::platforms::{classify, host_of, is_asset_host, node_for_url};
use crate::transforms::{Ctx, NodeSpec, Output, Transform};

pub struct ProfileScan;

const BROWSER_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0";
const MAX_NODES: usize = 40;

#[async_trait]
impl Transform for ProfileScan {
    fn id(&self) -> &'static str {
        "profile_scan"
    }
    fn name(&self) -> &'static str {
        "Scan profile page"
    }
    fn description(&self) -> &'static str {
        "Fetch this profile and extract emails, real name, organization, linked profiles, and websites."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::SocialProfile)
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let url = input
            .props
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| input.value.clone());
        if !url.starts_with("http") {
            out.note("Profile has no fetchable URL.");
            return Ok(out);
        }
        let self_host = host_of(&url).unwrap_or_default();

        let resp = match ctx.http.get(&url).header("User-Agent", BROWSER_UA).send().await {
            Ok(r) => r,
            Err(e) => {
                out.note(format!("Request failed: {e}"));
                return Ok(out);
            }
        };
        if !resp.status().is_success() {
            out.note(format!("Profile returned HTTP {} (it may require login or block scraping).", resp.status().as_u16()));
            return Ok(out);
        }
        let html = resp.text().await.unwrap_or_default();

        let meta = parse_meta(&html);
        let ld = parse_json_ld(&html);
        let mut added = 0;

        // --- Handle (from the URL path) ---
        if let Some(handle) = handle_from_url(&url) {
            out.set_source_prop("username", serde_json::json!(handle));
            if added < MAX_NODES {
                out.add_from_source(NodeSpec::new(EntityKind::Username, &handle).label(handle.clone()), "handle");
                added += 1;
            }
        }

        // --- Display / real name ---
        // Profiles usually title as "handle (Real Name) · Platform".
        let title = meta.get("og:title").or_else(|| meta.get("twitter:title")).cloned();
        let (display, parens) = title.as_deref().map(names_from_title).unwrap_or_default();
        let ld_person = ld.names.iter().find(|(ty, _)| ty == "person").map(|(_, n)| n.clone());

        let display_name = ld_person
            .clone()
            .filter(|n| !n.is_empty())
            .or_else(|| (!display.is_empty()).then(|| display.clone()));
        if let Some(dn) = &display_name {
            out.set_source_prop("display_name", serde_json::json!(dn));
        }
        let real_name = ld_person.or(parens).or_else(|| display_name.clone()).filter(|n| looks_like_real_name(n));
        if let Some(name) = real_name {
            if added < MAX_NODES {
                out.add_from_source(NodeSpec::new(EntityKind::Person, &name).label(name.clone()), "real_name");
                added += 1;
            }
        }

        // --- Bio / description (kept as a prop only) ---
        if let Some(desc) = meta.get("og:description").or_else(|| meta.get("description")) {
            let d = desc.trim();
            if !d.is_empty() {
                out.set_source_prop("bio", serde_json::json!(truncate(d, 280)));
            }
        }

        // --- Organization ---
        for org in dedup(ld.orgs.clone()) {
            if added >= MAX_NODES {
                break;
            }
            if !org.trim().is_empty() {
                out.add_from_source(NodeSpec::new(EntityKind::Organization, org.trim()).label(org.trim()), "organization");
                added += 1;
            }
        }

        // --- Emails (JSON-LD + whole-page regex) ---
        let mut emails: Vec<String> = ld.emails.clone();
        emails.extend(extract_emails(&html));
        for email in dedup(emails) {
            if added >= MAX_NODES {
                break;
            }
            out.add_from_source(NodeSpec::new(EntityKind::Email, &email).label(email.clone()), "email");
            added += 1;
        }

        // --- Links: JSON-LD sameAs + page hrefs ---
        let mut links: Vec<String> = ld.same_as.clone();
        links.extend(ld.url.clone());
        links.extend(extract_hrefs(&html));
        let mut seen = HashSet::new();
        let mut linked_profiles = 0;
        let mut websites = 0;
        for link in links {
            if added >= MAX_NODES {
                break;
            }
            let Some(host) = host_of(&link) else { continue };
            if host == self_host || same_registrable(&host, &self_host) || is_asset_host(&host) {
                continue;
            }
            if !seen.insert(host.clone()) {
                // one node per external host keeps the fan-out meaningful
                continue;
            }
            if classify(&host).is_some() {
                out.add_from_source(node_for_url(&link, None), "linked_profile");
                linked_profiles += 1;
                added += 1;
            } else {
                // a personal/other website: the domain is the pivotable node; add the
                // full URL too only when it points deeper than the root.
                out.add_from_source(NodeSpec::new(EntityKind::Domain, &host).label(host.clone()), "links_to");
                added += 1;
                if has_path(&link) && added < MAX_NODES {
                    out.add_from_source(node_for_url(&link, None), "website");
                    added += 1;
                }
                websites += 1;
            }
        }

        if added == 0 {
            out.note("Nothing extractable — the profile is likely JavaScript-rendered or login-gated.");
        } else {
            out.note(format!(
                "Scanned page: {linked_profiles} linked profile(s), {websites} website(s). Verify names/emails before trusting them."
            ));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// JSON-LD parsing (profile-specific)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LdData {
    names: Vec<(String, String)>, // (type, name)
    orgs: Vec<String>,
    emails: Vec<String>,
    same_as: Vec<String>,
    url: Vec<String>,
}

/// Parse every `application/ld+json` block and harvest identity fields.
fn parse_json_ld(html: &str) -> LdData {
    let block = Regex::new(r#"(?is)<script[^>]*type\s*=\s*"application/ld\+json"[^>]*>(.*?)</script>"#).unwrap();
    let mut data = LdData::default();
    for c in block.captures_iter(html) {
        if let Ok(v) = serde_json::from_str::<Value>(c[1].trim()) {
            walk_ld(&v, &mut data);
        }
    }
    data
}

fn walk_ld(v: &Value, out: &mut LdData) {
    match v {
        Value::Object(map) => {
            let ty = type_of(map.get("@type")).to_ascii_lowercase();
            if let Some(name) = map.get("name").and_then(|n| n.as_str()) {
                let name = name.trim().to_string();
                if !name.is_empty() {
                    if ty.contains("organization") {
                        out.orgs.push(name.clone());
                    }
                    out.names.push((if ty.contains("person") { "person".into() } else { ty.clone() }, name));
                }
            }
            if let Some(email) = map.get("email").and_then(|e| e.as_str()) {
                out.emails.push(email.trim().trim_start_matches("mailto:").to_string());
            }
            for key in ["worksFor", "affiliation", "memberOf"] {
                if let Some(org) = map.get(key) {
                    if let Some(n) = org.get("name").and_then(|n| n.as_str()) {
                        out.orgs.push(n.trim().to_string());
                    } else if let Some(n) = org.as_str() {
                        out.orgs.push(n.trim().to_string());
                    }
                }
            }
            match map.get("sameAs") {
                Some(Value::String(s)) => out.same_as.push(s.clone()),
                Some(Value::Array(a)) => {
                    for it in a {
                        if let Some(s) = it.as_str() {
                            out.same_as.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
            if let Some(u) = map.get("url").and_then(|u| u.as_str()) {
                if u.starts_with("http") {
                    out.url.push(u.to_string());
                }
            }
            for val in map.values() {
                walk_ld(val, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|it| walk_ld(it, out)),
        _ => {}
    }
}

fn type_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn handle_from_url(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let seg = parsed.path_segments()?.filter(|s| !s.is_empty()).last()?;
    let h = seg.trim_start_matches('@');
    let ok = !h.is_empty()
        && h.len() <= 40
        && h.chars().any(|c| c.is_ascii_alphabetic())
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    // skip obvious section paths
    const SECTIONS: &[&str] = &["about", "home", "watch", "channel", "user", "profile", "posts", "feed"];
    (ok && !SECTIONS.contains(&h.to_ascii_lowercase().as_str())).then(|| h.to_string())
}

/// Split a profile title into (display handle/name, real name from parens).
fn names_from_title(title: &str) -> (String, Option<String>) {
    let title = decode_entities(title);
    let parens = title
        .find('(')
        .and_then(|i| title[i + 1..].find(')').map(|j| title[i + 1..i + 1 + j].trim().to_string()))
        .filter(|s| looks_like_real_name(s));
    let mut disp = title.clone();
    if let Some(i) = disp.find('(') {
        disp.truncate(i);
    }
    (clean_name(&disp), parens)
}

/// Whether a URL points deeper than the site root.
fn has_path(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .map(|u| !u.path().trim_matches('/').is_empty() || u.query().is_some())
        .unwrap_or(false)
}

/// Strip the platform suffix a profile `<title>` usually carries.
fn clean_name(raw: &str) -> String {
    let mut s = decode_entities(raw);
    for sep in [" · ", " | ", " – ", " — ", " - ", " (@"] {
        if let Some(i) = s.find(sep) {
            s.truncate(i);
        }
    }
    s.trim().trim_end_matches(')').trim().to_string()
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_handle_and_real_name() {
        assert_eq!(
            names_from_title("jane (Jane Doe) · GitHub"),
            ("jane".to_string(), Some("Jane Doe".to_string()))
        );
        // no real name in parens
        assert_eq!(names_from_title("coolhandle · GitHub"), ("coolhandle".to_string(), None));
    }

    #[test]
    fn harvests_sameas_and_org_from_json_ld() {
        let html = r#"<script type="application/ld+json">
          {"@type":"Person","name":"Max Krohn","email":"max@maxk.org",
           "worksFor":{"@type":"Organization","name":"Keybase"},
           "sameAs":["https://twitter.com/maxtaco","https://github.com/maxtaco"]}
        </script>"#;
        let ld = parse_json_ld(html);
        assert!(ld.names.iter().any(|(t, n)| t == "person" && n == "Max Krohn"));
        assert!(ld.orgs.contains(&"Keybase".to_string()));
        assert!(ld.emails.contains(&"max@maxk.org".to_string()));
        assert_eq!(ld.same_as.len(), 2);
    }
}
