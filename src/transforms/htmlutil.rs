//! Small, dependency-light HTML scrapers shared by the page-scanning transforms
//! (profile scan, site scan). These parse static HTML with regexes — good enough
//! for meta tags, links, and contact details without pulling in a DOM library.

use std::collections::{HashMap, HashSet};

use regex::Regex;

use crate::transforms::platforms::{classify, is_asset_host};

/// Map of lowercased `property`/`name`/`itemprop` → `content` for every meta tag.
pub fn parse_meta(html: &str) -> HashMap<String, String> {
    let tag = Regex::new(r#"(?is)<meta\b[^>]*>"#).unwrap();
    let attr = Regex::new(r#"(?is)([\w:.-]+)\s*=\s*"([^"]*)""#).unwrap();
    let mut map = HashMap::new();
    for m in tag.find_iter(html) {
        let (mut key, mut content) = (None, None);
        for c in attr.captures_iter(m.as_str()) {
            let a = c[1].to_ascii_lowercase();
            let v = c[2].to_string();
            match a.as_str() {
                "property" | "name" | "itemprop" => key = Some(v.to_ascii_lowercase()),
                "content" => content = Some(decode_entities(&v)),
                _ => {}
            }
        }
        if let (Some(k), Some(v)) = (key, content) {
            map.entry(k).or_insert(v);
        }
    }
    map
}

/// The `<title>` text, if any.
pub fn page_title(html: &str) -> Option<String> {
    let re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
    re.captures(html)
        .map(|c| decode_entities(c[1].trim()))
        .filter(|s| !s.is_empty())
}

/// Plausible email addresses in the page text, filtered of asset/boilerplate and
/// fediverse handles (which look like `user@mastodon.social`).
pub fn extract_emails(html: &str) -> Vec<String> {
    let re = Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap();
    re.find_iter(html)
        .map(|m| m.as_str().to_ascii_lowercase())
        .filter(|e| {
            let host = e.split('@').nth(1).unwrap_or("");
            !is_asset_host(host)
                && classify(host).is_none()
                && !e.contains("example.")
                && !e.ends_with(".png")
                && !e.ends_with(".jpg")
                && !e.ends_with(".svg")
                && !host.contains("wixpress")
                && !host.contains("sentry")
        })
        .collect()
}

/// Absolute http(s) hrefs.
pub fn extract_hrefs(html: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)href\s*=\s*"(https?://[^"\s]+)""#).unwrap();
    re.captures_iter(html).map(|c| decode_entities(&c[1])).collect()
}

/// `mailto:` links as (email, optional display text).
pub fn extract_mailto(html: &str) -> Vec<(String, Option<String>)> {
    let re = Regex::new(r#"(?is)<a\b[^>]*href\s*=\s*"mailto:([^"?]+)[^"]*"[^>]*>(.*?)</a>"#).unwrap();
    re.captures_iter(html)
        .map(|c| {
            let email = c[1].trim().to_ascii_lowercase();
            let text = strip_tags(&c[2]);
            (email, (!text.is_empty()).then_some(text))
        })
        .collect()
}

/// `tel:` link targets.
pub fn extract_tel(html: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)href\s*=\s*"tel:([^"]+)""#).unwrap();
    re.captures_iter(html).map(|c| c[1].trim().to_string()).collect()
}

/// In-page section anchors referenced by `href="#id"` (e.g. nav links).
pub fn extract_fragments(html: &str) -> Vec<String> {
    let re = Regex::new(r##"(?i)href\s*=\s*"#([A-Za-z][\w\-]*)""##).unwrap();
    dedup(re.captures_iter(html).map(|c| c[1].to_string()).collect())
}

/// Root-relative link paths (`href="/about"`), excluding protocol-relative `//`.
pub fn extract_relative_paths(html: &str) -> Vec<String> {
    let re = Regex::new(r#"(?i)href\s*=\s*"(/[^/"][^"]*)""#).unwrap();
    dedup(re.captures_iter(html).map(|c| decode_entities(&c[1])).collect())
}

/// Remove tags from a snippet and decode entities, leaving the text.
pub fn strip_tags(s: &str) -> String {
    let re = Regex::new(r"(?s)<[^>]*>").unwrap();
    decode_entities(re.replace_all(s, "").as_ref()).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Heuristic: does this look like a person's real name (2–4 capitalised words)?
pub fn looks_like_real_name(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();
    (2..=4).contains(&words.len())
        && s.len() <= 60
        && !s.contains('@')
        && !s.contains("http")
        && words.iter().all(|w| w.chars().next().map(|c| c.is_alphabetic()).unwrap_or(false))
}

/// Do two hosts share the same registrable (last-two-label) domain?
pub fn same_registrable(a: &str, b: &str) -> bool {
    let last2 = |h: &str| h.rsplit('.').take(2).collect::<Vec<_>>().join(".");
    !a.is_empty() && !b.is_empty() && last2(a) == last2(b)
}

pub fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// Case-insensitively de-duplicate while keeping first-seen order.
pub fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|s| seen.insert(s.to_ascii_lowercase())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meta_regardless_of_attr_order() {
        let html = r#"<meta content="jane (Jane Doe) &middot; GitHub" property="og:title">
                      <meta name="description" content="Bio here">"#;
        let m = parse_meta(html);
        assert_eq!(m.get("og:title").unwrap(), "jane (Jane Doe) &middot; GitHub");
        assert_eq!(m.get("description").unwrap(), "Bio here");
    }

    #[test]
    fn emails_drop_fediverse_handles_and_assets() {
        let html = "contact me@gmail.com or @user@mastodon.social, img sprite@sentry.io, demo@example.org";
        assert_eq!(extract_emails(html), vec!["me@gmail.com"]);
    }

    #[test]
    fn hrefs_extracted_and_entity_decoded() {
        let html = r#"<a href="https://x.com/a">x</a><a href="https://y.com/p?z=1&amp;w=2">y</a>"#;
        assert_eq!(extract_hrefs(html), vec!["https://x.com/a", "https://y.com/p?z=1&w=2"]);
    }

    #[test]
    fn mailto_and_tel_and_fragments() {
        let html = r##"<a href="mailto:Info@ACME.com?subject=Hi">Email <b>us</b></a>
                      <a href="tel:+1-415-555-2671">call</a>
                      <nav><a href="#about">About</a><a href="#team">Team</a></nav>"##;
        let mails = extract_mailto(html);
        assert_eq!(mails, vec![("info@acme.com".to_string(), Some("Email us".to_string()))]);
        assert_eq!(extract_tel(html), vec!["+1-415-555-2671"]);
        assert_eq!(extract_fragments(html), vec!["about", "team"]);
    }
}
