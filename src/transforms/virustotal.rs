//! VirusTotal transform (optional — requires `VIRUSTOTAL_API_KEY`).
//!
//! Uses the VirusTotal v3 API. For a domain: reputation, detection stats,
//! categories, resolved IPs and subdomains. For an IP: reputation, detections,
//! owning org and ASN. Note the free tier is rate-limited (4 requests/minute).

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::model::{Entity, EntityKind};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, RequiredKey, Transform};

pub struct VirusTotal;

#[async_trait]
impl Transform for VirusTotal {
    fn id(&self) -> &'static str {
        "virustotal"
    }
    fn name(&self) -> &'static str {
        "VirusTotal"
    }
    fn description(&self) -> &'static str {
        "Reputation & detections, owning org/ASN, resolved IPs and subdomains for a domain or IP."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Domain | EntityKind::Ip)
    }
    fn required_key(&self) -> Option<RequiredKey> {
        Some(RequiredKey { env: "VIRUSTOTAL_API_KEY", label: "VirusTotal" })
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let key = match ctx.config.get("VIRUSTOTAL_API_KEY") {
            Some(k) => k,
            None => {
                out.note("VIRUSTOTAL_API_KEY is not set.");
                return Ok(out);
            }
        };
        match input.kind {
            EntityKind::Domain => domain(ctx, &key, &clean_host(&input.value), &mut out).await,
            EntityKind::Ip => ip(ctx, &key, input.value.trim(), &mut out).await,
            _ => {}
        }
        Ok(out)
    }
}

async fn domain(ctx: &Ctx, key: &str, domain: &str, out: &mut Output) {
    let url = format!("https://www.virustotal.com/api/v3/domains/{domain}");
    if let Some(v) = get(ctx, key, &url, out).await {
        if let Some(attr) = v.get("data").and_then(|d| d.get("attributes")) {
            detections(attr, out);
            if let Some(cats) = attr.get("categories").and_then(|x| x.as_object()) {
                let mut list: Vec<String> =
                    cats.values().filter_map(|x| x.as_str().map(String::from)).collect();
                list.sort();
                list.dedup();
                if !list.is_empty() {
                    out.set_source_prop("vt_categories", json!(list));
                }
            }
            if let Some(recs) = attr.get("last_dns_records").and_then(|x| x.as_array()) {
                for r in recs {
                    let t = r.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    let val = r.get("value").and_then(|x| x.as_str()).unwrap_or("");
                    if !val.is_empty() && (t == "A" || t == "AAAA") {
                        out.add_from_source(NodeSpec::new(EntityKind::Ip, val), "vt_resolution");
                    }
                }
            }
        }
    }

    // Subdomains relationship (second request; may hit the rate limit).
    let surl = format!("https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40");
    if let Some(v) = get(ctx, key, &surl, out).await {
        if let Some(arr) = v.get("data").and_then(|x| x.as_array()) {
            for d in arr {
                if let Some(id) = d.get("id").and_then(|x| x.as_str()) {
                    let h = clean_host(id);
                    if !h.is_empty() && h != domain {
                        out.add_from_source(NodeSpec::new(EntityKind::Domain, h), "subdomain");
                    }
                }
            }
        }
    }
}

async fn ip(ctx: &Ctx, key: &str, ip: &str, out: &mut Output) {
    let url = format!("https://www.virustotal.com/api/v3/ip_addresses/{ip}");
    if let Some(v) = get(ctx, key, &url, out).await {
        if let Some(attr) = v.get("data").and_then(|d| d.get("attributes")) {
            detections(attr, out);
            if let Some(owner) = attr.get("as_owner").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                out.add_from_source(NodeSpec::new(EntityKind::Organization, owner), "vt_owner");
            }
            if let Some(asn) = attr.get("asn").and_then(|x| x.as_i64()) {
                out.add_from_source(NodeSpec::new(EntityKind::Asn, format!("AS{asn}")), "asn");
            }
            if let Some(c) = attr.get("country").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                out.set_source_prop("vt_country", json!(c));
            }
        }
    }
}

/// Summarize the `last_analysis_stats` detection counts and reputation.
fn detections(attr: &Value, out: &mut Output) {
    if let Some(stats) = attr.get("last_analysis_stats") {
        let n = |k: &str| stats.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
        let (mal, susp, harmless, undetected) =
            (n("malicious"), n("suspicious"), n("harmless"), n("undetected"));
        let total = mal + susp + harmless + undetected + n("timeout");
        out.set_source_prop(
            "vt_detections",
            json!(format!("{mal} malicious / {susp} suspicious of {total} engines")),
        );
        out.set_source_prop("vt_malicious", json!(mal));
    }
    if let Some(rep) = attr.get("reputation").and_then(|x| x.as_i64()) {
        out.set_source_prop("vt_reputation", json!(rep));
    }
}

async fn get(ctx: &Ctx, key: &str, url: &str, out: &mut Output) -> Option<Value> {
    match ctx.http.get(url).header("x-apikey", key).send().await {
        Ok(r) => {
            let st = r.status();
            if st == reqwest::StatusCode::UNAUTHORIZED || st == reqwest::StatusCode::FORBIDDEN {
                out.note("VirusTotal: unauthorized (check your API key).");
                return None;
            }
            if st.as_u16() == 429 {
                out.note("VirusTotal: rate limit reached (free tier is 4/min). Try again shortly.");
                return None;
            }
            if st == reqwest::StatusCode::NOT_FOUND {
                out.note("VirusTotal: target not found in dataset.");
                return None;
            }
            if !st.is_success() {
                out.note(format!("VirusTotal HTTP {}.", st.as_u16()));
                return None;
            }
            match r.json::<Value>().await {
                Ok(v) => Some(v),
                Err(e) => {
                    out.note(format!("VirusTotal response parse error: {e}"));
                    None
                }
            }
        }
        Err(e) => {
            out.note(format!("VirusTotal request failed: {e}"));
            None
        }
    }
}
