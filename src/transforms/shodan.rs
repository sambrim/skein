//! Shodan transform (optional — requires `SHODAN_API_KEY`).
//!
//! For an IP: open ports, running services, hostnames, owning org/ISP, ASN and
//! known vulnerabilities. For a domain: subdomains from Shodan's DNS database.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::model::{Entity, EntityKind};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, RequiredKey, Transform};

pub struct Shodan;

#[async_trait]
impl Transform for Shodan {
    fn id(&self) -> &'static str {
        "shodan"
    }
    fn name(&self) -> &'static str {
        "Shodan"
    }
    fn description(&self) -> &'static str {
        "Host intel for an IP (ports, services, owner, ASN, vulns); subdomains for a domain."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Ip | EntityKind::Domain)
    }
    fn required_key(&self) -> Option<RequiredKey> {
        Some(RequiredKey { env: "SHODAN_API_KEY", label: "Shodan" })
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let key = match ctx.config.get("SHODAN_API_KEY") {
            Some(k) => k,
            None => {
                out.note("SHODAN_API_KEY is not set.");
                return Ok(out);
            }
        };
        match input.kind {
            EntityKind::Ip => host(ctx, &key, input.value.trim(), &mut out).await,
            EntityKind::Domain => domain(ctx, &key, &clean_host(&input.value), &mut out).await,
            _ => {}
        }
        Ok(out)
    }
}

async fn host(ctx: &Ctx, key: &str, ip: &str, out: &mut Output) {
    let url = format!("https://api.shodan.io/shodan/host/{ip}?key={key}");
    let Some(v) = fetch(ctx, &url, out).await else { return };

    if let Some(ports) = v.get("ports").and_then(|x| x.as_array()) {
        let p: Vec<i64> = ports.iter().filter_map(|x| x.as_i64()).collect();
        if !p.is_empty() {
            out.set_source_prop("shodan_ports", json!(p));
        }
    }
    if let Some(org) = v.get("org").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        out.add_from_source(NodeSpec::new(EntityKind::Organization, org), "shodan_org");
    }
    if let Some(isp) = v.get("isp").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        out.add_from_source(NodeSpec::new(EntityKind::Organization, isp), "shodan_isp");
    }
    if let Some(asn) = v.get("asn").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        out.add_from_source(NodeSpec::new(EntityKind::Asn, asn), "asn");
    }
    if let Some(hostnames) = v.get("hostnames").and_then(|x| x.as_array()) {
        for h in hostnames {
            if let Some(hs) = h.as_str() {
                let hs = clean_host(hs);
                if !hs.is_empty() {
                    out.add_from_source(NodeSpec::new(EntityKind::Domain, hs), "hostname");
                }
            }
        }
    }
    for f in ["country_name", "city", "os"] {
        if let Some(s) = v.get(f).and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            out.set_source_prop(format!("shodan_{f}"), json!(s));
        }
    }
    if let Some(vulns) = v.get("vulns").and_then(|x| x.as_array()) {
        let vs: Vec<String> = vulns.iter().filter_map(|x| x.as_str().map(String::from)).collect();
        if !vs.is_empty() {
            out.set_source_prop("shodan_vulns", json!(vs));
        }
    }
    if let Some(data) = v.get("data").and_then(|x| x.as_array()) {
        let mut services: Vec<String> = Vec::new();
        for svc in data {
            let port = svc.get("port").and_then(|x| x.as_i64());
            let product = svc.get("product").and_then(|x| x.as_str());
            if let (Some(p), Some(pr)) = (port, product) {
                if !pr.is_empty() {
                    services.push(format!("{p}/{pr}"));
                }
            }
        }
        services.sort();
        services.dedup();
        if !services.is_empty() {
            out.set_source_prop("shodan_services", json!(services));
        }
    }
}

async fn domain(ctx: &Ctx, key: &str, domain: &str, out: &mut Output) {
    let url = format!("https://api.shodan.io/dns/domain/{domain}?key={key}");
    let Some(v) = fetch(ctx, &url, out).await else { return };

    let mut count = 0;
    if let Some(subs) = v.get("subdomains").and_then(|x| x.as_array()) {
        for s in subs {
            if let Some(label) = s.as_str() {
                let full = if label.is_empty() {
                    domain.to_string()
                } else {
                    format!("{label}.{domain}")
                };
                let full = clean_host(&full);
                if full.is_empty() || full == domain {
                    continue;
                }
                out.add_from_source(NodeSpec::new(EntityKind::Domain, full), "subdomain");
                count += 1;
            }
        }
    }
    if count == 0 {
        out.note("Shodan returned no subdomains.");
    }
}

async fn fetch(ctx: &Ctx, url: &str, out: &mut Output) -> Option<Value> {
    match ctx.http.get(url).send().await {
        Ok(r) => {
            let st = r.status();
            if st == reqwest::StatusCode::UNAUTHORIZED {
                out.note("Shodan: unauthorized (check your API key / plan).");
                return None;
            }
            if st == reqwest::StatusCode::NOT_FOUND {
                out.note("Shodan: no information available for this target.");
                return None;
            }
            if !st.is_success() {
                out.note(format!("Shodan HTTP {}.", st.as_u16()));
                return None;
            }
            match r.json::<Value>().await {
                Ok(v) => Some(v),
                Err(e) => {
                    out.note(format!("Shodan response parse error: {e}"));
                    None
                }
            }
        }
        Err(e) => {
            out.note(format!("Shodan request failed: {e}"));
            None
        }
    }
}
