//! crt.sh transform: enumerate subdomains from public Certificate Transparency
//! logs. No API key required. crt.sh can be slow or rate-limited, so failures
//! are reported as notes rather than hard errors.

use std::collections::HashSet;

use async_trait::async_trait;
use serde_json::Value;

use crate::model::{Entity, EntityKind};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, Transform};

pub struct CrtSh;

const MAX_SUBDOMAINS: usize = 300;

#[async_trait]
impl Transform for CrtSh {
    fn id(&self) -> &'static str {
        "crtsh_subdomains"
    }
    fn name(&self) -> &'static str {
        "Subdomains (crt.sh)"
    }
    fn description(&self) -> &'static str {
        "Enumerate subdomains from Certificate Transparency logs via crt.sh."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        kind == EntityKind::Domain
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let domain = clean_host(&input.value);
        let url = format!("https://crt.sh/?q=%25.{}&output=json", domain);

        let resp = match ctx.http.get(&url).header("Accept", "application/json").send().await {
            Ok(r) => r,
            Err(e) => {
                out.note(format!("crt.sh request failed: {e}"));
                return Ok(out);
            }
        };
        if !resp.status().is_success() {
            out.note(format!(
                "crt.sh returned HTTP {} (it is often rate-limited — try again shortly).",
                resp.status().as_u16()
            ));
            return Ok(out);
        }
        let body = match resp.text().await {
            Ok(b) => b,
            Err(e) => {
                out.note(format!("crt.sh read failed: {e}"));
                return Ok(out);
            }
        };
        let entries: Vec<Value> = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => {
                out.note("crt.sh returned no parseable data.");
                return Ok(out);
            }
        };

        let mut seen: HashSet<String> = HashSet::new();
        for e in &entries {
            if let Some(nv) = e.get("name_value").and_then(|x| x.as_str()) {
                for line in nv.split('\n') {
                    let h = clean_host(line);
                    if h.is_empty() || h == domain || !is_sub_of(&h, &domain) {
                        continue;
                    }
                    seen.insert(h);
                }
            }
        }

        if seen.is_empty() {
            out.note("No subdomains found in CT logs.");
            return Ok(out);
        }

        let mut names: Vec<String> = seen.into_iter().collect();
        names.sort();
        let total = names.len();
        for h in names.into_iter().take(MAX_SUBDOMAINS) {
            out.add_from_source(NodeSpec::new(EntityKind::Domain, h), "subdomain");
        }
        if total > MAX_SUBDOMAINS {
            out.note(format!("Found {total} subdomains; added the first {MAX_SUBDOMAINS}."));
        }
        Ok(out)
    }
}

fn is_sub_of(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}
