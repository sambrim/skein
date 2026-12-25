//! DNS transform: resolve the common record types for a domain and turn each
//! into graph entities (IPs, mail hosts, nameservers, SOA contact email) and
//! relationships.

use async_trait::async_trait;
use serde_json::json;

use crate::model::{Entity, EntityKind, Props};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, Transform};

pub struct DnsRecords;

#[async_trait]
impl Transform for DnsRecords {
    fn id(&self) -> &'static str {
        "dns_records"
    }
    fn name(&self) -> &'static str {
        "DNS records"
    }
    fn description(&self) -> &'static str {
        "Resolve A/AAAA, MX, NS, TXT (incl. SPF) and SOA records for a domain."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        kind == EntityKind::Domain
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let host = clean_host(&input.value);
        let mut out = Output::default();
        let r = &ctx.resolver;

        // A / AAAA (follows CNAME chains to final addresses).
        match r.lookup_ip(host.as_str()).await {
            Ok(ips) => {
                let mut any = false;
                for ip in ips.iter() {
                    any = true;
                    out.add_from_source(NodeSpec::new(EntityKind::Ip, ip.to_string()), "resolves_to");
                }
                if !any {
                    out.note("No A/AAAA addresses found.");
                }
            }
            Err(_) => out.note("No A/AAAA addresses found."),
        }

        // MX (mail servers).
        if let Ok(mx) = r.mx_lookup(host.as_str()).await {
            for rec in mx.iter() {
                let exch = clean_host(&rec.exchange().to_string());
                if exch.is_empty() {
                    continue;
                }
                let mut p = Props::new();
                p.insert("preference".into(), json!(rec.preference()));
                out.add_from_source_props(NodeSpec::new(EntityKind::Domain, exch), "mx", p);
            }
        }

        // NS (nameservers).
        if let Ok(ns) = r.ns_lookup(host.as_str()).await {
            for rec in ns.iter() {
                let name = clean_host(&rec.to_string());
                if name.is_empty() {
                    continue;
                }
                out.add_from_source(NodeSpec::new(EntityKind::Domain, name), "ns");
            }
        }

        // TXT (annotate source; mine SPF for related domains / IPs).
        if let Ok(txt) = r.txt_lookup(host.as_str()).await {
            let mut records: Vec<String> = Vec::new();
            for rec in txt.iter() {
                let data: String = rec
                    .txt_data()
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect::<Vec<_>>()
                    .join("");
                if data.to_ascii_lowercase().starts_with("v=spf1") {
                    mine_spf(&data, &mut out);
                }
                records.push(data);
            }
            if !records.is_empty() {
                out.set_source_prop("txt", json!(records));
            }
        }

        // SOA (primary NS + admin contact email).
        if let Ok(soa) = r.soa_lookup(host.as_str()).await {
            if let Some(rec) = soa.iter().next() {
                let mname = clean_host(&rec.mname().to_string());
                if !mname.is_empty() {
                    out.set_source_prop("soa_primary_ns", json!(mname));
                }
                if let Some(email) = soa_rname_to_email(&rec.rname().to_string()) {
                    out.add_from_source(NodeSpec::new(EntityKind::Email, email), "soa_contact");
                }
            }
        }

        Ok(out)
    }
}

/// Extract `include:`, `ip4:` and `ip6:` mechanisms from an SPF record.
fn mine_spf(spf: &str, out: &mut Output) {
    for token in spf.split_whitespace() {
        let token = token.trim_start_matches(['+', '-', '~', '?']);
        if let Some(d) = token.strip_prefix("include:").or_else(|| token.strip_prefix("redirect=")) {
            let d = clean_host(d);
            if !d.is_empty() {
                out.add_from_source(NodeSpec::new(EntityKind::Domain, d), "spf_include");
            }
        } else if let Some(ip) = token.strip_prefix("ip4:").or_else(|| token.strip_prefix("ip6:")) {
            // May be a single IP or a CIDR.
            if ip.contains('/') {
                out.add_from_source(NodeSpec::new(EntityKind::Netblock, ip.to_string()), "spf_range");
            } else {
                out.add_from_source(NodeSpec::new(EntityKind::Ip, ip.to_string()), "spf_ip");
            }
        }
    }
}

/// Convert an SOA RNAME (`hostmaster.example.com.`) into an email
/// (`hostmaster@example.com`), honoring the RFC escaping of dots in the local part.
fn soa_rname_to_email(rname: &str) -> Option<String> {
    let r = rname.trim().trim_end_matches('.');
    if r.is_empty() {
        return None;
    }
    // Protect escaped dots, split on the first real dot, then restore.
    let protected = r.replace("\\.", "\u{0}");
    let idx = protected.find('.')?;
    let (local, rest) = protected.split_at(idx);
    let domain = &rest[1..];
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    let local = local.replace('\u{0}', ".");
    let domain = domain.replace('\u{0}', ".");
    Some(format!("{}@{}", local, domain))
}
