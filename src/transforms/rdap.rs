//! RDAP transform: structured registration data (the modern, machine-readable
//! successor to WHOIS). Works for both domains and IP addresses via the public
//! `rdap.org` bootstrap, which redirects to the authoritative registry.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::model::{Entity, EntityKind, Props};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, Transform};

pub struct Rdap;

#[async_trait]
impl Transform for Rdap {
    fn id(&self) -> &'static str {
        "rdap"
    }
    fn name(&self) -> &'static str {
        "RDAP / WHOIS"
    }
    fn description(&self) -> &'static str {
        "Registration data: registrar, key dates, nameservers, and the owning org (for IPs, the hosting provider / netblock)."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Domain | EntityKind::Ip)
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let url = match input.kind {
            EntityKind::Domain => format!("https://rdap.org/domain/{}", clean_host(&input.value)),
            EntityKind::Ip => format!("https://rdap.org/ip/{}", input.value.trim()),
            _ => return Ok(out),
        };

        let resp = match ctx.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                out.note(format!("RDAP request failed: {e}"));
                return Ok(out);
            }
        };
        if !resp.status().is_success() {
            out.note(format!("RDAP returned HTTP {}", resp.status().as_u16()));
            return Ok(out);
        }
        let v: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                out.note(format!("RDAP response was not valid JSON: {e}"));
                return Ok(out);
            }
        };

        match input.kind {
            EntityKind::Domain => parse_domain(&v, &mut out),
            EntityKind::Ip => parse_ip(&v, &mut out),
            _ => {}
        }
        Ok(out)
    }
}

fn parse_domain(v: &Value, out: &mut Output) {
    if let Some(events) = v.get("events").and_then(|x| x.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|x| x.as_str()).unwrap_or("");
            let date = ev.get("eventDate").and_then(|x| x.as_str()).unwrap_or("");
            if !action.is_empty() && !date.is_empty() {
                out.set_source_prop(format!("rdap_{}", action.replace(' ', "_")), json!(date));
            }
        }
    }
    if let Some(status) = v.get("status") {
        out.set_source_prop("rdap_status", status.clone());
    }
    if let Some(ns) = v.get("nameservers").and_then(|x| x.as_array()) {
        for n in ns {
            if let Some(name) = n.get("ldhName").and_then(|x| x.as_str()) {
                let name = clean_host(name);
                if !name.is_empty() {
                    out.add_from_source(NodeSpec::new(EntityKind::Domain, name), "ns");
                }
            }
        }
    }
    if let Some(entities) = v.get("entities").and_then(|x| x.as_array()) {
        for ent in entities {
            handle_entity(ent, out);
        }
    }
}

fn parse_ip(v: &Value, out: &mut Output) {
    if let Some(country) = v.get("country").and_then(|x| x.as_str()) {
        out.set_source_prop("country", json!(country));
    }
    if let Some(name) = v.get("name").and_then(|x| x.as_str()) {
        out.set_source_prop("network_name", json!(name));
    }
    let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if let Some(cidr) = ip_cidr(v) {
        let mut node = NodeSpec::new(EntityKind::Netblock, cidr);
        if !name.is_empty() {
            node = node.label(name.clone()).prop("name", json!(name));
        }
        out.add_from_source(node, "in_netblock");
    }
    if let Some(entities) = v.get("entities").and_then(|x| x.as_array()) {
        for ent in entities {
            handle_entity(ent, out);
        }
    }
}

/// Turn an RDAP entity (registrar / registrant / abuse contact / net owner)
/// into an Organization and/or Email node linked to the source.
fn handle_entity(ent: &Value, out: &mut Output) {
    let roles: Vec<String> = ent
        .get("roles")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|r| r.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let (fname, org, email) = vcard_extract(ent.get("vcardArray"));

    if let Some(name) = org.or(fname) {
        if !name.is_empty() {
            let edge = if roles.iter().any(|r| r == "registrar") {
                "registrar"
            } else if roles.iter().any(|r| r == "registrant") {
                "registrant"
            } else if roles.iter().any(|r| r == "administrative") {
                "admin_contact"
            } else if roles.iter().any(|r| r == "technical") {
                "tech_contact"
            } else if roles.iter().any(|r| r == "abuse") {
                "abuse_contact"
            } else {
                "related_org"
            };
            out.add_from_source_props(
                NodeSpec::new(EntityKind::Organization, name).prop("roles", json!(roles)),
                edge,
                Props::new(),
            );
        }
    }

    if let Some(em) = email {
        if !em.is_empty() {
            let edge = if roles.iter().any(|r| r == "abuse") {
                "abuse_email"
            } else if roles.iter().any(|r| r == "registrant") {
                "registrant_email"
            } else {
                "contact_email"
            };
            out.add_from_source(NodeSpec::new(EntityKind::Email, em), edge);
        }
    }

    // Registrars often nest an abuse contact as a sub-entity.
    if let Some(nested) = ent.get("entities").and_then(|x| x.as_array()) {
        for n in nested {
            handle_entity(n, out);
        }
    }
}

/// Extract (fn, org, email) from a jCard `vcardArray`.
fn vcard_extract(vcard: Option<&Value>) -> (Option<String>, Option<String>, Option<String>) {
    let (mut fname, mut org, mut email) = (None, None, None);
    if let Some(props) = vcard.and_then(|x| x.as_array()).and_then(|a| a.get(1)).and_then(|x| x.as_array()) {
        for p in props {
            let Some(pa) = p.as_array() else { continue };
            let key = pa.first().and_then(|x| x.as_str()).unwrap_or("");
            let val = pa.get(3);
            let sval = val.and_then(|x| x.as_str()).map(|s| s.to_string()).or_else(|| {
                val.and_then(|x| x.as_array()).map(|a| {
                    a.iter().filter_map(|y| y.as_str()).collect::<Vec<_>>().join(" ").trim().to_string()
                })
            });
            match key {
                "fn" => fname = sval,
                "org" => org = sval,
                "email" => email = sval,
                _ => {}
            }
        }
    }
    (fname, org, email)
}

/// Derive a CIDR (or address range) string for an IP RDAP network object.
fn ip_cidr(v: &Value) -> Option<String> {
    if let Some(cidrs) = v.get("cidr0_cidrs").and_then(|x| x.as_array()) {
        if let Some(first) = cidrs.first() {
            let prefix = first
                .get("v4prefix")
                .or_else(|| first.get("v6prefix"))
                .and_then(|x| x.as_str());
            let length = first.get("length").and_then(|x| x.as_u64());
            if let (Some(p), Some(l)) = (prefix, length) {
                return Some(format!("{}/{}", p, l));
            }
        }
    }
    let start = v.get("startAddress").and_then(|x| x.as_str());
    let end = v.get("endAddress").and_then(|x| x.as_str());
    match (start, end) {
        (Some(s), Some(e)) => Some(format!("{} - {}", s, e)),
        _ => None,
    }
}
