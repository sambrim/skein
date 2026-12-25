//! Reverse DNS transform: PTR records for an IP address. Useful for pivoting
//! from an IP to the hostnames that claim it.

use std::net::IpAddr;
use std::str::FromStr;

use async_trait::async_trait;

use crate::model::{Entity, EntityKind};
use crate::transforms::{clean_host, Ctx, NodeSpec, Output, Transform};

pub struct ReverseDns;

#[async_trait]
impl Transform for ReverseDns {
    fn id(&self) -> &'static str {
        "reverse_dns"
    }
    fn name(&self) -> &'static str {
        "Reverse DNS (PTR)"
    }
    fn description(&self) -> &'static str {
        "Find hostnames an IP address reverse-resolves to."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        kind == EntityKind::Ip
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let ip = match IpAddr::from_str(input.value.trim()) {
            Ok(ip) => ip,
            Err(_) => {
                out.note("Not a valid IP address.");
                return Ok(out);
            }
        };
        match ctx.resolver.reverse_lookup(ip).await {
            Ok(names) => {
                let mut any = false;
                for name in names.iter() {
                    any = true;
                    let host = clean_host(&name.to_string());
                    if !host.is_empty() {
                        out.add_from_source(NodeSpec::new(EntityKind::Domain, host), "ptr");
                    }
                }
                if !any {
                    out.note("No PTR records.");
                }
            }
            Err(_) => out.note("No PTR records."),
        }
        Ok(out)
    }
}
