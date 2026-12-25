//! People-oriented transforms (keyless).
//! - `DeriveUsernames`: turn a legal name or email into likely handle candidates.

use std::collections::HashSet;

use async_trait::async_trait;

use crate::model::{Entity, EntityKind};
use crate::transforms::{Ctx, NodeSpec, Output, Transform};

// ---------------------------------------------------------------------------
// Derive usernames from a name / email
// ---------------------------------------------------------------------------

pub struct DeriveUsernames;

#[async_trait]
impl Transform for DeriveUsernames {
    fn id(&self) -> &'static str {
        "derive_usernames"
    }
    fn name(&self) -> &'static str {
        "Derive usernames"
    }
    fn description(&self) -> &'static str {
        "Generate likely username/handle candidates from a name or email, to search for."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        matches!(kind, EntityKind::Person | EntityKind::Email)
    }

    async fn run(&self, input: &Entity, _ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let candidates = match input.kind {
            EntityKind::Person => from_name(&input.value),
            EntityKind::Email => from_email(&input.value),
            _ => vec![],
        };
        if candidates.is_empty() {
            out.note("Could not derive any usernames.");
            return Ok(out);
        }
        for c in candidates {
            out.add_from_source(NodeSpec::new(EntityKind::Username, c), "possible_username");
        }
        out.note("These are guesses — run \"Social profiles\" on the promising ones to verify.");
        Ok(out)
    }
}

/// Keep only ASCII alphanumerics, lowercased.
fn clean_token(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

fn from_name(name: &str) -> Vec<String> {
    let tokens: Vec<String> =
        name.split_whitespace().map(clean_token).filter(|t| !t.is_empty()).collect();
    let mut out = Vec::new();
    match tokens.as_slice() {
        [] => {}
        [single] => out.push(single.clone()),
        [first, .., last] => {
            let fi = &first[..1];
            let li = &last[..1];
            out.push(format!("{first}{last}"));
            out.push(format!("{first}.{last}"));
            out.push(format!("{first}_{last}"));
            out.push(format!("{first}-{last}"));
            out.push(format!("{fi}{last}"));
            out.push(format!("{first}{li}"));
            out.push(format!("{last}{first}"));
            out.push(first.clone());
            out.push(last.clone());
        }
    }
    dedup(out.into_iter().filter(|s| s.len() >= 2).collect())
}

fn from_email(email: &str) -> Vec<String> {
    let local = email.split('@').next().unwrap_or("").trim();
    if local.is_empty() {
        return vec![];
    }
    let mut out = vec![local.to_ascii_lowercase(), clean_token(local)];
    let parts: Vec<String> = local
        .split(['.', '_', '-', '+'])
        .map(clean_token)
        .filter(|t| !t.is_empty())
        .collect();
    if parts.len() >= 2 {
        out.push(format!("{}{}", parts[0], parts[parts.len() - 1]));
    }
    dedup(out.into_iter().filter(|s| s.len() >= 2).collect())
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|s| seen.insert(s.clone())).collect()
}
