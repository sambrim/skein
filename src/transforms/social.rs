//! Username enumeration across social / developer platforms (keyless).
//!
//! Checks a curated list of sites for an account with the given handle, in
//! parallel. This is **best-effort**: platforms change, rate-limit, or require
//! JavaScript, so results can include false positives/negatives — findings are
//! leads to verify by hand, not proof.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use serde_json::json;
use tokio::task::JoinSet;

use crate::model::{Entity, EntityKind};
use crate::transforms::{Ctx, NodeSpec, Output, Transform};

/// How to decide whether a profile exists on a given site.
enum Detect {
    /// A 2xx response means the account exists (and a 404 means it doesn't).
    StatusOk,
    /// 2xx *and* the body contains this marker.
    Text(&'static str),
    /// 2xx *and* the body does NOT contain this "not found" marker.
    NotText(&'static str),
}

struct Site {
    name: &'static str,
    /// URL template; `{}` is replaced with the username.
    url: &'static str,
    detect: Detect,
}

/// Curated for reasonably reliable behaviour over plain HTTP. Sites that always
/// return 200 (JS single-page apps) or hard-block bots are deliberately omitted.
static SITES: &[Site] = &[
    Site { name: "GitHub", url: "https://github.com/{}", detect: Detect::StatusOk },
    Site { name: "GitHub Gist", url: "https://gist.github.com/{}", detect: Detect::StatusOk },
    Site { name: "GitLab", url: "https://gitlab.com/{}", detect: Detect::StatusOk },
    Site { name: "Keybase", url: "https://keybase.io/{}", detect: Detect::StatusOk },
    Site { name: "Dev.to", url: "https://dev.to/{}", detect: Detect::StatusOk },
    Site { name: "Replit", url: "https://replit.com/@{}", detect: Detect::StatusOk },
    Site { name: "Pastebin", url: "https://pastebin.com/u/{}", detect: Detect::StatusOk },
    Site { name: "Mastodon.social", url: "https://mastodon.social/@{}", detect: Detect::StatusOk },
    Site { name: "Linktree", url: "https://linktr.ee/{}", detect: Detect::StatusOk },
    Site { name: "about.me", url: "https://about.me/{}", detect: Detect::StatusOk },
    Site { name: "Vimeo", url: "https://vimeo.com/{}", detect: Detect::StatusOk },
    Site { name: "Buy Me a Coffee", url: "https://www.buymeacoffee.com/{}", detect: Detect::StatusOk },
    Site { name: "Telegram", url: "https://t.me/{}", detect: Detect::Text("tgme_page_title") },
    Site { name: "Reddit", url: "https://www.reddit.com/user/{}/about.json", detect: Detect::StatusOk },
    Site {
        name: "Hacker News",
        url: "https://news.ycombinator.com/user?id={}",
        detect: Detect::NotText("No such user"),
    },
    Site {
        name: "Steam",
        url: "https://steamcommunity.com/id/{}",
        detect: Detect::NotText("could not be found"),
    },
];

pub struct UsernameSearch;

#[async_trait]
impl Transform for UsernameSearch {
    fn id(&self) -> &'static str {
        "social_profiles"
    }
    fn name(&self) -> &'static str {
        "Social profiles"
    }
    fn description(&self) -> &'static str {
        "Check popular platforms for an account with this username (best-effort, keyless)."
    }
    fn applies_to(&self, kind: EntityKind) -> bool {
        kind == EntityKind::Username
    }

    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output> {
        let mut out = Output::default();
        let user = input.value.trim().trim_start_matches('@').to_string();
        if !valid_username(&user) {
            out.note("Not a valid username (letters, digits, dot, underscore or hyphen).");
            return Ok(out);
        }

        let mut set: JoinSet<Option<(&'static str, String)>> = JoinSet::new();
        for site in SITES {
            let client = ctx.http.clone();
            let u = user.clone();
            set.spawn(async move { check(&client, site, &u).await });
        }

        let mut hits = 0;
        while let Some(res) = set.join_next().await {
            if let Ok(Some((platform, url))) = res {
                let node = NodeSpec::new(EntityKind::SocialProfile, url.clone())
                    .label(platform)
                    .prop("platform", json!(platform))
                    .prop("username", json!(user))
                    .prop("url", json!(url));
                out.add_from_source(node, "profile");
                hits += 1;
            }
        }

        if hits == 0 {
            out.note("No profiles found on the checked platforms.");
        }
        out.note("Best-effort check — platforms change and may block automated requests; verify hits manually.");
        Ok(out)
    }
}

fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 40
        && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

async fn check(client: &Client, site: &'static Site, user: &str) -> Option<(&'static str, String)> {
    let url = site.url.replace("{}", user);
    let resp = client.get(&url).timeout(Duration::from_secs(8)).send().await.ok()?;
    let ok = resp.status().is_success();
    match &site.detect {
        Detect::StatusOk => ok.then_some((site.name, url)),
        Detect::Text(marker) => {
            if !ok {
                return None;
            }
            let body = resp.text().await.ok()?;
            body.contains(marker).then_some((site.name, url))
        }
        Detect::NotText(marker) => {
            if !ok {
                return None;
            }
            let body = resp.text().await.ok()?;
            (!body.contains(marker)).then_some((site.name, url))
        }
    }
}
