//! Shared platform whitelist and URL helpers used by the Linktree and
//! profile-scan transforms. A discovered link is treated as a social profile
//! only if its host maps to a known platform here; everything else is a plain URL.

use crate::model::EntityKind;
use crate::transforms::NodeSpec;

/// (domain suffix, platform label). A host matches if it equals the suffix or
/// ends with `.<suffix>`.
pub static PLATFORMS: &[(&str, &str)] = &[
    ("linkedin.com", "LinkedIn"),
    ("github.com", "GitHub"),
    ("gitlab.com", "GitLab"),
    ("twitter.com", "X (Twitter)"),
    ("x.com", "X (Twitter)"),
    ("facebook.com", "Facebook"),
    ("instagram.com", "Instagram"),
    ("youtube.com", "YouTube"),
    ("youtu.be", "YouTube"),
    ("tiktok.com", "TikTok"),
    ("reddit.com", "Reddit"),
    ("t.me", "Telegram"),
    ("telegram.me", "Telegram"),
    ("keybase.io", "Keybase"),
    ("mastodon.social", "Mastodon"),
    ("threads.net", "Threads"),
    ("bsky.app", "Bluesky"),
    ("twitch.tv", "Twitch"),
    ("pinterest.com", "Pinterest"),
    ("soundcloud.com", "SoundCloud"),
    ("spotify.com", "Spotify"),
    ("vimeo.com", "Vimeo"),
    ("dev.to", "Dev.to"),
    ("stackoverflow.com", "Stack Overflow"),
    ("patreon.com", "Patreon"),
    ("substack.com", "Substack"),
    ("discord.gg", "Discord"),
    ("discord.com", "Discord"),
    ("snapchat.com", "Snapchat"),
    ("onlyfans.com", "OnlyFans"),
    ("cash.app", "Cash App"),
    ("venmo.com", "Venmo"),
    ("paypal.me", "PayPal"),
    ("crunchbase.com", "Crunchbase"),
    ("angel.co", "AngelList"),
    ("about.me", "about.me"),
    ("linktr.ee", "Linktree"),
];

/// Map a host to a known platform label, if whitelisted.
pub fn classify(host: &str) -> Option<&'static str> {
    let h = host.trim_start_matches("www.").to_ascii_lowercase();
    for (dom, label) in PLATFORMS {
        if h == *dom || h.ends_with(&format!(".{dom}")) {
            return Some(label);
        }
    }
    None
}

/// Lowercased host of a URL, if parseable.
pub fn host_of(url: &str) -> Option<String> {
    reqwest::Url::parse(url).ok()?.host_str().map(|h| h.to_ascii_lowercase())
}

/// Hosts that are analytics/assets/CDNs/boilerplate rather than real destinations.
pub fn is_asset_host(h: &str) -> bool {
    const BAD: &[&str] = &[
        "google-analytics.com",
        "googletagmanager.com",
        "gstatic.com",
        "googleapis.com",
        "cookiebot.com",
        "sentry.io",
        "cloudflareinsights.com",
        "doubleclick.net",
        "facebook.net",
        "segment.com",
        "amplitude.com",
        "schema.org",
        "w3.org",
        "gravatar.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "fontawesome.com",
        // Platform chrome, CDNs and asset hosts that clutter a profile scan.
        "githubassets.com",
        "githubusercontent.com",
        "githubstatus.com",
        "githubuniverse.com",
        "github.community",
        "github.blog",
        "amazonaws.com",
        "cloudfront.net",
        "fastly.net",
        "akamaihd.net",
        "twimg.com",
        "t.co",
        "licdn.com",
        "fbcdn.net",
        "cdninstagram.com",
        "ytimg.com",
        "ggpht.com",
        "redditstatic.com",
        "redd.it",
        "pinimg.com",
    ];
    h.contains("linktree") || BAD.iter().any(|b| h == *b || h.ends_with(&format!(".{b}")))
}

/// Build a graph node for a discovered URL: a `SocialProfile` when the host maps
/// to a known platform, otherwise a plain `Url`. `title` is an optional label.
pub fn node_for_url(url: &str, title: Option<&str>) -> NodeSpec {
    let host = host_of(url).unwrap_or_default();
    let t = title.map(str::trim).filter(|s| !s.is_empty());
    match classify(&host) {
        Some(platform) => {
            let label = match t {
                Some(tt) => format!("{platform}: {tt}"),
                None => platform.to_string(),
            };
            NodeSpec::new(EntityKind::SocialProfile, url)
                .label(label)
                .prop("platform", serde_json::json!(platform))
                .prop("url", serde_json::json!(url))
        }
        None => {
            let label = match t {
                Some(tt) => tt.to_string(),
                None if !host.is_empty() => host.clone(),
                None => url.to_string(),
            };
            NodeSpec::new(EntityKind::Url, url).label(label).prop("url", serde_json::json!(url))
        }
    }
}

