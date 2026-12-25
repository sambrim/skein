# Skein

> **Skein** *(n.)* — a loosely coiled length of yarn; a tangle to be unravelled.

An open-source **OSINT link-analysis platform**. Start with a single piece of
public information — a domain, an IP, an email — run *transforms* to pull related
data from public sources, and watch the relationships between people,
organizations, domains, and infrastructure assemble into an interactive graph.

Skein doesn't just list facts. It connects them: every lookup feeds the same
graph, and findings that share a node (a reused IP, a common nameserver, the same
registrant org) line up visually so the connections become obvious.

> ⚠️ **Working name.** "Skein" is a placeholder — rename freely (see
> [Renaming](#renaming-the-project)).

> 🤖 **Built with AI.** Skein was developed with the help of AI coding assistance
> (Anthropic's Claude). Review the code before relying on it for anything important.

---

## Features

- **Visual link analysis** — an interactive relationship graph you pan, zoom,
  drag, and expand node by node.
- **Automated transforms** — one click pulls DNS records, registration data,
  subdomains, reverse DNS, and HTTP fingerprints into the graph.
- **People & socials** — search a username/alias across many platforms, turn a
  legal name or email into likely handles, expand a Linktree into every link it
  lists, and scan a discovered profile for emails, real names, orgs, and links to
  other profiles.
- **Phone numbers** — resolve a number against the public numbering plan (country,
  calling code, line type, canonical formats).
- **Build the graph by hand** — from any node, add a connected entity with your own
  relationship label (e.g. attach a phone number to a person).
- **Automatic entity de-duplication** — the same IP or org discovered via
  different paths becomes one node, so shared infrastructure is revealed, not
  duplicated.
- **Pivot freely** — expand any entity, in any direction, as deep as you like.
- **Portable investigations** — the whole graph is one human-readable JSON file,
  which doubles as the import/export format.
- **Free by default, extensible** — the core transforms need no API keys; optional
  sources (Shodan, VirusTotal) switch on when you add a key in the in-app
  **⚙ Settings** panel (no restart needed).
- **Local-first & self-contained** — a single Rust binary serves the UI; nothing
  is sent anywhere except the OSINT sources you query.

## Quick start

Requires a [Rust toolchain](https://rustup.rs) (1.75+).

```bash
cargo run
```

Then open <http://127.0.0.1:8088>.

For an optimized build, compile in release mode and run the binary directly:

```bash
cargo build --release
./target/release/skein
```

1. Pick an entity type (e.g. **Domain**), type a value (e.g. `example.com`), and
   click **Add entity**.
2. Click the node, then run a transform — or **right-click a node to run all of
   them at once**.
3. Keep expanding. Click any node to inspect its properties and connections.
4. To record something by hand, select a node and use **Add connected node** in the
   detail panel — pick a type, enter a value, and give the link a label.

### Configuration (environment variables)

| Variable         | Default            | Purpose                                  |
| ---------------- | ------------------ | ---------------------------------------- |
| `SKEIN_PORT`     | `8088`             | Port to listen on                        |
| `SKEIN_DATA`     | `data/graph.json`  | Where the investigation graph is stored  |
| `SKEIN_SETTINGS` | `data/settings.json` | Where saved API keys are stored        |
| `SKEIN_WEB_DIR`  | `<crate>/web`      | Location of the web UI assets            |
| `RUST_LOG`       | `skein=info`       | Log verbosity                            |
| `SHODAN_API_KEY` | *(unset)*          | Enables the Shodan source (optional)     |
| `VIRUSTOTAL_API_KEY` | *(unset)*      | Enables the VirusTotal source (optional) |

## How it works

Skein models an investigation as a **property graph**:

- **Entities** (nodes) are typed things with a canonical value: `Domain`, `Ip`,
  `Netblock`, `Asn`, `Organization`, `Person`, `Email`, `Url`, `Certificate`,
  `Username`, `SocialProfile`, `Phone`.
- **Relationships** (edges) are directed, typed links between them:
  `resolves_to`, `mx`, `ns`, `subdomain`, `in_netblock`, `registrant`,
  `soa_contact`, `possible_username`, `profile`, `linktree_link`,
  `linked_profile`, `real_name`, `organization`, `website`, `page`, `author`,
  `phone`, plus any label you give a manually added link — and so on.
- **Transforms** are automated operations that take one entity and discover
  related entities + relationships from a data source. They describe their
  output declaratively; the store resolves, de-duplicates, and wires everything
  into the existing graph.

### Shipped transforms (all keyless)

| Transform          | Runs on        | Discovers |
| ------------------ | -------------- | --------- |
| **DNS records**    | Domain         | A/AAAA → IPs, MX → mail hosts, NS → nameservers, TXT/SPF → related domains & IPs, SOA → admin-contact email |
| **RDAP / WHOIS**   | Domain, IP     | Registrar, registration/expiry dates, nameservers, registrant/abuse orgs & emails; for IPs: the netblock + owning hosting provider |
| **Reverse DNS**    | IP             | PTR hostnames claiming the address |
| **Subdomains (crt.sh)** | Domain    | Subdomains from Certificate Transparency logs |
| **HTTP probe**     | Domain, URL    | Live site: status, server banner, page title |
| **Scan website**   | Domain, URL    | Walks the page: internal pages/directories, nav anchors, `mailto:`/`tel:` contacts, names, and outbound domains |

### People & socials (keyless)

| Transform | Runs on | Discovers |
| --------- | ------- | --------- |
| **Derive usernames** | Person, Email | Likely handle candidates from a legal name or email (e.g. `jane.doe`, `jdoe`, `janedoe`) |
| **Social profiles**  | Username | Accounts with that handle across ~16 platforms (GitHub, GitLab, Keybase, Reddit, Telegram, Mastodon, …) |
| **Linktree links** | a `linktr.ee` profile | Fetches the profile and adds every outbound link the account lists, classifying each (socials become profiles, the rest become URLs) |
| **Scan profile page** | Social profile | Fetches the profile page and mines it for emails, a real/display name, the handle, an organization, links to other platforms, and websites/domains |
| **Phone number lookup** | Phone | Resolves the number in the public numbering plan: validity, country, calling code, line type, and canonical formats |

A typical people workflow: seed a **Person** → *Derive usernames* → pick a promising
**Username** → *Social profiles* to find accounts → *Scan profile page* on a hit to
pull its real name, emails, and links to other profiles → open a **Linktree**
profile and run *Linktree links* to fan out its destinations → click **Open ↗** on
any URL or profile to view it. Add anything you learn elsewhere by hand with **Add
connected node** (e.g. a **Phone** linked to the person).

> **Phone lookup** describes the *number* (from the public numbering plan), not its
> owner. Reverse name/address lookup needs a paid data-broker API and is
> intentionally not included.
>
> **Username checks and profile scans are best-effort.** Platforms change,
> rate-limit, require JavaScript, or hide profiles behind a login, so a scan can
> come back thin and results can include false positives and misses — treat hits,
> names, and emails as leads to verify by hand, not proof. Skein only requests
> public profile pages.

### Optional sources (API key required)

These stay **off until you set the matching environment variable** — in the UI
they show up locked, labelled with the key they need. This is the plugin pattern:
the keyless core works out of the box, and premium sources light up when configured.

| Source | Env var | Runs on | Discovers |
| ------ | ------- | ------- | --------- |
| **Shodan**     | `SHODAN_API_KEY`     | IP, Domain | IP: open ports, services, owner/ISP, ASN, known vulns · Domain: subdomains |
| **VirusTotal** | `VIRUSTOTAL_API_KEY` | Domain, IP | Reputation & detection counts, categories, owning org/ASN, resolved IPs, subdomains |

Get a key from [account.shodan.io](https://account.shodan.io) /
[virustotal.com](https://www.virustotal.com/gui/my-apikey), then add it either way:

- **In the app** — click **⚙ Settings**, paste the key, Save. It takes effect
  immediately and is stored locally in `data/settings.json`.
- **Via environment** — `SHODAN_API_KEY=... VIRUSTOTAL_API_KEY=... cargo run`.

A key saved in the app takes precedence; environment variables fill any slot the
app hasn't set. (`data/` is git-ignored, so keys never end up in version control.)

## Architecture

```
┌─────────────┐   HTTP/JSON   ┌──────────────────────────────┐
│  Web UI     │ ◀───────────▶ │  Rust server (axum + tokio)  │
│ Cytoscape.js│               │  ├─ transform engine         │
└─────────────┘               │  ├─ graph store (JSON file)  │
                              │  └─ sources: DNS, RDAP, HTTP │
                              └──────────────────────────────┘
```

- **Backend:** Rust — `axum`/`tokio` (server), `reqwest` (rustls, no OpenSSL),
  `hickory-resolver` (DNS). Pure-Rust dependencies: builds anywhere a Rust
  toolchain does, no system libraries required.
- **Frontend:** vanilla JS + [Cytoscape.js](https://js.cytoscape.org/) (vendored
  in `web/vendor/`, so the UI works offline).
- **Storage:** a single JSON file (`data/graph.json`).

### Adding a transform

Implement the `Transform` trait in `src/transforms/`, describe discoveries with
the `Output` builder, and register it in `Registry::default_set()`. Key-based
sources declare `required_key()` — the engine lists them but only runs them when
the env var is set (see `shodan.rs` / `virustotal.rs`); add new key names in
`src/config.rs`.

## Roadmap

- More key-based sources (SecurityTrails, Censys, GreyNoise, …) — Shodan & VirusTotal are in
- Cryptocurrency entity types and transforms
- More platforms + smarter detection for username search
- Dataset import/merge and saved/named investigations
- Graph search, filtering, and saved layouts
- Optional SQLite backend for very large graphs
- Package as a Tauri desktop app

## Data & privacy

Everything stays on your machine. Skein only contacts the public OSINT sources
needed to run a transform. The graph file can contain sensitive investigation
findings — `data/` is git-ignored by default.

## Legal & ethical use

Skein collects **public** information only. Use it lawfully and ethically:
respect each source's terms of service and rate limits, and applicable privacy
and computer-misuse laws. Intended for authorized security research, threat
intelligence, DFIR, fraud and due-diligence investigations, attack-surface
discovery, and similar legitimate work. You are responsible for how you use it.

## Renaming the project

"Skein" lives in only a few places: the crate `name` in `Cargo.toml`, the
`<title>` and header in `web/index.html`, and the `SKEIN_*` env-var prefix. A
find-and-replace is enough.

## License

[MIT](LICENSE).
