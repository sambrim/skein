//! The transform engine.
//!
//! A *transform* is an automated operation that takes one entity and discovers
//! related entities and relationships from some data source (DNS, RDAP, crt.sh,
//! ...). This mirrors the Maltego concept. Transforms describe their output
//! declaratively as [`Output`]; the store resolves and de-duplicates everything,
//! so a transform never needs to know about ids or what is already in the graph.

use crate::config::Config;
use crate::model::{EntityKind, Entity, Props};
use std::sync::Arc;

pub mod crtsh;
pub mod dns;
pub mod htmlutil;
pub mod http_probe;
pub mod linktree;
pub mod people;
pub mod phone;
pub mod platforms;
pub mod profile_scan;
pub mod rdap;
pub mod reverse_dns;
pub mod site_scan;
pub mod shodan;
pub mod social;
pub mod virustotal;

/// Shared, cheap-to-clone context handed to every transform.
#[derive(Clone)]
pub struct Ctx {
    pub http: reqwest::Client,
    pub resolver: Arc<hickory_resolver::TokioAsyncResolver>,
    pub config: Arc<Config>,
}

/// An API key a transform needs in order to run.
#[derive(Debug, Clone, Copy)]
pub struct RequiredKey {
    /// Environment variable that must be set, e.g. `SHODAN_API_KEY`.
    pub env: &'static str,
    /// Human-facing source name, e.g. `Shodan`.
    pub label: &'static str,
}

/// A node a transform wants to assert into the graph.
#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub kind: EntityKind,
    pub value: String,
    pub label: Option<String>,
    pub props: Props,
}

impl NodeSpec {
    pub fn new(kind: EntityKind, value: impl Into<String>) -> Self {
        NodeSpec { kind, value: value.into(), label: None, props: Props::new() }
    }
    pub fn label(mut self, l: impl Into<String>) -> Self {
        self.label = Some(l.into());
        self
    }
    pub fn prop(mut self, k: impl Into<String>, v: impl Into<serde_json::Value>) -> Self {
        self.props.insert(k.into(), v.into());
        self
    }
}

/// How an edge endpoint is addressed.
#[derive(Debug, Clone)]
pub enum Ref {
    /// The entity the transform was run on.
    Source,
    /// A node identified by kind + value (created in this output, or looked up / created in the store).
    Node(EntityKind, String),
}

#[derive(Debug, Clone)]
pub struct EdgeSpec {
    pub from: Ref,
    pub to: Ref,
    pub label: String,
    pub props: Props,
}

/// Declarative result of running a transform.
#[derive(Debug, Default, Clone)]
pub struct Output {
    pub nodes: Vec<NodeSpec>,
    pub edges: Vec<EdgeSpec>,
    /// Properties to merge onto the source entity (e.g. TXT records, WHOIS dates).
    pub source_props: Props,
    /// Informational messages (shown to the user), e.g. "crt.sh returned no data".
    pub notes: Vec<String>,
}

impl Output {
    /// Add a node plus an edge from the source entity to it.
    pub fn add_from_source(&mut self, node: NodeSpec, edge_label: impl Into<String>) {
        let to = Ref::Node(node.kind, node.value.clone());
        self.nodes.push(node);
        self.edges.push(EdgeSpec {
            from: Ref::Source,
            to,
            label: edge_label.into(),
            props: Props::new(),
        });
    }

    /// Add a node plus an edge from the source entity to it, carrying edge props.
    pub fn add_from_source_props(&mut self, node: NodeSpec, edge_label: impl Into<String>, props: Props) {
        let to = Ref::Node(node.kind, node.value.clone());
        self.nodes.push(node);
        self.edges.push(EdgeSpec { from: Ref::Source, to, label: edge_label.into(), props });
    }

    /// Add a node with no edge.
    #[allow(dead_code)] // part of the transform-builder API
    pub fn add_node(&mut self, node: NodeSpec) {
        self.nodes.push(node);
    }

    /// Add an edge between two arbitrary endpoints.
    #[allow(dead_code)] // part of the transform-builder API
    pub fn add_edge(&mut self, from: Ref, to: Ref, label: impl Into<String>) {
        self.edges.push(EdgeSpec { from, to, label: label.into(), props: Props::new() });
    }

    pub fn note(&mut self, msg: impl Into<String>) {
        self.notes.push(msg.into());
    }

    /// Set a property to merge onto the source entity.
    pub fn set_source_prop(&mut self, key: impl Into<String>, value: impl Into<serde_json::Value>) {
        self.source_props.insert(key.into(), value.into());
    }
}

/// A single automated investigation operation.
#[async_trait::async_trait]
pub trait Transform: Send + Sync {
    /// Stable id used in URLs and provenance.
    fn id(&self) -> &'static str;
    /// Human-facing name.
    fn name(&self) -> &'static str;
    /// One-line description of what it does.
    fn description(&self) -> &'static str;
    /// Whether this transform can run on the given entity kind (coarse filter).
    fn applies_to(&self, kind: EntityKind) -> bool;
    /// Whether this transform applies to a specific entity. Defaults to a kind
    /// check; override to also inspect the value (e.g. only linktr.ee URLs).
    fn matches(&self, entity: &Entity) -> bool {
        self.applies_to(entity.kind)
    }
    /// If set, this transform needs the named environment variable (API key) to run.
    fn required_key(&self) -> Option<RequiredKey> {
        None
    }
    /// Run the transform against a single entity.
    async fn run(&self, input: &Entity, ctx: &Ctx) -> anyhow::Result<Output>;
}

/// Lightweight, serializable description of a transform for the API.
#[derive(serde::Serialize)]
pub struct TransformInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Environment variable this transform needs, if any.
    pub requires: Option<&'static str>,
    /// Human-facing source name for the required key, if any.
    pub requires_label: Option<&'static str>,
    /// Whether the transform can run right now (no key needed, or key is configured).
    pub available: bool,
}

impl TransformInfo {
    fn describe(t: &dyn Transform, config: &Config) -> Self {
        let rk = t.required_key();
        TransformInfo {
            id: t.id(),
            name: t.name(),
            description: t.description(),
            requires: rk.map(|k| k.env),
            requires_label: rk.map(|k| k.label),
            available: rk.map_or(true, |k| config.has(k.env)),
        }
    }
}

/// The set of transforms available to the app.
pub struct Registry {
    transforms: Vec<Box<dyn Transform>>,
}

impl Registry {
    /// The default, free / no-API-key transform set shipped with Skein.
    pub fn default_set() -> Self {
        Registry {
            transforms: vec![
                Box::new(dns::DnsRecords),
                Box::new(rdap::Rdap),
                Box::new(reverse_dns::ReverseDns),
                Box::new(crtsh::CrtSh),
                Box::new(http_probe::HttpProbe),
                Box::new(site_scan::SiteScan),
                // People / socials.
                Box::new(people::DeriveUsernames),
                Box::new(social::UsernameSearch),
                Box::new(linktree::LinktreeLinks),
                Box::new(profile_scan::ProfileScan),
                Box::new(phone::PhoneInfo),
                // Optional, key-based sources (shown but disabled until a key is set).
                Box::new(shodan::Shodan),
                Box::new(virustotal::VirusTotal),
            ],
        }
    }

    pub fn get(&self, id: &str) -> Option<&dyn Transform> {
        self.transforms.iter().find(|t| t.id() == id).map(|b| b.as_ref())
    }

    pub fn applicable(&self, entity: &Entity, config: &Config) -> Vec<TransformInfo> {
        self.transforms
            .iter()
            .filter(|t| t.matches(entity))
            .map(|t| TransformInfo::describe(t.as_ref(), config))
            .collect()
    }

    pub fn all(&self, config: &Config) -> Vec<TransformInfo> {
        self.transforms
            .iter()
            .map(|t| TransformInfo::describe(t.as_ref(), config))
            .collect()
    }
}

/// Normalize a hostname: strip trailing dot, lowercase, drop a leading `*.` wildcard.
pub fn clean_host(name: &str) -> String {
    name.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase()
}
