//! Core graph data model: entities (nodes) and relationships (edges).
//!
//! The whole investigation is a property graph. Entities are typed nodes with a
//! canonical `value` (what makes them unique) and an open bag of `props`.
//! Relationships are directed, typed edges between entities.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Free-form property bag attached to entities and relationships.
pub type Props = BTreeMap<String, serde_json::Value>;

/// The kinds of entity Skein understands. Keep this list small and meaningful;
/// the edge `label` carries the finer-grained role (e.g. a nameserver host is a
/// `Domain` reached by an `ns` edge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    /// Any DNS name: an apex domain or a host/subdomain.
    Domain,
    /// An IPv4 or IPv6 address.
    Ip,
    /// A network / CIDR range (from RDAP), e.g. `93.184.216.0/24`.
    Netblock,
    /// An autonomous system, e.g. `AS15133`.
    Asn,
    /// A company, hosting provider, registrar, or other organization.
    Organization,
    /// A named individual.
    Person,
    /// An email address.
    Email,
    /// A website / URL.
    Url,
    /// A TLS certificate (identified by its sha256 or crt.sh id).
    Certificate,
    /// A username / handle / alias used across platforms.
    Username,
    /// An account on a specific platform (platform + handle + URL).
    SocialProfile,
    /// A telephone number.
    Phone,
}

impl EntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EntityKind::Domain => "domain",
            EntityKind::Ip => "ip",
            EntityKind::Netblock => "netblock",
            EntityKind::Asn => "asn",
            EntityKind::Organization => "organization",
            EntityKind::Person => "person",
            EntityKind::Email => "email",
            EntityKind::Url => "url",
            EntityKind::Certificate => "certificate",
            EntityKind::Username => "username",
            EntityKind::SocialProfile => "social_profile",
            EntityKind::Phone => "phone",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "domain" => EntityKind::Domain,
            "ip" => EntityKind::Ip,
            "netblock" | "network" | "cidr" => EntityKind::Netblock,
            "asn" => EntityKind::Asn,
            "organization" | "org" => EntityKind::Organization,
            "person" => EntityKind::Person,
            "email" => EntityKind::Email,
            "url" | "website" => EntityKind::Url,
            "certificate" | "cert" => EntityKind::Certificate,
            "username" | "alias" | "handle" | "user" => EntityKind::Username,
            "social_profile" | "social" | "profile" | "account" => EntityKind::SocialProfile,
            "phone" | "tel" | "telephone" | "phone_number" | "msisdn" => EntityKind::Phone,
            _ => return None,
        })
    }
}

/// A node in the investigation graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entity {
    pub id: String,
    pub kind: EntityKind,
    /// Canonical, normalized value used for de-duplication.
    pub value: String,
    /// Human-facing label (defaults to `value`).
    pub label: String,
    #[serde(default)]
    pub props: Props,
    pub created_at: String,
    /// Which transform(s)/user action produced or touched this entity.
    #[serde(default)]
    pub sources: Vec<String>,
}

/// A directed, typed edge between two entities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Relationship {
    pub id: String,
    pub source: String,
    pub target: String,
    /// Edge type, e.g. `resolves_to`, `mx`, `ns`, `subdomain_of`, `in_netblock`.
    pub label: String,
    #[serde(default)]
    pub props: Props,
    /// Transform id(s) that asserted this relationship.
    #[serde(default)]
    pub provenance: Vec<String>,
}
