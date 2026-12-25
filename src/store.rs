//! Persistent graph store.
//!
//! The whole graph lives in memory and is mirrored to a human-readable JSON file
//! on every mutation. That file is also Skein's import/export format, so an
//! investigation is a single portable artifact. (SQLite is a natural future
//! upgrade for very large graphs; the API here is deliberately storage-agnostic.)

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Entity, EntityKind, Props, Relationship};
use crate::transforms::{EdgeSpec, Output, Ref};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Graph {
    pub entities: Vec<Entity>,
    pub relationships: Vec<Relationship>,
}

pub struct Store {
    path: PathBuf,
    graph: Graph,
}

/// Summary returned after applying a transform's output.
#[derive(Debug, Default, Serialize)]
pub struct ApplySummary {
    pub new_entities: usize,
    pub updated_entities: usize,
    pub new_relationships: usize,
    pub notes: Vec<String>,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

/// Canonicalize a value for de-duplication.
pub fn normalize(kind: EntityKind, value: &str) -> String {
    let v = value.trim();
    match kind {
        // Unicode-aware lowercasing so non-ASCII values (accented names,
        // internationalized domains/emails) dedupe case-insensitively.
        EntityKind::Domain | EntityKind::Email => v.trim_end_matches('.').to_lowercase(),
        EntityKind::Username => v.trim_start_matches('@').to_lowercase(),
        EntityKind::Phone => {
            // Keep a leading '+', drop every other non-digit so "+1 (415) 555-2671"
            // and "+14155552671" dedupe to one node.
            let plus = v.trim_start().starts_with('+');
            let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if plus {
                format!("+{digits}")
            } else {
                digits
            }
        }
        EntityKind::Asn => {
            let up = v.to_ascii_uppercase();
            let digits = up.trim_start_matches("AS");
            format!("AS{}", digits)
        }
        _ => v.to_string(),
    }
}

impl Store {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let graph = if path.exists() {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("reading graph file {}", path.display()))?;
            serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing graph file {}", path.display()))?
        } else {
            Graph::default()
        };
        Ok(Store { path, graph })
    }

    pub fn save(&self) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        let json = serde_json::to_vec_pretty(&self.graph)?;
        // Write atomically via a temp file + rename.
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    pub fn get_entity(&self, id: &str) -> Option<&Entity> {
        self.graph.entities.iter().find(|e| e.id == id)
    }

    fn find_id(&self, kind: EntityKind, norm_value: &str) -> Option<String> {
        self.graph
            .entities
            .iter()
            .find(|e| e.kind == kind && e.value == norm_value)
            .map(|e| e.id.clone())
    }

    /// Insert or merge an entity. Returns (id, is_new).
    pub fn upsert_entity(
        &mut self,
        kind: EntityKind,
        raw_value: &str,
        label: Option<&str>,
        props: &Props,
        source: &str,
    ) -> (String, bool) {
        let value = normalize(kind, raw_value);
        if let Some(existing) = self
            .graph
            .entities
            .iter_mut()
            .find(|e| e.kind == kind && e.value == value)
        {
            // Merge: extend props, record source, improve label if it was a bare value.
            for (k, v) in props {
                existing.props.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if !existing.sources.iter().any(|s| s == source) {
                existing.sources.push(source.to_string());
            }
            if existing.label == existing.value {
                if let Some(l) = label {
                    if !l.is_empty() {
                        existing.label = l.to_string();
                    }
                }
            }
            (existing.id.clone(), false)
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            let entity = Entity {
                id: id.clone(),
                kind,
                value: value.clone(),
                label: label.filter(|l| !l.is_empty()).unwrap_or(&value).to_string(),
                props: props.clone(),
                created_at: now(),
                sources: vec![source.to_string()],
            };
            self.graph.entities.push(entity);
            (id, true)
        }
    }

    /// Insert a relationship if an identical one (same source, target, label) does not exist.
    /// Returns (id, is_new).
    pub fn upsert_relationship(
        &mut self,
        source: &str,
        target: &str,
        label: &str,
        props: &Props,
        provenance: &str,
    ) -> (String, bool) {
        if let Some(existing) = self.graph.relationships.iter_mut().find(|r| {
            r.source == source && r.target == target && r.label == label
        }) {
            if !existing.provenance.iter().any(|p| p == provenance) {
                existing.provenance.push(provenance.to_string());
            }
            (existing.id.clone(), false)
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            self.graph.relationships.push(Relationship {
                id: id.clone(),
                source: source.to_string(),
                target: target.to_string(),
                label: label.to_string(),
                props: props.clone(),
                provenance: vec![provenance.to_string()],
            });
            (id, true)
        }
    }

    pub fn delete_entity(&mut self, id: &str) -> bool {
        let before = self.graph.entities.len();
        self.graph.entities.retain(|e| e.id != id);
        self.graph.relationships.retain(|r| r.source != id && r.target != id);
        self.graph.entities.len() != before
    }

    pub fn clear(&mut self) {
        self.graph = Graph::default();
    }

    /// Apply a transform's declarative output to the graph, resolving references
    /// and de-duplicating nodes and edges.
    pub fn apply(&mut self, source_id: &str, transform_id: &str, out: Output) -> ApplySummary {
        let mut summary = ApplySummary { notes: out.notes.clone(), ..Default::default() };

        // Merge any source-entity annotations (overwrite: transforms assert current facts).
        if !out.source_props.is_empty() {
            if let Some(src) = self.graph.entities.iter_mut().find(|e| e.id == source_id) {
                for (k, v) in &out.source_props {
                    src.props.insert(k.clone(), v.clone());
                }
                if !src.sources.iter().any(|s| s == transform_id) {
                    src.sources.push(transform_id.to_string());
                }
            }
        }

        // Resolve every declared node first, remembering (kind,value) -> id.
        let mut resolved: HashMap<(EntityKind, String), String> = HashMap::new();
        for node in &out.nodes {
            let (id, is_new) = self.upsert_entity(
                node.kind,
                &node.value,
                node.label.as_deref(),
                &node.props,
                transform_id,
            );
            if is_new {
                summary.new_entities += 1;
            } else {
                summary.updated_entities += 1;
            }
            resolved.insert((node.kind, normalize(node.kind, &node.value)), id);
        }

        // Then wire up the edges.
        for EdgeSpec { from, to, label, props } in &out.edges {
            let from_id = self.resolve_ref(from, source_id, &mut resolved, transform_id);
            let to_id = self.resolve_ref(to, source_id, &mut resolved, transform_id);
            if let (Some(f), Some(t)) = (from_id, to_id) {
                let (_, is_new) = self.upsert_relationship(&f, &t, label, props, transform_id);
                if is_new {
                    summary.new_relationships += 1;
                }
            }
        }

        summary
    }

    fn resolve_ref(
        &mut self,
        r: &Ref,
        source_id: &str,
        resolved: &mut HashMap<(EntityKind, String), String>,
        transform_id: &str,
    ) -> Option<String> {
        match r {
            Ref::Source => Some(source_id.to_string()),
            Ref::Node(kind, value) => {
                let key = (*kind, normalize(*kind, value));
                if let Some(id) = resolved.get(&key) {
                    return Some(id.clone());
                }
                // Edge references a node that was not declared; create it bare.
                let id = if let Some(id) = self.find_id(*kind, &key.1) {
                    id
                } else {
                    let (id, _) = self.upsert_entity(*kind, value, None, &Props::new(), transform_id);
                    id
                };
                resolved.insert(key, id.clone());
                Some(id)
            }
        }
    }
}

/// Load a graph from an arbitrary JSON path (for dataset import).
#[allow(dead_code)] // reserved for the dataset-import endpoint
pub fn read_graph_file(path: &Path) -> Result<Graph> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}
