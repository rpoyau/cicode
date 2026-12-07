use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use cicode_core::json::JsonValue;

use crate::digest::{CicodeManifest, FileEntry};

pub const BUNDLE_SCHEMA_VERSION: &str = "cicode.context_bundle.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SliceExcerpt {
    pub file: String,
    pub kind: String,
    pub frozen: bool,
    pub reason: String,
    pub start_line: usize,
    pub end_line: usize,
    pub content: String,
}

impl SliceExcerpt {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("content", JsonValue::Str(self.content.clone())),
            ("end_line", JsonValue::Int(self.end_line as i128)),
            ("file", JsonValue::Str(self.file.clone())),
            ("frozen", JsonValue::Bool(self.frozen)),
            ("kind", JsonValue::Str(self.kind.clone())),
            ("reason", JsonValue::Str(self.reason.clone())),
            ("start_line", JsonValue::Int(self.start_line as i128)),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContextBundle {
    pub touched_files: Vec<String>,
    pub frozen_violations: Vec<String>,
    pub impacted_files: Vec<String>,
    pub impacted_scopes: Vec<String>,
    pub impacted_steps: Vec<String>,
    pub hops: usize,
    pub excerpts: Vec<SliceExcerpt>,
}

impl ContextBundle {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "excerpts",
                JsonValue::Array(self.excerpts.iter().map(SliceExcerpt::to_json).collect()),
            ),
            (
                "frozen_violations",
                JsonValue::Array(
                    self.frozen_violations
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("hops", JsonValue::Int(self.hops as i128)),
            (
                "impacted_files",
                JsonValue::Array(
                    self.impacted_files
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "impacted_scopes",
                JsonValue::Array(
                    self.impacted_scopes
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "impacted_steps",
                JsonValue::Array(
                    self.impacted_steps
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("schema", JsonValue::Str(BUNDLE_SCHEMA_VERSION.to_string())),
            (
                "touched_files",
                JsonValue::Array(
                    self.touched_files
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Computes exact DAG blast-radius `ContextBundle` from a unified diff or explicit file list.
pub fn slice_from_files(
    manifest: &CicodeManifest,
    touched: &[String],
    hops: usize,
) -> ContextBundle {
    let file_map: BTreeMap<&str, &FileEntry> = manifest
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();

    // Build bidirectional file-level reachability adjacency from manifest edges.
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in &manifest.edges {
        let orig_file = edge
            .origin
            .split("::")
            .next()
            .unwrap_or(&edge.origin)
            .to_string();
        let targ_file = edge
            .target
            .split("::")
            .next()
            .unwrap_or(&edge.target)
            .to_string();
        if orig_file != targ_file {
            adj.entry(orig_file.clone())
                .or_default()
                .insert(targ_file.clone());
            adj.entry(targ_file).or_default().insert(orig_file);
        }
    }

    let mut touched_sorted: Vec<String> = touched.to_vec();
    touched_sorted.sort();
    touched_sorted.dedup();

    let mut frozen_violations = Vec::new();
    let mut visited: BTreeMap<String, usize> = BTreeMap::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();

    for f in &touched_sorted {
        if let Some(entry) = file_map.get(f.as_str()) {
            if entry.frozen {
                frozen_violations.push(format!("Touched frozen artifact '{}'.", f));
            }
        }
        visited.insert(f.clone(), 0);
        queue.push_back((f.clone(), 0));
    }

    while let Some((curr, dist)) = queue.pop_front() {
        if dist >= hops {
            continue;
        }
        if let Some(neighbors) = adj.get(&curr) {
            for nb in neighbors {
                if !visited.contains_key(nb) && file_map.contains_key(nb.as_str()) {
                    visited.insert(nb.clone(), dist + 1);
                    queue.push_back((nb.clone(), dist + 1));
                }
            }
        }
    }

    let impacted_files: Vec<String> = visited.keys().cloned().collect();
    let mut impacted_scopes = BTreeSet::new();
    let mut impacted_steps = BTreeSet::new();
    let mut excerpts = Vec::new();

    for (path, dist) in &visited {
        let Some(entry) = file_map.get(path.as_str()) else {
            continue;
        };
        for s in &entry.scopes {
            impacted_scopes.insert(s.clone());
        }
        for st in &entry.steps {
            impacted_steps.insert(st.clone());
        }
        let full_path = Path::new(&manifest.root).join(path);
        let content = fs::read_to_string(&full_path).unwrap_or_default();
        let end_line = content.lines().count().max(1);
        let reason = if *dist == 0 {
            "touched".to_string()
        } else {
            format!("hop-{} dependency", dist)
        };
        excerpts.push(SliceExcerpt {
            file: path.clone(),
            kind: entry.kind.clone(),
            frozen: entry.frozen,
            reason,
            start_line: 1,
            end_line,
            content,
        });
    }

    ContextBundle {
        touched_files: touched_sorted,
        frozen_violations,
        impacted_files,
        impacted_scopes: impacted_scopes.into_iter().collect(),
        impacted_steps: impacted_steps.into_iter().collect(),
        hops,
        excerpts,
    }
}

pub fn parse_unified_diff_files(diff_text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && trimmed != "/dev/null" {
                out.insert(trimmed.to_string());
            }
        }
    }
    out.into_iter().collect()
}
