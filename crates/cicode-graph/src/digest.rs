use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use cicode_core::diagnostics::Diagnostic;
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_core::sha256::sha256_hex;
use cicode_front::checker::check_source;

pub const MANIFEST_SCHEMA_VERSION: &str = "cicode.manifest.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileEntry {
    pub path: String,
    pub kind: String,
    pub frozen: bool,
    pub sha256: String,
    pub line_count: usize,
    pub lexicons: Vec<String>,
    pub scopes: Vec<String>,
    pub steps: Vec<String>,
    pub graph_hashes: Vec<String>,
    pub rubric_bits: String,
}

impl FileEntry {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("frozen", JsonValue::Bool(self.frozen)),
            (
                "graph_hashes",
                JsonValue::Array(
                    self.graph_hashes
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("kind", JsonValue::Str(self.kind.clone())),
            (
                "lexicons",
                JsonValue::Array(self.lexicons.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("line_count", JsonValue::Int(self.line_count as i128)),
            ("path", JsonValue::Str(self.path.clone())),
            ("rubric_bits", JsonValue::Str(self.rubric_bits.clone())),
            (
                "scopes",
                JsonValue::Array(self.scopes.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("sha256", JsonValue::Str(self.sha256.clone())),
            (
                "steps",
                JsonValue::Array(self.steps.iter().cloned().map(JsonValue::Str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphEdge {
    pub origin: String,
    pub target: String,
    pub kind: String,
}

impl GraphEdge {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("kind", JsonValue::Str(self.kind.clone())),
            ("origin", JsonValue::Str(self.origin.clone())),
            ("target", JsonValue::Str(self.target.clone())),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CicodeManifest {
    pub root: String,
    pub files: Vec<FileEntry>,
    pub edges: Vec<GraphEdge>,
    pub firewall_violations: Vec<Diagnostic>,
    pub frozen_violations: Vec<String>,
}

impl CicodeManifest {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "edges",
                JsonValue::Array(self.edges.iter().map(GraphEdge::to_json).collect()),
            ),
            (
                "files",
                JsonValue::Array(self.files.iter().map(FileEntry::to_json).collect()),
            ),
            (
                "firewall_violations",
                JsonValue::Array(
                    self.firewall_violations
                        .iter()
                        .map(Diagnostic::to_json)
                        .collect(),
                ),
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
            ("root", JsonValue::Str(self.root.clone())),
            (
                "schema",
                JsonValue::Str(MANIFEST_SCHEMA_VERSION.to_string()),
            ),
        ])
    }

    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let val = parse_json(text)?;
        let root = val
            .get("root")
            .and_then(JsonValue::as_str)
            .ok_or("manifest missing root")?
            .to_string();
        let files_arr = val
            .get("files")
            .and_then(JsonValue::as_array)
            .ok_or("manifest missing files array")?;
        let mut files = Vec::new();
        for f in files_arr {
            let path = f
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("file missing path")?
                .to_string();
            let kind = f
                .get("kind")
                .and_then(JsonValue::as_str)
                .unwrap_or("ci")
                .to_string();
            let frozen = f
                .get("frozen")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let sha256 = f
                .get("sha256")
                .and_then(JsonValue::as_str)
                .ok_or("file missing sha256")?
                .to_string();
            let line_count = f.get("line_count").and_then(JsonValue::as_int).unwrap_or(0) as usize;
            let rubric_bits = f
                .get("rubric_bits")
                .and_then(JsonValue::as_str)
                .unwrap_or("11111111")
                .to_string();
            let str_list = |key: &str| -> Vec<String> {
                f.get(key)
                    .and_then(JsonValue::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(JsonValue::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            files.push(FileEntry {
                path,
                kind,
                frozen,
                sha256,
                line_count,
                lexicons: str_list("lexicons"),
                scopes: str_list("scopes"),
                steps: str_list("steps"),
                graph_hashes: str_list("graph_hashes"),
                rubric_bits,
            });
        }
        let mut edges = Vec::new();
        if let Some(earr) = val.get("edges").and_then(JsonValue::as_array) {
            for e in earr {
                if let (Some(o), Some(t), Some(k)) = (
                    e.get("origin").and_then(JsonValue::as_str),
                    e.get("target").and_then(JsonValue::as_str),
                    e.get("kind").and_then(JsonValue::as_str),
                ) {
                    edges.push(GraphEdge {
                        origin: o.to_string(),
                        target: t.to_string(),
                        kind: k.to_string(),
                    });
                }
            }
        }
        Ok(Self {
            root,
            files,
            edges,
            firewall_violations: Vec::new(),
            frozen_violations: Vec::new(),
        })
    }
}

/// Generalizes `aod-lint digest`: indexes `.ci` and `.lex` files, edges, firewall status, and frozen SHA-256 locks.
pub fn build_manifest(
    root: &Path,
    registry: &LexiconRegistry,
    strict: bool,
) -> Result<CicodeManifest, String> {
    let mut paths = Vec::new();
    collect_files(root, &mut paths)?;
    paths.sort();

    let mut files = Vec::new();
    let mut edges = Vec::new();
    let mut firewall_violations = Vec::new();
    let mut lexicon_file_map: BTreeMap<String, String> = BTreeMap::new();

    // Index lexicon files first so `.ci` lexicon edges can point to concrete relative paths.
    for path in &paths {
        if path.extension().and_then(|s| s.to_str()) == Some("lex") {
            let rel = rel_path(root, path);
            let bytes =
                fs::read(path).map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
            let text = String::from_utf8_lossy(&bytes);
            let sha = sha256_hex(&bytes);
            let line_count = text.lines().count();
            let lex_name = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("lexicon "))
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or("unknown")
                .to_string();
            lexicon_file_map.insert(lex_name.clone(), rel.clone());
            files.push(FileEntry {
                path: rel,
                kind: "lex".to_string(),
                frozen: true, // Lexicons are frozen pinned semantic definitions.
                sha256: sha,
                line_count,
                lexicons: vec![lex_name],
                scopes: Vec::new(),
                steps: Vec::new(),
                graph_hashes: Vec::new(),
                rubric_bits: "11111111".to_string(),
            });
        }
    }

    for path in &paths {
        if path.extension().and_then(|s| s.to_str()) != Some("ci") {
            continue;
        }
        let rel = rel_path(root, path);
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
        let text = String::from_utf8(bytes.clone())
            .map_err(|e| format!("non-UTF8 file {}: {}", path.display(), e))?;
        let sha = sha256_hex(&bytes);
        let line_count = text.lines().count();

        let check = check_source(&rel, &text, registry, strict);
        let mut lexicons = Vec::new();
        for (l, _) in &check.program.use_lexicons {
            lexicons.push(l.clone());
            let target = lexicon_file_map
                .get(l)
                .cloned()
                .unwrap_or_else(|| format!("lexicon:{}", l));
            edges.push(GraphEdge {
                origin: rel.clone(),
                target,
                kind: "LexiconUse".to_string(),
            });
        }
        for (s, _) in &check.program.use_scopes {
            edges.push(GraphEdge {
                origin: rel.clone(),
                target: s.clone(),
                kind: "ScopeImport".to_string(),
            });
        }

        let frozen = check.dags.iter().any(|d| d.frozen);
        let scopes: Vec<String> = check.dags.iter().map(|d| d.scope.clone()).collect();
        let mut steps = Vec::new();
        let mut graph_hashes = Vec::new();
        for d in &check.dags {
            graph_hashes.push(d.graph_sha256.clone());
            for n in &d.nodes {
                let node_ref = format!("{}::{}::{}", rel, d.scope, n.id);
                steps.push(format!("{}::{}", d.scope, n.id));
                for dep in &n.depends_on_data {
                    edges.push(GraphEdge {
                        origin: format!("{}::{}::{}", rel, d.scope, dep),
                        target: node_ref.clone(),
                        kind: "DataFlow".to_string(),
                    });
                }
                for dep in &n.depends_on_order {
                    edges.push(GraphEdge {
                        origin: format!("{}::{}::{}", rel, d.scope, dep),
                        target: node_ref.clone(),
                        kind: "OrderAfter".to_string(),
                    });
                }
            }
        }

        for diag in check.diagnostics {
            if diag.severity.is_blocking() {
                firewall_violations.push(diag);
            }
        }

        files.push(FileEntry {
            path: rel,
            kind: "ci".to_string(),
            frozen,
            sha256: sha,
            line_count,
            lexicons,
            scopes,
            steps,
            graph_hashes,
            rubric_bits: check.rubric.to_bitstring(),
        });
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(CicodeManifest {
        root: root.to_string_lossy().to_string(),
        files,
        edges,
        firewall_violations,
        frozen_violations: Vec::new(),
    })
}

/// Hard-rejects any SHA-256 mutation or deletion of files marked `frozen: true` in the baseline manifest.
pub fn verify_frozen_baseline(baseline: &CicodeManifest, current: &CicodeManifest) -> Vec<String> {
    let mut violations = Vec::new();
    let current_map: BTreeMap<&str, &FileEntry> =
        current.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut checked = BTreeSet::new();
    for bf in &baseline.files {
        if !bf.frozen {
            continue;
        }
        checked.insert(bf.path.as_str());
        match current_map.get(bf.path.as_str()) {
            None => violations.push(format!(
                "Frozen artifact '{}' was deleted (baseline sha256={}).",
                bf.path, bf.sha256
            )),
            Some(cf) if cf.sha256 != bf.sha256 => violations.push(format!(
                "Frozen artifact '{}' was modified: baseline={} current={}.",
                bf.path, bf.sha256, cf.sha256
            )),
            Some(_) => {}
        }
    }
    violations
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    let entries = fs::read_dir(root)
        .map_err(|e| format!("failed to read directory {}: {}", root.display(), e))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.file_name().and_then(|s| s.to_str()) == Some("target")
            || path.file_name().and_then(|s| s.to_str()) == Some(".git")
        {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("ci" | "lex")
        ) {
            out.push(path);
        }
    }
    Ok(())
}

fn rel_path(root: &Path, path: &Path) -> String {
    if root.is_file() {
        return path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
    }
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
