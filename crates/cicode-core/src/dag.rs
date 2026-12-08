use std::collections::BTreeMap;

use crate::json::JsonValue;
use crate::lexicon::EffectClass;
use crate::rubric::CiRubric;
use crate::sha256::sha256_hex;

pub const DAG_SCHEMA_VERSION: &str = "cicode.dag.v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepMode {
    Normal,
    Passive,
    Quarantined,
}

impl StepMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Passive => "passive",
            Self::Quarantined => "quarantined",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PremiseIr {
    pub name: String,
    pub noun_type: String,
    pub adjectives: Vec<String>,
    pub domain_expr: Option<String>,
    pub default_expr: Option<String>,
    pub line: usize,
}

impl PremiseIr {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "adjectives",
                JsonValue::Array(
                    self.adjectives
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "default_expr",
                match &self.default_expr {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "domain_expr",
                match &self.domain_expr {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("line", JsonValue::Int(self.line as i128)),
            ("name", JsonValue::Str(self.name.clone())),
            ("noun_type", JsonValue::Str(self.noun_type.clone())),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingIr {
    pub name: String,
    pub noun_type: String,
    pub adjectives: Vec<String>,
    pub tainted: bool,
}

impl BindingIr {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "adjectives",
                JsonValue::Array(
                    self.adjectives
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("name", JsonValue::Str(self.name.clone())),
            ("noun_type", JsonValue::Str(self.noun_type.clone())),
            ("tainted", JsonValue::Bool(self.tainted)),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionIr {
    pub verb: String,
    pub effect: EffectClass,
    pub direct_object: Option<String>,
    pub prepositions: BTreeMap<String, String>,
    pub adverbs: Vec<String>,
    pub hold_code: Option<String>,
    pub yields: Vec<BindingIr>,
    pub in_quarantine: Option<String>,
    pub line: usize,
}

impl ActionIr {
    pub fn to_json(&self) -> JsonValue {
        let mut preps = JsonValue::obj();
        for (k, v) in &self.prepositions {
            preps.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        JsonValue::from_entries(vec![
            (
                "adverbs",
                JsonValue::Array(self.adverbs.iter().cloned().map(JsonValue::Str).collect()),
            ),
            (
                "direct_object",
                match &self.direct_object {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("effect", JsonValue::Str(self.effect.as_str().to_string())),
            (
                "hold_code",
                match &self.hold_code {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "in_quarantine",
                match &self.in_quarantine {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("line", JsonValue::Int(self.line as i128)),
            ("prepositions", JsonValue::Object(preps)),
            ("verb", JsonValue::Str(self.verb.clone())),
            (
                "yields",
                JsonValue::Array(self.yields.iter().map(BindingIr::to_json).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeIr {
    pub id: String,
    pub rank: usize,
    pub mode: StepMode,
    pub effects: Vec<EffectClass>,
    pub actions: Vec<ActionIr>,
    pub depends_on_data: Vec<String>,
    pub depends_on_order: Vec<String>,
    pub outputs: Vec<BindingIr>,
    pub hold_codes: Vec<String>,
    pub line: usize,
}

impl NodeIr {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "actions",
                JsonValue::Array(self.actions.iter().map(ActionIr::to_json).collect()),
            ),
            (
                "depends_on_data",
                JsonValue::Array(
                    self.depends_on_data
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "depends_on_order",
                JsonValue::Array(
                    self.depends_on_order
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "effects",
                JsonValue::Array(
                    self.effects
                        .iter()
                        .map(|e| JsonValue::Str(e.as_str().to_string()))
                        .collect(),
                ),
            ),
            (
                "hold_codes",
                JsonValue::Array(
                    self.hold_codes
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("id", JsonValue::Str(self.id.clone())),
            ("line", JsonValue::Int(self.line as i128)),
            ("mode", JsonValue::Str(self.mode.as_str().to_string())),
            (
                "outputs",
                JsonValue::Array(self.outputs.iter().map(BindingIr::to_json).collect()),
            ),
            ("rank", JsonValue::Int(self.rank as i128)),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantineZoneIr {
    pub zone: String,
    pub step: String,
    pub verbs: Vec<String>,
    pub outputs: Vec<String>,
    pub gated_by: Vec<String>,
}

impl QuarantineZoneIr {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "gated_by",
                JsonValue::Array(self.gated_by.iter().cloned().map(JsonValue::Str).collect()),
            ),
            (
                "outputs",
                JsonValue::Array(self.outputs.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("step", JsonValue::Str(self.step.clone())),
            (
                "verbs",
                JsonValue::Array(self.verbs.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("zone", JsonValue::Str(self.zone.clone())),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CiDag {
    pub source_file: String,
    pub source_sha256: String,
    pub scope: String,
    pub frozen: bool,
    pub lexicon_pins: BTreeMap<String, String>,
    pub rubric: CiRubric,
    pub user_nouns: Vec<String>,
    pub premises: Vec<PremiseIr>,
    pub nodes: Vec<NodeIr>,
    pub quarantine_zones: Vec<QuarantineZoneIr>,
    pub emits: Vec<String>,
    pub falsifiers: Vec<String>,
    pub graph_sha256: String,
}

impl CiDag {
    /// Computes deterministic content-addressed SHA-256 over the canonical graph semantics
    /// (excluding file path, source hash, and source line numbers so comments/whitespace do not alter graph identity).
    pub fn compute_graph_sha256(&self) -> String {
        let mut pins = JsonValue::obj();
        for (k, v) in &self.lexicon_pins {
            pins.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        let semantic_nodes: Vec<JsonValue> = self
            .nodes
            .iter()
            .map(|n| {
                let semantic_actions: Vec<JsonValue> = n
                    .actions
                    .iter()
                    .map(|a| {
                        let mut preps = JsonValue::obj();
                        for (k, v) in &a.prepositions {
                            preps.insert(k.clone(), JsonValue::Str(v.clone()));
                        }
                        JsonValue::from_entries(vec![
                            (
                                "adverbs",
                                JsonValue::Array(
                                    a.adverbs.iter().cloned().map(JsonValue::Str).collect(),
                                ),
                            ),
                            (
                                "direct_object",
                                match &a.direct_object {
                                    Some(s) => JsonValue::Str(s.clone()),
                                    None => JsonValue::Null,
                                },
                            ),
                            ("effect", JsonValue::Str(a.effect.as_str().to_string())),
                            (
                                "hold_code",
                                match &a.hold_code {
                                    Some(s) => JsonValue::Str(s.clone()),
                                    None => JsonValue::Null,
                                },
                            ),
                            (
                                "in_quarantine",
                                match &a.in_quarantine {
                                    Some(s) => JsonValue::Str(s.clone()),
                                    None => JsonValue::Null,
                                },
                            ),
                            ("prepositions", JsonValue::Object(preps)),
                            ("verb", JsonValue::Str(a.verb.clone())),
                            (
                                "yields",
                                JsonValue::Array(a.yields.iter().map(BindingIr::to_json).collect()),
                            ),
                        ])
                    })
                    .collect();
                JsonValue::from_entries(vec![
                    ("actions", JsonValue::Array(semantic_actions)),
                    (
                        "depends_on_data",
                        JsonValue::Array(
                            n.depends_on_data
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "depends_on_order",
                        JsonValue::Array(
                            n.depends_on_order
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    ("id", JsonValue::Str(n.id.clone())),
                    ("mode", JsonValue::Str(n.mode.as_str().to_string())),
                    (
                        "outputs",
                        JsonValue::Array(n.outputs.iter().map(BindingIr::to_json).collect()),
                    ),
                    ("rank", JsonValue::Int(n.rank as i128)),
                ])
            })
            .collect();
        let semantic_premises: Vec<JsonValue> = self
            .premises
            .iter()
            .map(|p| {
                JsonValue::from_entries(vec![
                    (
                        "adjectives",
                        JsonValue::Array(
                            p.adjectives.iter().cloned().map(JsonValue::Str).collect(),
                        ),
                    ),
                    (
                        "default_expr",
                        match &p.default_expr {
                            Some(s) => JsonValue::Str(s.clone()),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "domain_expr",
                        match &p.domain_expr {
                            Some(s) => JsonValue::Str(s.clone()),
                            None => JsonValue::Null,
                        },
                    ),
                    ("name", JsonValue::Str(p.name.clone())),
                    ("noun_type", JsonValue::Str(p.noun_type.clone())),
                ])
            })
            .collect();
        let canonical = JsonValue::from_entries(vec![
            (
                "emits",
                JsonValue::Array(self.emits.iter().cloned().map(JsonValue::Str).collect()),
            ),
            (
                "falsifiers",
                JsonValue::Array(
                    self.falsifiers
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("frozen", JsonValue::Bool(self.frozen)),
            ("lexicon_pins", JsonValue::Object(pins)),
            ("nodes", JsonValue::Array(semantic_nodes)),
            ("premises", JsonValue::Array(semantic_premises)),
            (
                "quarantine_zones",
                JsonValue::Array(
                    self.quarantine_zones
                        .iter()
                        .map(QuarantineZoneIr::to_json)
                        .collect(),
                ),
            ),
            ("schema", JsonValue::Str(DAG_SCHEMA_VERSION.to_string())),
            ("scope", JsonValue::Str(self.scope.clone())),
            (
                "user_nouns",
                JsonValue::Array(
                    self.user_nouns
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ]);
        sha256_hex(canonical.to_canonical_string().as_bytes())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut pins = JsonValue::obj();
        for (k, v) in &self.lexicon_pins {
            pins.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        JsonValue::from_entries(vec![
            (
                "emits",
                JsonValue::Array(self.emits.iter().cloned().map(JsonValue::Str).collect()),
            ),
            (
                "falsifiers",
                JsonValue::Array(
                    self.falsifiers
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            ("frozen", JsonValue::Bool(self.frozen)),
            ("graph_sha256", JsonValue::Str(self.graph_sha256.clone())),
            ("lexicon_pins", JsonValue::Object(pins)),
            (
                "nodes",
                JsonValue::Array(self.nodes.iter().map(NodeIr::to_json).collect()),
            ),
            (
                "premises",
                JsonValue::Array(self.premises.iter().map(PremiseIr::to_json).collect()),
            ),
            (
                "quarantine_zones",
                JsonValue::Array(
                    self.quarantine_zones
                        .iter()
                        .map(QuarantineZoneIr::to_json)
                        .collect(),
                ),
            ),
            ("rubric", self.rubric.to_json()),
            ("schema", JsonValue::Str(DAG_SCHEMA_VERSION.to_string())),
            ("scope", JsonValue::Str(self.scope.clone())),
            ("source_file", JsonValue::Str(self.source_file.clone())),
            ("source_sha256", JsonValue::Str(self.source_sha256.clone())),
            (
                "user_nouns",
                JsonValue::Array(
                    self.user_nouns
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ])
    }
}
