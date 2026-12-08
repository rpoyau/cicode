use std::collections::{BTreeMap, BTreeSet};

use cicode_core::dag::StepMode;
use cicode_core::json::JsonValue;
use cicode_core::sha256::sha256_hex;

pub const FOUNDATION_SEMANTIC_ID: &str = "afc.ax.null_infinity";
pub const FOUNDATION_AOD_ID: &str = "aod.main.null_presentation";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Program {
    pub use_lexicons: Vec<(String, usize)>,
    pub use_scopes: Vec<(String, usize)>,
    pub foundations: Vec<FoundationDecl>,
    pub use_declarations: Vec<UseDeclaration>,
    pub declarations: Vec<DeclarationExport>,
    pub noun_defs: Vec<NounDef>,
    pub scopes: Vec<ScopeDecl>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FoundationDecl {
    pub semantic_id: String,
    pub aod_id: String,
    pub raw_spelling: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclarationOwner {
    pub repository: String,
    pub commit: String,
    pub tree: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclarationSource {
    pub driver: String,
    pub unit: String,
    pub blob: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclarationExport {
    pub semantic_id: String,
    pub version: u32,
    pub owner: DeclarationOwner,
    pub source: DeclarationSource,
    pub premises: Vec<String>,
    pub scope: ScopeDecl,
    pub line: usize,
}

impl DeclarationExport {
    /// Deterministic SHA-256 declaration fingerprint covering:
    /// semantic ID, version, owner, bound source unit/driver/blob/sha256, premise labels,
    /// ordered open/bound role signatures, full semantic AST body (including all guards/branches),
    /// and pinned lexicon digests.
    pub fn compute_fingerprint(&self, lexicon_pins: &BTreeMap<String, String>) -> String {
        self.to_descriptor_json(lexicon_pins)
            .get("declaration_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string()
    }

    pub fn to_descriptor_json(&self, lexicon_pins: &BTreeMap<String, String>) -> JsonValue {
        let mut pins = JsonValue::obj();
        for (k, v) in lexicon_pins {
            pins.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        let roles: Vec<JsonValue> = self
            .scope
            .givens
            .iter()
            .map(|g| {
                let is_open = g.default_expr.is_none();
                JsonValue::from_entries(vec![
                    (
                        "adjectives",
                        JsonValue::Array(
                            g.adjectives.iter().cloned().map(JsonValue::Str).collect(),
                        ),
                    ),
                    (
                        "default_expr",
                        match &g.default_expr {
                            Some(e) => JsonValue::Str(e.to_canonical_string()),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "domain_expr",
                        match &g.domain_expr {
                            Some(e) => JsonValue::Str(e.to_canonical_string()),
                            None => JsonValue::Null,
                        },
                    ),
                    ("name", JsonValue::Str(g.name.clone())),
                    ("noun_type", JsonValue::Str(g.noun_type.clone())),
                    ("open", JsonValue::Bool(is_open)),
                ])
            })
            .collect();
        let owner_json = JsonValue::from_entries(vec![
            ("commit", JsonValue::Str(self.owner.commit.clone())),
            ("repository", JsonValue::Str(self.owner.repository.clone())),
            ("tree", JsonValue::Str(self.owner.tree.clone())),
        ]);
        let source_json = JsonValue::from_entries(vec![
            ("blob", JsonValue::Str(self.source.blob.clone())),
            ("driver", JsonValue::Str(self.source.driver.clone())),
            ("sha256", JsonValue::Str(self.source.sha256.clone())),
            ("unit", JsonValue::Str(self.source.unit.clone())),
        ]);
        let scope_ast_json = scope_semantic_json(&self.scope);
        let core_payload = JsonValue::from_entries(vec![
            ("lexicon_pins", JsonValue::Object(pins.clone())),
            ("owner", owner_json.clone()),
            (
                "premises",
                JsonValue::Array(self.premises.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("roles", JsonValue::Array(roles.clone())),
            (
                "schema",
                JsonValue::Str("cicode.declaration.v1".to_string()),
            ),
            ("scope_ast", scope_ast_json.clone()),
            ("semantic_id", JsonValue::Str(self.semantic_id.clone())),
            ("source", source_json.clone()),
            ("version", JsonValue::Int(self.version as i128)),
        ]);
        let fp = sha256_hex(core_payload.to_canonical_string().as_bytes());
        JsonValue::from_entries(vec![
            ("declaration_sha256", JsonValue::Str(fp)),
            ("lexicon_pins", JsonValue::Object(pins)),
            ("owner", owner_json),
            (
                "premises",
                JsonValue::Array(self.premises.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("roles", JsonValue::Array(roles)),
            (
                "schema",
                JsonValue::Str("cicode.declaration.v1".to_string()),
            ),
            ("scope_ast", scope_ast_json),
            ("semantic_id", JsonValue::Str(self.semantic_id.clone())),
            ("source", source_json),
            ("version", JsonValue::Int(self.version as i128)),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UseDeclaration {
    pub semantic_id: String,
    pub from_path: String,
    pub expected_sha256: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NounDef {
    pub name: String,
    pub body: NounBody,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NounBody {
    Fields(Vec<(String, String)>),
    Alias(Expr),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeDecl {
    pub name: String,
    pub frozen: bool,
    pub givens: Vec<GivenDecl>,
    pub midstream_givens: Vec<GivenDecl>,
    pub steps: Vec<StepDecl>,
    pub emits: Vec<(Expr, usize)>,
    pub falsifiers: Vec<(Expr, usize)>,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GivenDecl {
    pub adjectives: Vec<String>,
    pub noun_type: String,
    pub name: String,
    pub domain_expr: Option<Expr>,
    pub default_expr: Option<Expr>,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepDecl {
    pub name: String,
    pub mode: StepMode,
    pub after: Vec<String>,
    pub body: Vec<Stmt>,
    pub line: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainJoin {
    First,
    And,
    Then,
}

impl ChainJoin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::And => "and",
            Self::Then => "then",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stmt {
    Quarantine {
        zone: String,
        body: Vec<Stmt>,
        line: usize,
    },
    When {
        branches: Vec<(Expr, Vec<Stmt>, usize)>,
        otherwise: Option<Vec<Stmt>>,
        line: usize,
    },
    ForEach {
        noun_type: Option<String>,
        var: String,
        bounded: bool,
        iter: Expr,
        max_bound: Option<i128>,
        body: Vec<Stmt>,
        otherwise_hold: Option<(String, Option<Expr>)>,
        line: usize,
    },
    WhileLoop {
        cond: Expr,
        body: Vec<Stmt>,
        line: usize,
    },
    Hold {
        code: String,
        carrying: Option<Expr>,
        line: usize,
    },
    ActionChain {
        clauses: Vec<(ChainJoin, ActionClause)>,
        line: usize,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionClause {
    pub verb: String,
    pub direct_object: Option<Expr>,
    pub prepositions: Vec<(String, Expr)>,
    pub adverbs: Vec<String>,
    pub otherwise_hold: Option<(String, Option<Expr>)>,
    pub yields: Vec<BindingDecl>,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingDecl {
    pub adjectives: Vec<String>,
    pub noun_type: String,
    pub name: String,
    pub line: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    In,
    And,
    Or,
}

impl BinaryOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Eq => "==",
            Self::NotEq => "!=",
            Self::Lt => "<",
            Self::LtEq => "<=",
            Self::Gt => ">",
            Self::GtEq => ">=",
            Self::In => "in",
            Self::And => "and",
            Self::Or => "or",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    Null,
    FoundationNull,
    Hinge0H,
    Dwell0D,
    Vertex0000,
    Anchor00_8,
    ScopeB0,
    Bool(bool),
    Int(i128),
    Str(String),
    Ident(String),
    Field {
        base: Box<Expr>,
        field: String,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
    },
    Tuple(Vec<Expr>),
    List(Vec<Expr>),
    Set(Vec<Expr>),
    Window {
        start: Box<Expr>,
        end: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

pub fn escape_ci_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

impl Expr {
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::FoundationNull => "Null".to_string(),
            Self::Hinge0H => "0_H".to_string(),
            Self::Dwell0D => "0_D".to_string(),
            Self::Vertex0000 => "0000".to_string(),
            Self::Anchor00_8 => "00_8".to_string(),
            Self::ScopeB0 => "B_0".to_string(),
            Self::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Str(s) => format!("\"{}\"", escape_ci_str(s)),
            Self::Ident(name) => name.clone(),
            Self::Field { base, field } => {
                let b = match base.as_ref() {
                    Self::Binary { .. } | Self::Unary { .. } | Self::Int(_) | Self::Vertex0000 => {
                        format!("({})", base.to_canonical_string())
                    }
                    _ => base.to_canonical_string(),
                };
                format!("{}.{}", b, field)
            }
            Self::Call { callee, args } => {
                let joined: Vec<String> = args.iter().map(Expr::to_canonical_string).collect();
                format!("{}({})", callee, joined.join(", "))
            }
            Self::Tuple(items) => {
                let joined: Vec<String> = items.iter().map(Expr::to_canonical_string).collect();
                if joined.len() == 1 {
                    format!("({},)", joined[0])
                } else {
                    format!("({})", joined.join(", "))
                }
            }
            Self::List(items) => {
                let joined: Vec<String> = items.iter().map(Expr::to_canonical_string).collect();
                format!("[{}]", joined.join(", "))
            }
            Self::Set(items) => {
                let joined: Vec<String> = items.iter().map(Expr::to_canonical_string).collect();
                format!("{{{}}}", joined.join(", "))
            }
            Self::Window { start, end } => {
                format!(
                    "({}, {}]",
                    start.to_canonical_string(),
                    end.to_canonical_string()
                )
            }
            Self::Unary { op, operand } => match op {
                UnaryOp::Neg => match operand.as_ref() {
                    Self::Binary { .. } | Self::Unary { .. } => {
                        format!("-({})", operand.to_canonical_string())
                    }
                    Self::Int(n) if *n < 0 => format!("-({})", operand.to_canonical_string()),
                    _ => format!("-{}", operand.to_canonical_string()),
                },
                UnaryOp::Not => match operand.as_ref() {
                    Self::Binary { .. } => format!("not ({})", operand.to_canonical_string()),
                    _ => format!("not {}", operand.to_canonical_string()),
                },
            },
            Self::Binary { op, left, right } => {
                let l = match left.as_ref() {
                    Self::Binary { .. } => format!("({})", left.to_canonical_string()),
                    _ => left.to_canonical_string(),
                };
                let r = match right.as_ref() {
                    Self::Binary { .. } => format!("({})", right.to_canonical_string()),
                    Self::Int(n) if *n < 0 => format!("({})", right.to_canonical_string()),
                    _ => right.to_canonical_string(),
                };
                format!("{} {} {}", l, op.as_str(), r)
            }
        }
    }

    pub fn collect_root_idents(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Null
            | Self::FoundationNull
            | Self::Hinge0H
            | Self::Dwell0D
            | Self::Vertex0000
            | Self::Anchor00_8
            | Self::ScopeB0
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Str(_) => {}
            Self::Ident(name) => {
                out.insert(name.clone());
            }
            Self::Field { base, .. } => base.collect_root_idents(out),
            Self::Call { args, .. } => {
                for a in args {
                    a.collect_root_idents(out);
                }
            }
            Self::Tuple(items) | Self::List(items) | Self::Set(items) => {
                for i in items {
                    i.collect_root_idents(out);
                }
            }
            Self::Window { start, end } => {
                start.collect_root_idents(out);
                end.collect_root_idents(out);
            }
            Self::Unary { operand, .. } => operand.collect_root_idents(out),
            Self::Binary { left, right, .. } => {
                left.collect_root_idents(out);
                right.collect_root_idents(out);
            }
        }
    }

    pub fn contains_foundation_null(&self) -> bool {
        match self {
            Self::FoundationNull => true,
            Self::Ident(id) => matches!(
                id.as_str(),
                "Null" | "null_infinity" | "infinity" | "inf" | "INF" | "Infinity"
            ),
            Self::Null
            | Self::Hinge0H
            | Self::Dwell0D
            | Self::Vertex0000
            | Self::Anchor00_8
            | Self::ScopeB0
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Str(_) => false,
            Self::Field { base, .. } => base.contains_foundation_null(),
            Self::Call { callee, args } => {
                matches!(callee.as_str(), "inf" | "infinity" | "float_inf")
                    || args.iter().any(Self::contains_foundation_null)
            }
            Self::Tuple(xs) | Self::List(xs) | Self::Set(xs) => {
                xs.iter().any(Self::contains_foundation_null)
            }
            Self::Window { start, end } => {
                start.contains_foundation_null() || end.contains_foundation_null()
            }
            Self::Unary { operand, .. } => operand.contains_foundation_null(),
            Self::Binary { left, right, .. } => {
                left.contains_foundation_null() || right.contains_foundation_null()
            }
        }
    }
}

/// Complete canonical serialization of a `ScopeDecl` AST, including every guard (`When`)
/// condition and branch body and every bounded iteration (`ForEach`) bound, body, and hold.
pub fn scope_semantic_json(sc: &ScopeDecl) -> JsonValue {
    let givens: Vec<JsonValue> = sc
        .givens
        .iter()
        .map(|g| {
            JsonValue::from_entries(vec![
                (
                    "adjectives",
                    JsonValue::Array(g.adjectives.iter().cloned().map(JsonValue::Str).collect()),
                ),
                (
                    "default_expr",
                    match &g.default_expr {
                        Some(e) => JsonValue::Str(e.to_canonical_string()),
                        None => JsonValue::Null,
                    },
                ),
                (
                    "domain_expr",
                    match &g.domain_expr {
                        Some(e) => JsonValue::Str(e.to_canonical_string()),
                        None => JsonValue::Null,
                    },
                ),
                ("name", JsonValue::Str(g.name.clone())),
                ("noun_type", JsonValue::Str(g.noun_type.clone())),
            ])
        })
        .collect();
    let steps: Vec<JsonValue> = sc
        .steps
        .iter()
        .map(|st| {
            JsonValue::from_entries(vec![
                (
                    "after",
                    JsonValue::Array(st.after.iter().cloned().map(JsonValue::Str).collect()),
                ),
                (
                    "body",
                    JsonValue::Array(st.body.iter().map(stmt_semantic_json).collect()),
                ),
                ("mode", JsonValue::Str(st.mode.as_str().to_string())),
                ("name", JsonValue::Str(st.name.clone())),
            ])
        })
        .collect();
    let emits: Vec<JsonValue> = sc
        .emits
        .iter()
        .map(|(e, _)| JsonValue::Str(e.to_canonical_string()))
        .collect();
    let falsifiers: Vec<JsonValue> = sc
        .falsifiers
        .iter()
        .map(|(e, _)| JsonValue::Str(e.to_canonical_string()))
        .collect();
    JsonValue::from_entries(vec![
        ("emits", JsonValue::Array(emits)),
        ("falsifiers", JsonValue::Array(falsifiers)),
        ("frozen", JsonValue::Bool(sc.frozen)),
        ("givens", JsonValue::Array(givens)),
        ("name", JsonValue::Str(sc.name.clone())),
        ("steps", JsonValue::Array(steps)),
    ])
}

pub fn scope_semantic_sha256(sc: &ScopeDecl) -> String {
    sha256_hex(scope_semantic_json(sc).to_canonical_string().as_bytes())
}

fn stmt_semantic_json(st: &Stmt) -> JsonValue {
    match st {
        Stmt::Quarantine { zone, body, .. } => JsonValue::from_entries(vec![
            (
                "body",
                JsonValue::Array(body.iter().map(stmt_semantic_json).collect()),
            ),
            ("kind", JsonValue::Str("quarantine".to_string())),
            ("zone", JsonValue::Str(zone.clone())),
        ]),
        Stmt::When {
            branches,
            otherwise,
            ..
        } => {
            let brs: Vec<JsonValue> = branches
                .iter()
                .map(|(cond, body, _)| {
                    JsonValue::from_entries(vec![
                        (
                            "body",
                            JsonValue::Array(body.iter().map(stmt_semantic_json).collect()),
                        ),
                        ("cond", JsonValue::Str(cond.to_canonical_string())),
                    ])
                })
                .collect();
            JsonValue::from_entries(vec![
                ("branches", JsonValue::Array(brs)),
                ("kind", JsonValue::Str("when".to_string())),
                (
                    "otherwise",
                    match otherwise {
                        Some(ob) => JsonValue::Array(ob.iter().map(stmt_semantic_json).collect()),
                        None => JsonValue::Null,
                    },
                ),
            ])
        }
        Stmt::ForEach {
            noun_type,
            var,
            bounded,
            iter,
            max_bound,
            body,
            otherwise_hold,
            ..
        } => JsonValue::from_entries(vec![
            (
                "body",
                JsonValue::Array(body.iter().map(stmt_semantic_json).collect()),
            ),
            ("bounded", JsonValue::Bool(*bounded)),
            ("iter", JsonValue::Str(iter.to_canonical_string())),
            ("kind", JsonValue::Str("for_each".to_string())),
            (
                "max_bound",
                match max_bound {
                    Some(n) => JsonValue::Int(*n),
                    None => JsonValue::Null,
                },
            ),
            (
                "noun_type",
                match noun_type {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "otherwise_hold",
                match otherwise_hold {
                    Some((code, carrying)) => JsonValue::from_entries(vec![
                        (
                            "carrying",
                            match carrying {
                                Some(c) => JsonValue::Str(c.to_canonical_string()),
                                None => JsonValue::Null,
                            },
                        ),
                        ("code", JsonValue::Str(code.clone())),
                    ]),
                    None => JsonValue::Null,
                },
            ),
            ("var", JsonValue::Str(var.clone())),
        ]),
        Stmt::WhileLoop { cond, body, .. } => JsonValue::from_entries(vec![
            (
                "body",
                JsonValue::Array(body.iter().map(stmt_semantic_json).collect()),
            ),
            ("cond", JsonValue::Str(cond.to_canonical_string())),
            ("kind", JsonValue::Str("while".to_string())),
        ]),
        Stmt::Hold { code, carrying, .. } => JsonValue::from_entries(vec![
            (
                "carrying",
                match carrying {
                    Some(c) => JsonValue::Str(c.to_canonical_string()),
                    None => JsonValue::Null,
                },
            ),
            ("code", JsonValue::Str(code.clone())),
            ("kind", JsonValue::Str("hold".to_string())),
        ]),
        Stmt::ActionChain { clauses, .. } => {
            let cls: Vec<JsonValue> = clauses
                .iter()
                .map(|(join, cl)| {
                    let preps: Vec<JsonValue> = cl
                        .prepositions
                        .iter()
                        .map(|(p, a)| {
                            JsonValue::Array(vec![
                                JsonValue::Str(p.clone()),
                                JsonValue::Str(a.to_canonical_string()),
                            ])
                        })
                        .collect();
                    let yields: Vec<JsonValue> = cl
                        .yields
                        .iter()
                        .map(|b| {
                            JsonValue::from_entries(vec![
                                (
                                    "adjectives",
                                    JsonValue::Array(
                                        b.adjectives.iter().cloned().map(JsonValue::Str).collect(),
                                    ),
                                ),
                                ("name", JsonValue::Str(b.name.clone())),
                                ("noun_type", JsonValue::Str(b.noun_type.clone())),
                            ])
                        })
                        .collect();
                    JsonValue::from_entries(vec![
                        (
                            "adverbs",
                            JsonValue::Array(
                                cl.adverbs.iter().cloned().map(JsonValue::Str).collect(),
                            ),
                        ),
                        (
                            "direct_object",
                            match &cl.direct_object {
                                Some(e) => JsonValue::Str(e.to_canonical_string()),
                                None => JsonValue::Null,
                            },
                        ),
                        ("join", JsonValue::Str(join.as_str().to_string())),
                        (
                            "otherwise_hold",
                            match &cl.otherwise_hold {
                                Some((code, carrying)) => JsonValue::from_entries(vec![
                                    (
                                        "carrying",
                                        match carrying {
                                            Some(c) => JsonValue::Str(c.to_canonical_string()),
                                            None => JsonValue::Null,
                                        },
                                    ),
                                    ("code", JsonValue::Str(code.clone())),
                                ]),
                                None => JsonValue::Null,
                            },
                        ),
                        ("prepositions", JsonValue::Array(preps)),
                        ("verb", JsonValue::Str(cl.verb.clone())),
                        ("yields", JsonValue::Array(yields)),
                    ])
                })
                .collect();
            JsonValue::from_entries(vec![
                ("clauses", JsonValue::Array(cls)),
                ("kind", JsonValue::Str("action_chain".to_string())),
            ])
        }
    }
}
