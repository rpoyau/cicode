use std::collections::BTreeSet;

use cicode_core::dag::StepMode;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub use_lexicons: Vec<(String, usize)>,
    pub use_scopes: Vec<(String, usize)>,
    pub noun_defs: Vec<NounDef>,
    pub scopes: Vec<ScopeDecl>,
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
    Hinge0H,
    Dwell0D,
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

impl Expr {
    pub fn to_canonical_string(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Hinge0H => "0_H".to_string(),
            Self::Dwell0D => "0_D".to_string(),
            Self::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Str(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
            Self::Ident(name) => name.clone(),
            Self::Field { base, field } => format!("{}.{}", base.to_canonical_string(), field),
            Self::Call { callee, args } => {
                let joined: Vec<String> = args.iter().map(Expr::to_canonical_string).collect();
                format!("{}({})", callee, joined.join(", "))
            }
            Self::Tuple(items) => {
                let joined: Vec<String> = items.iter().map(Expr::to_canonical_string).collect();
                format!("({})", joined.join(", "))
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
                format!("({}, {}]", start.to_canonical_string(), end.to_canonical_string())
            }
            Self::Unary { op, operand } => match op {
                UnaryOp::Neg => format!("-{}", operand.to_canonical_string()),
                UnaryOp::Not => format!("not {}", operand.to_canonical_string()),
            },
            Self::Binary { op, left, right } => {
                let l = match left.as_ref() {
                    Self::Binary { .. } => format!("({})", left.to_canonical_string()),
                    _ => left.to_canonical_string(),
                };
                let r = match right.as_ref() {
                    Self::Binary { .. } => format!("({})", right.to_canonical_string()),
                    _ => right.to_canonical_string(),
                };
                format!("{} {} {}", l, op.as_str(), r)
            }
        }
    }

    pub fn collect_root_idents(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::Null | Self::Hinge0H | Self::Dwell0D | Self::Bool(_) | Self::Int(_) | Self::Str(_) => {}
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
}
