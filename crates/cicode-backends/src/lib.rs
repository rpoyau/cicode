#![forbid(unsafe_code)]

pub mod aod_dec;
pub mod dec_cadence;
pub mod dec_markov;
pub mod jit;
pub mod markov_analysis;
pub mod native_manual;
pub mod prompt;
pub mod uow;

use std::collections::{BTreeMap, BTreeSet};

use cicode_core::dag::CiDag;
use cicode_core::json::JsonValue;
use cicode_front::ast::{BinaryOp, Expr, ScopeDecl, StepDecl, UnaryOp};
use cicode_front::compact_manual::CompactCatalog;
use cicode_graph::render::{to_dot, to_mermaid};

use crate::dec_markov::MarkovLoweringParams;
use crate::jit::{emit_dec_pure, scope_has_foundation_null};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Prompt,
    Uow,
    AodDec,
    DecNativeManual,
    DecMarkov,
    DecCadence,
    DecTimeline,
    DecPure,
    Mermaid,
    Dot,
    DagJson,
}

impl Target {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "prompt" => Ok(Self::Prompt),
            "uow" => Ok(Self::Uow),
            "aod-dec" | "dec" => Ok(Self::AodDec),
            "dec-native-manual" => Ok(Self::DecNativeManual),
            "dec-markov" => Ok(Self::DecMarkov),
            "dec-cadence" => Ok(Self::DecCadence),
            "dec-timeline" => Ok(Self::DecTimeline),
            "dec-pure" => Ok(Self::DecPure),
            "mermaid" => Ok(Self::Mermaid),
            "dot" => Ok(Self::Dot),
            "dag" | "json" => Ok(Self::DagJson),
            other => Err(format!(
                "Unknown compile target '{}'; expected one of: prompt, uow, aod-dec, dec-native-manual, dec-markov, dec-cadence, dec-timeline, dec-pure, mermaid, dot, dag.",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Uow => "uow",
            Self::AodDec => "aod-dec",
            Self::DecNativeManual => "dec-native-manual",
            Self::DecMarkov => "dec-markov",
            Self::DecCadence => "dec-cadence",
            Self::DecTimeline => "dec-timeline",
            Self::DecPure => "dec-pure",
            Self::Mermaid => "mermaid",
            Self::Dot => "dot",
            Self::DagJson => "dag",
        }
    }

    pub fn is_jit_executable(self) -> bool {
        matches!(
            self,
            Self::DecNativeManual
                | Self::DecMarkov
                | Self::DecCadence
                | Self::DecTimeline
                | Self::DecPure
        )
    }
}

pub struct CompileContext<'a> {
    pub catalog: Option<&'a CompactCatalog>,
    pub markov_params: Option<&'a MarkovLoweringParams>,
    pub imported_declarations: &'a BTreeMap<String, JsonValue>,
}

/// Lowers a converged `CiDag` deterministically to the requested target implementation.
pub fn compile_dag(dag: &CiDag, target: Target) -> Result<String, String> {
    compile_scope(dag, None, target)
}

/// Lowers a converged `CiDag` (with optional full `ScopeDecl` AST for deep expression/statement lowering).
pub fn compile_scope(
    dag: &CiDag,
    scope_ast: Option<&ScopeDecl>,
    target: Target,
) -> Result<String, String> {
    let empty_imports = BTreeMap::new();
    let ctx = CompileContext {
        catalog: None,
        markov_params: None,
        imported_declarations: &empty_imports,
    };
    compile_scope_with_context(dag, scope_ast, target, &ctx)
}

pub fn compile_scope_with_context(
    dag: &CiDag,
    scope_ast: Option<&ScopeDecl>,
    target: Target,
    ctx: &CompileContext<'_>,
) -> Result<String, String> {
    if !dag.rubric.is_converged() {
        return Err(format!(
            "Refusing to compile unconverged CiDag '{}' (rubric={} != 11111111).",
            dag.scope,
            dag.rubric.to_bitstring()
        ));
    }
    if matches!(
        target,
        Target::AodDec
            | Target::DecNativeManual
            | Target::DecMarkov
            | Target::DecCadence
            | Target::DecTimeline
            | Target::DecPure
    ) {
        if let Some(sc) = scope_ast {
            if scope_has_foundation_null(sc) {
                return Err(
                    "IllicitNullInfinityCoercion: foundational Null / ∞ cannot be lowered to numeric D.E.C."
                        .to_string(),
                );
            }
        }
    }
    Ok(match target {
        Target::Prompt => prompt::emit_prompt(dag),
        Target::Uow => uow::emit_uow_bundle(dag),
        Target::AodDec => aod_dec::emit_aod_dec(dag, scope_ast),
        Target::DecNativeManual => {
            let scope = scope_ast.ok_or("dec-native-manual requires the checked source AST")?;
            if let Some(cat) = ctx.catalog {
                native_manual::emit_with_catalog(dag, scope, cat)?
            } else {
                native_manual::emit(dag, scope)?
            }
        }
        Target::DecMarkov => {
            let scope = scope_ast.ok_or("dec-markov requires the checked source AST")?;
            let default_params = MarkovLoweringParams::default();
            let params = ctx.markov_params.unwrap_or(&default_params);
            dec_markov::emit_dec_markov(dag, scope, params)?
        }
        Target::DecCadence => {
            let scope = scope_ast.ok_or("dec-cadence requires the checked source AST")?;
            dec_cadence::emit_dec_cadence(dag, scope, ctx.imported_declarations)?
        }
        Target::DecTimeline => {
            let scope = scope_ast.ok_or("dec-timeline requires the checked source AST")?;
            dec_cadence::emit_dec_timeline(dag, scope)?
        }
        Target::DecPure => {
            let scope = scope_ast.ok_or("dec-pure requires the checked source AST")?;
            emit_dec_pure(dag, scope)?
        }
        Target::Mermaid => to_mermaid(dag),
        Target::Dot => to_dot(dag),
        Target::DagJson => dag.to_json().to_pretty_string(),
    })
}

/// Fail-closed signed exact-integer constant evaluator for premise & window extraction.
pub(crate) fn eval_const_i128_in_scope(
    expr: &Expr,
    scope: Option<&ScopeDecl>,
    depth: usize,
) -> Result<i128, String> {
    if depth > 16 {
        return Err("cyclic constant premise reference".to_string());
    }
    match expr {
        Expr::Int(n) => Ok(*n),
        Expr::Unary {
            op: UnaryOp::Neg,
            operand,
        } => eval_const_i128_in_scope(operand, scope, depth + 1)?
            .checked_neg()
            .ok_or_else(|| "integer constant negation overflow".to_string()),
        Expr::Binary { op, left, right } => {
            let l = eval_const_i128_in_scope(left, scope, depth + 1)?;
            let r = eval_const_i128_in_scope(right, scope, depth + 1)?;
            match op {
                BinaryOp::Add => l
                    .checked_add(r)
                    .ok_or_else(|| "integer constant addition overflow".to_string()),
                BinaryOp::Sub => l
                    .checked_sub(r)
                    .ok_or_else(|| "integer constant subtraction overflow".to_string()),
                BinaryOp::Mul => l
                    .checked_mul(r)
                    .ok_or_else(|| "integer constant multiplication overflow".to_string()),
                BinaryOp::Div => {
                    if r == 0 {
                        Err("division by zero in integer constant premise".to_string())
                    } else if l % r != 0 {
                        Err(format!(
                            "non-integer rational '{}/{}' in integer constant premise",
                            l, r
                        ))
                    } else {
                        l.checked_div(r)
                            .ok_or_else(|| "integer constant division overflow".to_string())
                    }
                }
                _ => Err(format!(
                    "expected exact integer constant expression, got '{}'",
                    expr.to_canonical_string()
                )),
            }
        }
        Expr::Ident(name) => {
            let sc = scope.ok_or_else(|| format!("unresolved constant identifier '{}'", name))?;
            let g = sc
                .givens
                .iter()
                .chain(sc.midstream_givens.iter())
                .find(|g| g.name == *name)
                .ok_or_else(|| format!("unknown premise '{}'", name))?;
            let def = g
                .default_expr
                .as_ref()
                .ok_or_else(|| format!("premise '{}' requires a concrete integer value", name))?;
            eval_const_i128_in_scope(def, scope, depth + 1)
        }
        _ => Err(format!(
            "expected exact integer constant expression, got '{}'",
            expr.to_canonical_string()
        )),
    }
}

pub(crate) fn eval_const_window_in_scope(
    expr: &Expr,
    scope: Option<&ScopeDecl>,
    depth: usize,
) -> Result<(i128, i128), String> {
    if depth > 16 {
        return Err("cyclic window premise reference".to_string());
    }
    match expr {
        Expr::Window { start, end } => {
            let lo = eval_const_i128_in_scope(start, scope, depth + 1)?;
            let hi = eval_const_i128_in_scope(end, scope, depth + 1)?;
            Ok((lo, hi))
        }
        Expr::Ident(name) => {
            let sc = scope.ok_or_else(|| format!("unknown window premise '{}'", name))?;
            let g = sc
                .givens
                .iter()
                .chain(sc.midstream_givens.iter())
                .find(|g| g.name == *name)
                .ok_or_else(|| format!("unknown window premise '{}'", name))?;
            let def = g.default_expr.as_ref().ok_or_else(|| {
                format!(
                    "window premise '{}' requires concrete (lo, hi] bounds",
                    name
                )
            })?;
            eval_const_window_in_scope(def, scope, depth + 1)
        }
        _ => Err(format!(
            "expected half-open window literal (lo, hi], got '{}'",
            expr.to_canonical_string()
        )),
    }
}

pub(crate) fn eval_const_int_list_in_scope(
    expr: &Expr,
    scope: Option<&ScopeDecl>,
    depth: usize,
) -> Result<Vec<i128>, String> {
    if depth > 16 {
        return Err("cyclic list premise reference".to_string());
    }
    match expr {
        Expr::List(xs) => xs
            .iter()
            .map(|x| eval_const_i128_in_scope(x, scope, depth + 1))
            .collect(),
        Expr::Ident(name) => {
            let sc = scope.ok_or_else(|| format!("unknown list premise '{}'", name))?;
            let g = sc
                .givens
                .iter()
                .chain(sc.midstream_givens.iter())
                .find(|g| g.name == *name)
                .ok_or_else(|| format!("unknown list premise '{}'", name))?;
            let def = g.default_expr.as_ref().ok_or_else(|| {
                format!("list premise '{}' requires concrete [...] elements", name)
            })?;
            eval_const_int_list_in_scope(def, scope, depth + 1)
        }
        _ => Err(format!(
            "expected integer list literal, got '{}'",
            expr.to_canonical_string()
        )),
    }
}

/// Escapes `\r` and `\n` so header metadata interpolated into `# ...` D.E.C. comments can never inject code lines.
pub(crate) fn sanitize_dec_comment(s: &str) -> String {
    s.replace('\r', "\\r").replace('\n', "\\n")
}

/// Validates a non-empty ASCII D.E.C. identifier `[A-Za-z_][A-Za-z0-9_]*`
/// (excluding `_` discard pattern, all `dec.dec` lexer keywords, and banned legacy boolean identifiers).
pub fn is_valid_dec_ident(s: &str) -> bool {
    if matches!(
        s,
        "_" | "dec"
            | "let"
            | "use"
            | "struct"
            | "enum"
            | "const"
            | "assert"
            | "emit"
            | "where"
            | "return"
            | "and"
            | "or"
            | "not"
            | "true"
            | "false"
            | "with"
    ) {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DomainSeqKind {
    List,
    Tuple,
    Set,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DomainPureVal {
    Num(String),
    Text(String),
    Window { lo: String, hi: String },
    NumSeq(DomainSeqKind, Vec<String>),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DomainPureEnv {
    pub vars: BTreeMap<String, DomainPureVal>,
    pub fields: BTreeMap<(String, String), DomainPureVal>,
}

fn escape_domain_dec_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

/// Validates every `given` identifier in `scope` against `is_valid_dec_ident` and seeds `DomainPureEnv`
/// with all concrete pure constant `given` defaults.
pub(crate) fn build_domain_pure_env(
    scope: &ScopeDecl,
    backend_name: &str,
) -> Result<DomainPureEnv, String> {
    let mut env = DomainPureEnv::default();
    for g in scope.givens.iter().chain(scope.midstream_givens.iter()) {
        if !is_valid_dec_ident(&g.name) || crate::jit::is_reserved_cicode_ident(&g.name) {
            return Err(format!(
                "line {}: identifier '{}' is not a valid non-reserved D.E.C. identifier in {} lowering",
                g.line, g.name, backend_name
            ));
        }
        if let Some(def) = &g.default_expr {
            if let Ok(val) = lower_domain_expr(def, &env) {
                env.vars.insert(g.name.clone(), val);
            }
        }
    }
    Ok(env)
}

pub(crate) fn lower_domain_expr(expr: &Expr, env: &DomainPureEnv) -> Result<DomainPureVal, String> {
    match expr {
        Expr::FoundationNull => {
            Err("IllicitNullInfinityCoercion: Null / ∞ cannot be coerced to num".to_string())
        }
        Expr::Null => Err("null sentinel cannot be lowered to pure-num D.E.C.".to_string()),
        Expr::Anchor00_8 | Expr::ScopeB0 => {
            Err("OntologicalCategoryMismatch: anchor/scope token is not numeric".to_string())
        }
        Expr::Hinge0H => Ok(DomainPureVal::Num("0_H".to_string())),
        Expr::Dwell0D => Ok(DomainPureVal::Num("0_D".to_string())),
        Expr::Vertex0000 => Ok(DomainPureVal::Num("0".to_string())),
        Expr::Bool(b) => Ok(DomainPureVal::Num(if *b { "1" } else { "0" }.to_string())),
        Expr::Int(n) => Ok(DomainPureVal::Num(n.to_string())),
        Expr::Str(s) => Ok(DomainPureVal::Text(format!(
            "\"{}\"",
            escape_domain_dec_str(s)
        ))),
        Expr::Ident(id) => {
            if !is_valid_dec_ident(id) || crate::jit::is_reserved_cicode_ident(id) {
                return Err(format!(
                    "identifier '{}' is not a valid non-reserved D.E.C. identifier",
                    id
                ));
            }
            env.vars.get(id).cloned().ok_or_else(|| {
                format!(
                    "unbound or symbolic identifier '{}' cannot be lowered to pure-num D.E.C.",
                    id
                )
            })
        }
        Expr::Field { base, field } => {
            if let Expr::Ident(base_id) = base.as_ref() {
                if let Some(mapped) = env.fields.get(&(base_id.clone(), field.clone())) {
                    return Ok(mapped.clone());
                }
            }
            match lower_domain_expr(base, env)? {
                DomainPureVal::Window { lo, hi } => match field.as_str() {
                    "start" => Ok(DomainPureVal::Num(lo)),
                    "end" => Ok(DomainPureVal::Num(hi)),
                    _ => Err(format!("unsupported window field '.{}'", field)),
                },
                _ => Err(format!(
                    "symbolic or record field access '.{}' is unsupported in domain D.E.C. lowering",
                    field
                )),
            }
        }
        Expr::Window { start, end } => {
            let DomainPureVal::Num(lo) = lower_domain_expr(start, env)? else {
                return Err("window start must be numeric".to_string());
            };
            let DomainPureVal::Num(hi) = lower_domain_expr(end, env)? else {
                return Err("window end must be numeric".to_string());
            };
            Ok(DomainPureVal::Window { lo, hi })
        }
        Expr::List(items) | Expr::Tuple(items) | Expr::Set(items) => {
            let kind = match expr {
                Expr::List(_) => DomainSeqKind::List,
                Expr::Tuple(_) => DomainSeqKind::Tuple,
                Expr::Set(_) => DomainSeqKind::Set,
                _ => unreachable!(),
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let DomainPureVal::Num(v) = lower_domain_expr(item, env)? else {
                    return Err(
                        "non-numeric sequence element is unsupported in domain D.E.C. lowering"
                            .to_string(),
                    );
                };
                out.push(v);
            }
            Ok(DomainPureVal::NumSeq(kind, out))
        }
        Expr::Unary { op, operand } => {
            let DomainPureVal::Num(inner) = lower_domain_expr(operand, env)? else {
                return Err("unary operator requires numeric/boolean operand".to_string());
            };
            match op {
                UnaryOp::Neg => Ok(DomainPureVal::Num(format!("(-({}))", inner))),
                UnaryOp::Not => Ok(DomainPureVal::Num(format!("(not ({}))", inner))),
            }
        }
        Expr::Binary { op, left, right } => match op {
            BinaryOp::In => {
                Err("'in' membership operator is unsupported in D.E.C. lowering".to_string())
            }
            BinaryOp::Eq | BinaryOp::NotEq => {
                let lv = lower_domain_expr(left, env)?;
                let rv = lower_domain_expr(right, env)?;
                match (lv, rv) {
                    (DomainPureVal::Num(l), DomainPureVal::Num(r))
                    | (DomainPureVal::Text(l), DomainPureVal::Text(r)) => {
                        Ok(DomainPureVal::Num(format!("({} {} {})", l, op.as_str(), r)))
                    }
                    (
                        DomainPureVal::Window { lo: l0, hi: h0 },
                        DomainPureVal::Window { lo: l1, hi: h1 },
                    ) => {
                        let eq_s = format!("(({} == {}) and ({} == {}))", l0, l1, h0, h1);
                        if *op == BinaryOp::Eq {
                            Ok(DomainPureVal::Num(eq_s))
                        } else {
                            Ok(DomainPureVal::Num(format!("(not {})", eq_s)))
                        }
                    }
                    (DomainPureVal::NumSeq(k0, xs), DomainPureVal::NumSeq(k1, ys)) if k0 == k1 => {
                        let eq_s = if xs.len() != ys.len() {
                            "(0 == 1)".to_string()
                        } else if xs.is_empty() {
                            "(1 == 1)".to_string()
                        } else {
                            let parts: Vec<String> = xs
                                .iter()
                                .zip(ys.iter())
                                .map(|(a, b)| format!("({} == {})", a, b))
                                .collect();
                            format!("({})", parts.join(" and "))
                        };
                        if *op == BinaryOp::Eq {
                            Ok(DomainPureVal::Num(eq_s))
                        } else {
                            Ok(DomainPureVal::Num(format!("(not {})", eq_s)))
                        }
                    }
                    _ => Err(
                        "incompatible operand types for equality comparison in D.E.C. lowering"
                            .to_string(),
                    ),
                }
            }
            BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::Div
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
            | BinaryOp::And
            | BinaryOp::Or => {
                let DomainPureVal::Num(l) = lower_domain_expr(left, env)? else {
                    return Err(format!(
                        "operator '{}' requires numeric/boolean left operand",
                        op.as_str()
                    ));
                };
                let DomainPureVal::Num(r) = lower_domain_expr(right, env)? else {
                    return Err(format!(
                        "operator '{}' requires numeric/boolean right operand",
                        op.as_str()
                    ));
                };
                Ok(DomainPureVal::Num(format!("({} {} {})", l, op.as_str(), r)))
            }
        },
        Expr::Call { callee, .. } => Err(format!(
            "uninterpreted function call '{}()' is unsupported in domain D.E.C. lowering",
            callee
        )),
    }
}

pub(crate) fn lower_domain_bool_expr(expr: &Expr, env: &DomainPureEnv) -> Result<String, String> {
    match lower_domain_expr(expr, env)? {
        DomainPureVal::Num(s) => Ok(s),
        _ => Err(format!(
            "condition '{}' must evaluate to boolean/numeric in D.E.C. lowering",
            expr.to_canonical_string()
        )),
    }
}

/// Returns `true` if `sym` collides with `dec.dec` top-level entry/type names (`main`, `num`),
/// `_cicode_*` / `__cicode_*` / `__Cicode*` / `__dec_jit_*` generated or internal symbols,
/// backend-imported stdlib symbols, or any `dec.dec` builtin call intrinsic (`dec.dec:6515-6909`).
pub fn is_reserved_adapter_symbol(sym: &str) -> bool {
    sym.starts_with("__dec_jit_")
        || crate::jit::is_reserved_cicode_ident(sym)
        || matches!(
            sym,
            "main"
                | "num"
                | "exit_process"
                | "join_text"
                | "propagate_q4_full_state"
                | "q4_flip_axis"
                | "q4_hamming"
                | "q4_shell_bin_mass"
                | "q4_state_code"
                | "q4_state_mass"
                | "Q4Setup"
                | "Q4Dist"
                | "len"
                | "mux"
                | "sgn"
                | "abs"
                | "min"
                | "max"
                | "push"
                | "gate"
                | "walk"
                | "fold"
                | "each"
                | "slice"
                | "select"
                | "concat"
                | "set_at"
                | "settle"
                | "i32_le_nums"
                | "u32_le_nums"
                | "i64_le_nums"
                | "u16_le_nums"
                | "cli_args"
                | "read_file"
                | "write_executable_elf"
                | "range_seq"
                | "num_part"
                | "den_part"
                | "has_hinge"
                | "structural_eq"
                | "barrier_add"
                | "trit_shift"
                | "trit_lane"
                | "write_file"
                | "write_stdout"
                | "read_stdin"
                | "num_to_text"
                | "sha256_hex"
                | "exec_capture"
                | "exec_status"
                | "accept_stream"
                | "connect_stream"
                | "read_stream_line"
                | "write_stream_all"
                | "read_stream_frame"
                | "write_stream_frame"
                | "arena_used"
                | "arena_mark"
                | "arena_reset"
        )
}

/// Validates and splits `adapter_entry = "local::<module>[::<submodule>...]::symbol"` fail-closed.
pub(crate) fn parse_local_adapter_entry(spec: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = spec.split("::").collect();
    if parts.len() >= 3
        && parts[0] == "local"
        && parts[1..].iter().all(|seg| is_valid_dec_ident(seg))
        && !parts
            .last()
            .is_some_and(|sym| is_reserved_adapter_symbol(sym))
    {
        let module = parts[1..parts.len() - 1].join("::");
        let sym = parts[parts.len() - 1].to_string();
        Ok((module, sym))
    } else {
        Err(format!(
            "invalid adapter_entry '{}'; expected 'local::<module>::<fn>' with valid non-reserved ASCII D.E.C. identifiers",
            spec
        ))
    }
}

/// Resolves `scope.steps` strictly in `dag.nodes` canonical topological order, failing closed on any mismatch or cycle.
pub(crate) fn ordered_scope_steps<'a>(
    dag: &CiDag,
    scope: &'a ScopeDecl,
) -> Result<Vec<&'a StepDecl>, String> {
    let mut step_map: BTreeMap<&str, &'a StepDecl> = BTreeMap::new();
    for st in &scope.steps {
        if step_map.insert(st.name.as_str(), st).is_some() {
            return Err(format!(
                "duplicate step '{}' in scope '{}'",
                st.name, scope.name
            ));
        }
    }
    if dag.nodes.len() != step_map.len() {
        return Err(format!(
            "CiDag node count ({}) does not match AST step count ({}) for scope '{}'",
            dag.nodes.len(),
            step_map.len(),
            scope.name
        ));
    }
    let mut ordered = Vec::with_capacity(dag.nodes.len());
    let mut visited = BTreeSet::new();
    for node in &dag.nodes {
        let Some(st) = step_map.remove(node.id.as_str()) else {
            return Err(format!(
                "CiDag node '{}' missing or duplicated in AST steps for scope '{}'",
                node.id, scope.name
            ));
        };
        for dep in st
            .after
            .iter()
            .chain(node.depends_on_order.iter())
            .chain(node.depends_on_data.iter())
        {
            if dep != &st.name && !visited.contains(dep.as_str()) {
                return Err(format!(
                    "topological DAG violation in scope '{}': step '{}' depends on unlowered step '{}'",
                    scope.name, st.name, dep
                ));
            }
        }
        visited.insert(st.name.as_str());
        ordered.push(st);
    }
    Ok(ordered)
}
