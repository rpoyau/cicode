#![forbid(unsafe_code)]

pub mod aod_dec;
pub mod dec_cadence;
pub mod dec_markov;
pub mod jit;
pub mod markov_analysis;
pub mod native_manual;
pub mod prompt;
pub mod uow;

use std::collections::BTreeMap;

use cicode_core::dag::CiDag;
use cicode_core::json::JsonValue;
use cicode_front::ast::{BinaryOp, Expr, ScopeDecl, UnaryOp};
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
