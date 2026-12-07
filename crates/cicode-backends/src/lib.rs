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
use cicode_front::ast::ScopeDecl;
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
