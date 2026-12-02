#![forbid(unsafe_code)]

pub mod aod_dec;
pub mod prompt;
pub mod uow;

use cicode_core::dag::CiDag;
use cicode_front::ast::ScopeDecl;
use cicode_graph::render::{to_dot, to_mermaid};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Prompt,
    Uow,
    AodDec,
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
            "mermaid" => Ok(Self::Mermaid),
            "dot" => Ok(Self::Dot),
            "dag" | "json" => Ok(Self::DagJson),
            other => Err(format!(
                "Unknown compile target '{}'; expected one of: prompt, uow, aod-dec, mermaid, dot, dag.",
                other
            )),
        }
    }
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
    if !dag.rubric.is_converged() {
        return Err(format!(
            "Refusing to compile unconverged CiDag '{}' (rubric={} != 11111111).",
            dag.scope,
            dag.rubric.to_bitstring()
        ));
    }
    Ok(match target {
        Target::Prompt => prompt::emit_prompt(dag),
        Target::Uow => uow::emit_uow_bundle(dag),
        Target::AodDec => aod_dec::emit_aod_dec(dag, scope_ast),
        Target::Mermaid => to_mermaid(dag),
        Target::Dot => to_dot(dag),
        Target::DagJson => dag.to_json().to_pretty_string(),
    })
}
