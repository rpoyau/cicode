//! Specialization of frozen manual observations for the existing pure-num compiler.
//! A report is terminal: execute its source-owned view exactly once per ordered emit.
//! Scope metadata alone cannot encode control flow. Inspect the checked AST too.

use cicode_core::dag::{CiDag, StepMode};
use cicode_core::lexicon::LexiconRegistry;
use cicode_front::ast::{
    ActionClause, BinaryOp, ChainJoin, Expr, Program, ScopeDecl, StepDecl, Stmt,
};
use cicode_front::checker::check_source;
use cicode_front::compact_manual::CompactCatalog;
use cicode_front::fmt::format_program;

fn clause(step: &StepDecl) -> Result<&ActionClause, String> {
    if let [Stmt::ActionChain { clauses, .. }] = step.body.as_slice() {
        if let [(ChainJoin::First, action)] = clauses.as_slice() {
            return Ok(action);
        }
    }
    Err(format!("line {}: expected one manual action", step.line))
}

fn setup_test(expr: &Expr, op: BinaryOp, setup: &str) -> bool {
    matches!(expr, Expr::Binary { op: actual, left, right }
        if *actual == op && matches!(&**left, Expr::Ident(id) if id == "setup")
            && matches!(&**right, Expr::Str(id) if id == setup))
}

fn check_admission(step: &StepDecl, setup: &str) -> Result<(), String> {
    let a = clause(step)?;
    if step.name == "admit_setup"
        && step.mode == StepMode::Normal
        && step.after.is_empty()
        && a.verb == "verify"
        && a.adverbs == ["strictly"]
        && a.direct_object
            .as_ref()
            .is_some_and(|e| setup_test(e, BinaryOp::Eq, setup))
        && a.prepositions.is_empty()
        && a.yields.is_empty()
        && matches!(&a.otherwise_hold, Some((code, None)) if code == "HOLD_MANUAL_SETUP")
    {
        Ok(())
    } else {
        Err(format!("line {}: unsupported setup admission", step.line))
    }
}

fn observation<'a>(step: &'a StepDecl, index: usize, predecessor: &str) -> Result<&'a str, String> {
    let a = clause(step)?;
    let result = format!("result_{}", index);
    if step.name == format!("observation_{}", index)
        && step.mode == StepMode::Passive
        && step.after == [predecessor]
        && a.verb == "observe"
        && matches!(&a.direct_object, Some(Expr::Ident(id)) if id == "setup")
        && a.adverbs == ["passively", "without-back-reaction"]
        && a.otherwise_hold.is_none()
        && matches!(a.yields.as_slice(), [b] if b.name == result && b.noun_type == "report" && b.adjectives == ["immutable"])
    {
        if let [(role, Expr::Str(metric))] = a.prepositions.as_slice() {
            if role == "on" {
                return Ok(metric);
            }
        }
    }
    Err(format!(
        "line {}: unsupported observation or dependency",
        step.line
    ))
}

pub(super) fn emit(dag: &CiDag, scope: &ScopeDecl) -> Result<String, String> {
    emit_with_catalog(dag, scope, &CompactCatalog::builtin_manuals())
}

pub fn emit_with_catalog(
    dag: &CiDag,
    scope: &ScopeDecl,
    catalog: &CompactCatalog,
) -> Result<String, String> {
    // The DAG omits structural guards and the library also accepts AST and DAG
    // as separate arguments. Check both against the same pinned core semantics.
    let program = Program {
        use_lexicons: vec![("core".into(), 1)],
        scopes: vec![scope.clone()],
        ..Program::default()
    };
    let registry = LexiconRegistry::with_builtins()?;
    let rebuilt = check_source("<manual-scope>", &format_program(&program), &registry, true);
    if !scope.frozen
        || !rebuilt.rubric.is_converged()
        || !matches!(rebuilt.dags.as_slice(), [d] if d.graph_sha256 == dag.graph_sha256)
        || dag.compute_graph_sha256() != dag.graph_sha256
    {
        return Err(
            "dec-native-manual requires a matching frozen AST and checked core graph".into(),
        );
    }

    let dom = catalog
        .domains
        .values()
        .find(|d| d.scope_name == scope.name)
        .ok_or_else(|| format!("unsupported native manual scope '{}'", scope.name))?;

    // Evaluate the fixed setup before executing any view or publishing D.E.C.
    let [g] = scope.givens.as_slice() else {
        return Err(
            "HOLD_MANUAL_SETUP: frozen setup is absent or differs from the bound producer".into(),
        );
    };
    let Some(Expr::Str(setup_str)) = &g.default_expr else {
        return Err(
            "HOLD_MANUAL_SETUP: frozen setup is absent or differs from the bound producer".into(),
        );
    };
    if g.name != "setup"
        || g.noun_type != "value"
        || g.adjectives != ["immutable"]
        || g.domain_expr.is_some()
        || !scope.midstream_givens.is_empty()
    {
        return Err(
            "HOLD_MANUAL_SETUP: frozen setup is absent or differs from the bound producer".into(),
        );
    }
    let Some(bound_setup) = dom.setups.iter().find(|s| s.binding == *setup_str) else {
        return Err(
            "HOLD_MANUAL_SETUP: frozen setup is absent or differs from the bound producer".into(),
        );
    };
    let module = bound_setup.module.as_str();
    let setup = bound_setup.binding.as_str();

    let Some((admit, observations)) = scope.steps.split_first() else {
        return Err("missing manual setup admission".into());
    };
    check_admission(admit, setup)?;
    if !matches!(scope.falsifiers.as_slice(), [(e, _)] if setup_test(e, BinaryOp::NotEq, setup))
        || observations.is_empty()
        || scope.emits.len() != observations.len()
    {
        return Err(
            "expected the bound setup falsifier and one ordered emit per observation".into(),
        );
    }
    if !module.split("::").all(crate::is_valid_dec_ident) {
        return Err(format!(
            "invalid D.E.C. module identifier '{}' in dec-native-manual catalog",
            module
        ));
    }
    let mut imports: Vec<String> = Vec::new();
    let mut body = String::new();
    let mut previous = admit.name.as_str();
    for (i, (step, (output, _))) in observations.iter().zip(&scope.emits).enumerate() {
        let index = i + 1;
        let metric = observation(step, index, previous)?;
        let (_, op) = catalog
            .resolve_lowering(&scope.name, setup, metric)
            .map_err(|_| format!("line {}: unbound metric '{metric}' for {setup}", step.line))?;
        if !crate::is_valid_dec_ident(&op) || crate::is_reserved_adapter_symbol(&op) {
            return Err(format!(
                "line {}: invalid D.E.C. operation identifier '{}' in dec-native-manual catalog",
                step.line, op
            ));
        }
        if !matches!(output, Expr::Ident(id) if id == &format!("result_{index}")) {
            return Err(format!(
                "expected emit of result_{index} in observation order"
            ));
        }
        if !imports.contains(&op) {
            imports.push(op.clone());
        }
        body.push_str(&format!("    let _observation_{index} = {op}()\n"));
        previous = &step.name;
    }
    Ok(format!(
        "use local::{module}:\n    {}\n\ndec main() -> ():\n{body}",
        imports.join(", ")
    ))
}
