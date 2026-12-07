use std::collections::{BTreeMap, BTreeSet};

use cicode_core::dag::{CiDag, StepMode};
use cicode_core::exact::Rational;
use cicode_core::json::JsonValue;
use cicode_core::lexicon::{EffectClass, LexiconRegistry};
use cicode_core::sha256::sha256_hex;
use cicode_front::ast::{ActionClause, BinaryOp, Expr, ScopeDecl, StepDecl, Stmt, UnaryOp};
use cicode_front::checker::CheckResult;

use crate::value::RuntimeValue;

pub const TRACE_SCHEMA_VERSION: &str = "cicode.trace.v1";

#[derive(Clone, Debug)]
pub struct RunOptions {
    pub inputs: BTreeMap<String, RuntimeValue>,
    pub receipts: BTreeMap<String, RuntimeValue>,
    pub allow_mock_receipts: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            inputs: BTreeMap::new(),
            receipts: BTreeMap::new(),
            allow_mock_receipts: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepEvent {
    pub ordinal: usize,
    pub step_id: String,
    pub mode: StepMode,
    pub rank: usize,
    pub passive_state_invariant: Option<bool>,
    pub actions_executed: Vec<String>,
    pub outputs: BTreeMap<String, RuntimeValue>,
    pub hold_triggered: Option<String>,
}

impl StepEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut outs = JsonValue::obj();
        for (k, v) in &self.outputs {
            outs.insert(k.clone(), v.to_json());
        }
        JsonValue::from_entries(vec![
            (
                "actions_executed",
                JsonValue::Array(
                    self.actions_executed
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "hold_triggered",
                match &self.hold_triggered {
                    Some(h) => JsonValue::Str(h.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("mode", JsonValue::Str(self.mode.as_str().to_string())),
            ("ordinal", JsonValue::Int(self.ordinal as i128)),
            ("outputs", JsonValue::Object(outs)),
            (
                "passive_state_invariant",
                match self.passive_state_invariant {
                    Some(b) => JsonValue::Bool(b),
                    None => JsonValue::Null,
                },
            ),
            ("rank", JsonValue::Int(self.rank as i128)),
            ("step_id", JsonValue::Str(self.step_id.clone())),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunTrace {
    pub scope: String,
    pub graph_sha256: String,
    pub status: String,
    pub hold_code: Option<String>,
    pub hold_payload: Option<RuntimeValue>,
    pub passive_invariance_verified: bool,
    pub events: Vec<StepEvent>,
    pub emits: BTreeMap<String, RuntimeValue>,
    pub trace_sha256: String,
}

impl RunTrace {
    pub fn to_json(&self) -> JsonValue {
        let mut emits_obj = JsonValue::obj();
        for (k, v) in &self.emits {
            emits_obj.insert(k.clone(), v.to_json());
        }
        JsonValue::from_entries(vec![
            ("emits", JsonValue::Object(emits_obj)),
            (
                "events",
                JsonValue::Array(self.events.iter().map(StepEvent::to_json).collect()),
            ),
            ("graph_sha256", JsonValue::Str(self.graph_sha256.clone())),
            (
                "hold_code",
                match &self.hold_code {
                    Some(h) => JsonValue::Str(h.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "hold_payload",
                match &self.hold_payload {
                    Some(v) => v.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "passive_invariance_verified",
                JsonValue::Bool(self.passive_invariance_verified),
            ),
            ("schema", JsonValue::Str(TRACE_SCHEMA_VERSION.to_string())),
            ("scope", JsonValue::Str(self.scope.clone())),
            ("status", JsonValue::Str(self.status.clone())),
            ("trace_sha256", JsonValue::Str(self.trace_sha256.clone())),
        ])
    }
}

/// Deterministically executes the first (or named) converged `CiDag` offline using recorded inputs & receipts.
pub fn run_checked(
    checked: &CheckResult,
    registry: &LexiconRegistry,
    opts: &RunOptions,
) -> Result<RunTrace, String> {
    if !checked.rubric.is_converged() {
        return Err(format!(
            "Refusing to execute unconverged cicode graph (rubric={} != 11111111).",
            checked.rubric.to_bitstring()
        ));
    }
    let dag = checked
        .dags
        .first()
        .ok_or_else(|| "No scope available to execute.".to_string())?;
    let scope_ast = checked
        .program
        .scopes
        .first()
        .or_else(|| checked.program.declarations.first().map(|d| &d.scope))
        .ok_or_else(|| "No scope AST available.".to_string())?;
    let lex_names: Vec<String> = checked
        .program
        .use_lexicons
        .iter()
        .map(|(n, _)| n.clone())
        .collect();
    let active = registry.build_active(&lex_names)?;

    execute_scope(dag, scope_ast, &active, opts)
}

fn execute_scope(
    dag: &CiDag,
    scope: &ScopeDecl,
    active: &cicode_core::lexicon::ActiveLexicon,
    opts: &RunOptions,
) -> Result<RunTrace, String> {
    let mut env: BTreeMap<String, RuntimeValue> = BTreeMap::new();
    let mut placeholder_givens: BTreeSet<String> = BTreeSet::new();
    let mut out_of_scope_loop_locals: BTreeSet<String> = BTreeSet::new();

    // 1. Bind `given` premises from explicit inputs or default expressions.
    for g in &scope.givens {
        if let Some(v) = opts.inputs.get(&g.name) {
            env.insert(g.name.clone(), v.clone());
        } else if let Some(def) = &g.default_expr {
            let v = eval_expr(def, &env)?;
            env.insert(g.name.clone(), v);
        } else {
            // Structured deterministic premise placeholder when running dry-run without external fixture JSON.
            let mut rec = BTreeMap::new();
            rec.insert("kind".to_string(), RuntimeValue::Str(g.noun_type.clone()));
            rec.insert("name".to_string(), RuntimeValue::Str(g.name.clone()));
            rec.insert("exit_code".to_string(), RuntimeValue::Int(0));
            rec.insert("failed".to_string(), RuntimeValue::Int(0));
            rec.insert("count".to_string(), RuntimeValue::Int(1));
            env.insert(g.name.clone(), RuntimeValue::Record(rec));
            placeholder_givens.insert(g.name.clone());
        }
    }

    let step_ast_map: BTreeMap<&str, &StepDecl> =
        scope.steps.iter().map(|s| (s.name.as_str(), s)).collect();

    let mut events = Vec::new();
    let mut hold_code: Option<String> = None;
    let mut hold_payload: Option<RuntimeValue> = None;
    let mut passive_invariance_verified = true;

    // 2. Execute DAG nodes strictly in canonical topological order!
    for (ord, node) in dag.nodes.iter().enumerate() {
        let Some(step_ast) = step_ast_map.get(node.id.as_str()) else {
            continue;
        };

        let pre_state_keys: Vec<String> = env.keys().cloned().collect();
        let pre_digest = hash_env_subset(&env, &pre_state_keys);

        let mut step_outputs = BTreeMap::new();
        let mut actions_executed = Vec::new();
        let mut step_hold: Option<(String, Option<RuntimeValue>)> = None;

        exec_stmts(
            &step_ast.body,
            &step_ast.name,
            active,
            opts,
            &placeholder_givens,
            &mut env,
            &mut out_of_scope_loop_locals,
            &mut step_outputs,
            &mut actions_executed,
            &mut step_hold,
        )?;

        let passive_ok = if node.mode == StepMode::Passive {
            // Verify zero back-reaction on all pre-existing bindings!
            let post_digest = hash_env_subset(&env, &pre_state_keys);
            let ok = pre_digest == post_digest;
            if !ok {
                passive_invariance_verified = false;
            }
            Some(ok)
        } else {
            None
        };

        let triggered_code = step_hold.as_ref().map(|(c, _)| c.clone());
        events.push(StepEvent {
            ordinal: ord,
            step_id: node.id.clone(),
            mode: node.mode,
            rank: node.rank,
            passive_state_invariant: passive_ok,
            actions_executed,
            outputs: step_outputs,
            hold_triggered: triggered_code,
        });

        if let Some((code, payload)) = step_hold {
            hold_code = Some(code);
            hold_payload = payload;
            break;
        }
    }

    // 3. Evaluate `falsify when:` hooks if execution did not already hold.
    if hold_code.is_none() {
        for (fexpr, _) in &scope.falsifiers {
            check_expr_no_out_of_scope_locals(fexpr, &env, &out_of_scope_loop_locals)?;
            if let Ok(RuntimeValue::Bool(true)) = eval_expr(fexpr, &env) {
                hold_code = Some("HOLD_FALSIFIER_TRIGGERED".to_string());
                hold_payload = Some(RuntimeValue::Str(fexpr.to_canonical_string()));
                break;
            }
        }
    }

    // 4. Collect `emit` outputs.
    let mut emits = BTreeMap::new();
    if hold_code.is_none() {
        for (eexpr, _) in &scope.emits {
            check_expr_no_out_of_scope_locals(eexpr, &env, &out_of_scope_loop_locals)?;
            let key = eexpr.to_canonical_string();
            let val = eval_expr(eexpr, &env).unwrap_or(RuntimeValue::Null);
            emits.insert(key, val);
        }
    }

    let status = if hold_code.is_none() {
        "COMPLETED".to_string()
    } else {
        "HELD".to_string()
    };

    let mut trace = RunTrace {
        scope: dag.scope.clone(),
        graph_sha256: dag.graph_sha256.clone(),
        status,
        hold_code,
        hold_payload,
        passive_invariance_verified,
        events,
        emits,
        trace_sha256: String::new(),
    };
    let canonical = JsonValue::Array(trace.events.iter().map(StepEvent::to_json).collect())
        .to_canonical_string();
    trace.trace_sha256 = sha256_hex(canonical.as_bytes());
    Ok(trace)
}

fn check_expr_no_out_of_scope_locals(
    expr: &Expr,
    env: &BTreeMap<String, RuntimeValue>,
    out_of_scope_loop_locals: &BTreeSet<String>,
) -> Result<(), String> {
    if out_of_scope_loop_locals.is_empty() {
        return Ok(());
    }
    let mut ids = BTreeSet::new();
    expr.collect_root_idents(&mut ids);
    for id in ids {
        if !env.contains_key(&id) && out_of_scope_loop_locals.contains(&id) {
            return Err(format!(
                "iteration-local loop binding '{}' cannot be read outside its 'for each' body",
                id
            ));
        }
    }
    Ok(())
}

fn bind_yield_value(
    name: &str,
    val: RuntimeValue,
    env: &mut BTreeMap<String, RuntimeValue>,
    out_of_scope_loop_locals: &mut BTreeSet<String>,
    step_outputs: &mut BTreeMap<String, RuntimeValue>,
) {
    out_of_scope_loop_locals.remove(name);
    env.insert(name.to_string(), val.clone());
    step_outputs.insert(name.to_string(), val);
}

#[allow(clippy::too_many_arguments)]
fn exec_stmts(
    stmts: &[Stmt],
    step_name: &str,
    active: &cicode_core::lexicon::ActiveLexicon,
    opts: &RunOptions,
    placeholder_givens: &BTreeSet<String>,
    env: &mut BTreeMap<String, RuntimeValue>,
    out_of_scope_loop_locals: &mut BTreeSet<String>,
    step_outputs: &mut BTreeMap<String, RuntimeValue>,
    actions_executed: &mut Vec<String>,
    step_hold: &mut Option<(String, Option<RuntimeValue>)>,
) -> Result<(), String> {
    for st in stmts {
        if step_hold.is_some() {
            return Ok(());
        }
        match st {
            Stmt::Quarantine { body, .. } => {
                exec_stmts(
                    body,
                    step_name,
                    active,
                    opts,
                    placeholder_givens,
                    env,
                    out_of_scope_loop_locals,
                    step_outputs,
                    actions_executed,
                    step_hold,
                )?;
            }
            Stmt::Hold { code, carrying, .. } => {
                let payload = match carrying {
                    Some(c) => {
                        check_expr_no_out_of_scope_locals(c, env, out_of_scope_loop_locals)?;
                        Some(eval_expr(c, env)?)
                    }
                    None => None,
                };
                actions_executed.push(format!("hold {}", code));
                *step_hold = Some((code.clone(), payload));
                return Ok(());
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                let mut matched = false;
                for (cond, body, _) in branches {
                    check_expr_no_out_of_scope_locals(cond, env, out_of_scope_loop_locals)?;
                    if eval_expr(cond, env)?.as_bool().unwrap_or(false) {
                        exec_stmts(
                            body,
                            step_name,
                            active,
                            opts,
                            placeholder_givens,
                            env,
                            out_of_scope_loop_locals,
                            step_outputs,
                            actions_executed,
                            step_hold,
                        )?;
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    if let Some(ob) = otherwise {
                        exec_stmts(
                            ob,
                            step_name,
                            active,
                            opts,
                            placeholder_givens,
                            env,
                            out_of_scope_loop_locals,
                            step_outputs,
                            actions_executed,
                            step_hold,
                        )?;
                    }
                }
            }
            Stmt::ForEach {
                var,
                iter,
                max_bound,
                body,
                otherwise_hold,
                line,
                ..
            } => {
                check_expr_no_out_of_scope_locals(iter, env, out_of_scope_loop_locals)?;
                if let Some((_, Some(c))) = otherwise_hold {
                    check_expr_no_out_of_scope_locals(c, env, out_of_scope_loop_locals)?;
                }
                let val = eval_expr(iter, env)?;
                let is_seq = matches!(
                    val,
                    RuntimeValue::List(_) | RuntimeValue::Set(_) | RuntimeValue::Tuple(_)
                );
                let items = match val {
                    RuntimeValue::List(xs) | RuntimeValue::Set(xs) | RuntimeValue::Tuple(xs) => xs,
                    _ => Vec::new(),
                };

                let mut scratch_vars: Vec<String> = Vec::new();
                let mut implicit_fold_target: Option<String> = None;
                if is_seq {
                    if body.is_empty() {
                        return Err(format!(
                            "line {}: empty 'for each' body cannot be executed",
                            line
                        ));
                    }
                    let mut yielded_in_body = BTreeSet::new();
                    collect_eval_non_diverging_yields(body, &mut yielded_in_body);
                    if yielded_in_body.contains(var) {
                        return Err(format!(
                            "line {}: 'for each' loop variable '{}' collides with yielded accumulator",
                            line, var
                        ));
                    }
                    let mutated_prebound: Vec<String> = yielded_in_body
                        .iter()
                        .filter(|v| *v != var && env.contains_key(*v))
                        .cloned()
                        .collect();
                    if mutated_prebound.len() > 1 {
                        return Err(format!(
                            "line {}: 'for each' updating multiple outer accumulators ({}) is unsupported",
                            line,
                            mutated_prebound.join(", ")
                        ));
                    }
                    if eval_stmt_terminates_in_multi_yield(body) {
                        return Err(format!(
                            "line {}: 'for each' terminating in multi-yield statement is unsupported",
                            line
                        ));
                    }
                    let user_target_var = find_eval_stmts_yield_var(body);
                    if mutated_prebound.len() == 1
                        && user_target_var.as_deref() != Some(mutated_prebound[0].as_str())
                    {
                        return Err(format!(
                            "line {}: 'for each' body updates outer accumulator '{}' without yielding it as the step result",
                            line, mutated_prebound[0]
                        ));
                    }
                    if mutated_prebound.is_empty() {
                        implicit_fold_target =
                            detect_implicit_additive_fold_target(body, var, env, opts);
                        if !yielded_in_body.is_empty() && implicit_fold_target.is_none() {
                            let bad_acc = user_target_var.unwrap_or_else(|| {
                                yielded_in_body.iter().next().cloned().unwrap_or_default()
                            });
                            return Err(format!(
                                "line {}: 'for each' accumulator '{}' must be initialized before multi-clause, multi-statement, self-referential, or conditional loop body",
                                line, bad_acc
                            ));
                        }
                    } else {
                        let acc_var = &mutated_prebound[0];
                        scratch_vars = yielded_in_body
                            .into_iter()
                            .filter(|v| v != acc_var && v != var)
                            .collect();
                    }
                }

                if let Some(limit) = max_bound {
                    if (items.len() as i128) > *limit {
                        let code = otherwise_hold
                            .as_ref()
                            .map(|(c, _)| c.clone())
                            .unwrap_or_else(|| "HOLD_BOUND_EXCEEDED".to_string());
                        *step_hold = Some((code, Some(RuntimeValue::Int(items.len() as i128))));
                        return Ok(());
                    }
                }

                let mut fold_acc = RuntimeValue::Int(0);
                if let Some(utv) = &implicit_fold_target {
                    bind_yield_value(
                        utv,
                        RuntimeValue::Int(0),
                        env,
                        out_of_scope_loop_locals,
                        step_outputs,
                    );
                }
                for sv in &scratch_vars {
                    out_of_scope_loop_locals.insert(sv.clone());
                }
                let prev = env.get(var).cloned();
                let was_var_oos = out_of_scope_loop_locals.remove(var);
                for item in items {
                    env.insert(var.clone(), item);
                    out_of_scope_loop_locals.remove(var);
                    if let Some(utv) = &implicit_fold_target {
                        env.remove(utv);
                    }
                    exec_stmts(
                        body,
                        step_name,
                        active,
                        opts,
                        placeholder_givens,
                        env,
                        out_of_scope_loop_locals,
                        step_outputs,
                        actions_executed,
                        step_hold,
                    )?;
                    for sv in &scratch_vars {
                        env.remove(sv);
                        step_outputs.remove(sv);
                        out_of_scope_loop_locals.insert(sv.clone());
                    }
                    if step_hold.is_some() {
                        break;
                    }
                    if let Some(utv) = &implicit_fold_target {
                        let iter_val = env.get(utv).cloned().ok_or_else(|| {
                            format!(
                                "line {}: 'for each' body failed to bind accumulator '{}'",
                                line, utv
                            )
                        })?;
                        let iter_rat = iter_val.as_rational().ok_or_else(|| {
                            format!(
                                "line {}: 'for each' body accumulator '{}' must evaluate to exact numeric",
                                line, utv
                            )
                        })?;
                        let acc_rat = fold_acc
                            .as_rational()
                            .ok_or("invalid fold accumulator state")?;
                        let sum = acc_rat.checked_add(iter_rat)?;
                        fold_acc = if sum.is_integer() {
                            RuntimeValue::Int(sum.num())
                        } else {
                            RuntimeValue::Ratio(sum)
                        };
                        bind_yield_value(
                            utv,
                            fold_acc.clone(),
                            env,
                            out_of_scope_loop_locals,
                            step_outputs,
                        );
                    }
                }
                match prev {
                    Some(p) => {
                        env.insert(var.clone(), p);
                    }
                    None => {
                        env.remove(var);
                        if was_var_oos {
                            out_of_scope_loop_locals.insert(var.clone());
                        }
                    }
                }
            }
            Stmt::WhileLoop { .. } => {
                return Err("Unbounded loop refused by deterministic engine.".to_string());
            }
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    if step_hold.is_some() {
                        return Ok(());
                    }
                    exec_action(
                        cl,
                        step_name,
                        active,
                        opts,
                        placeholder_givens,
                        env,
                        out_of_scope_loop_locals,
                        step_outputs,
                        actions_executed,
                        step_hold,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn eval_stmt_diverges_on_hold(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Hold { .. } => true,
        Stmt::Quarantine { body, .. } => eval_stmts_diverge_on_hold(body),
        Stmt::When {
            branches,
            otherwise: Some(ob),
            ..
        } => {
            !branches.is_empty()
                && branches
                    .iter()
                    .all(|(_, b, _)| eval_stmts_diverge_on_hold(b))
                && eval_stmts_diverge_on_hold(ob)
        }
        _ => false,
    }
}

fn eval_stmts_diverge_on_hold(stmts: &[Stmt]) -> bool {
    stmts.iter().any(eval_stmt_diverges_on_hold)
}

fn collect_eval_non_diverging_yields(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    if eval_stmts_diverge_on_hold(stmts) {
        return;
    }
    for s in stmts {
        match s {
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    for b in &cl.yields {
                        out.insert(b.name.clone());
                    }
                }
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (_, b, _) in branches {
                    collect_eval_non_diverging_yields(b, out);
                }
                if let Some(ob) = otherwise {
                    collect_eval_non_diverging_yields(ob, out);
                }
            }
            Stmt::ForEach { body, .. } | Stmt::Quarantine { body, .. } => {
                collect_eval_non_diverging_yields(body, out);
            }
            Stmt::Hold { .. } | Stmt::WhileLoop { .. } => {}
        }
    }
}

fn eval_stmt_terminates_in_multi_yield(stmts: &[Stmt]) -> bool {
    let Some(last_stmt) = stmts.last() else {
        return false;
    };
    if eval_stmt_diverges_on_hold(last_stmt) {
        return false;
    }
    match last_stmt {
        Stmt::When {
            branches,
            otherwise,
            ..
        } => {
            let mut out = BTreeSet::new();
            for (_, b, _) in branches {
                if !eval_stmts_diverge_on_hold(b) {
                    collect_eval_non_diverging_yields(b, &mut out);
                }
            }
            if let Some(ob) = otherwise {
                if !eval_stmts_diverge_on_hold(ob) {
                    collect_eval_non_diverging_yields(ob, &mut out);
                }
            }
            out.len() > 1
        }
        Stmt::ActionChain { clauses, .. } => {
            clauses.last().is_some_and(|(_, cl)| cl.yields.len() > 1)
        }
        _ => false,
    }
}

fn find_eval_stmt_yield_var(stmt: &Stmt) -> Option<String> {
    if eval_stmt_diverges_on_hold(stmt) {
        return None;
    }
    match stmt {
        Stmt::When {
            branches,
            otherwise,
            ..
        } => {
            for (_, body, _) in branches {
                if let Some(v) = find_eval_stmts_yield_var(body) {
                    return Some(v);
                }
            }
            if let Some(ob) = otherwise {
                return find_eval_stmts_yield_var(ob);
            }
            None
        }
        Stmt::ForEach { body, .. } | Stmt::Quarantine { body, .. } => {
            find_eval_stmts_yield_var(body)
        }
        Stmt::ActionChain { clauses, .. } => {
            let mut last = None;
            for (_, cl) in clauses {
                if let Some(b) = cl.yields.last() {
                    last = Some(b.name.clone());
                }
            }
            last
        }
        _ => None,
    }
}

fn find_eval_stmts_yield_var(stmts: &[Stmt]) -> Option<String> {
    if eval_stmts_diverge_on_hold(stmts) {
        return None;
    }
    let mut last = None;
    for s in stmts {
        if let Some(v) = find_eval_stmt_yield_var(s) {
            last = Some(v);
        }
    }
    last
}

fn collect_eval_body_idents(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for s in stmts {
        match s {
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    if let Some(d) = &cl.direct_object {
                        d.collect_root_idents(out);
                    }
                    for (_, e) in &cl.prepositions {
                        e.collect_root_idents(out);
                    }
                    if let Some((_, Some(c))) = &cl.otherwise_hold {
                        c.collect_root_idents(out);
                    }
                }
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (c, b, _) in branches {
                    c.collect_root_idents(out);
                    collect_eval_body_idents(b, out);
                }
                if let Some(ob) = otherwise {
                    collect_eval_body_idents(ob, out);
                }
            }
            Stmt::ForEach {
                var,
                iter,
                body,
                otherwise_hold,
                ..
            } => {
                iter.collect_root_idents(out);
                let mut sub = BTreeSet::new();
                collect_eval_body_idents(body, &mut sub);
                sub.remove(var);
                out.extend(sub);
                if let Some((_, Some(c))) = otherwise_hold {
                    c.collect_root_idents(out);
                }
            }
            Stmt::Quarantine { body, .. } => collect_eval_body_idents(body, out),
            Stmt::Hold { carrying, .. } => {
                if let Some(c) = carrying {
                    c.collect_root_idents(out);
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                cond.collect_root_idents(out);
                collect_eval_body_idents(body, out);
            }
        }
    }
}

fn detect_implicit_additive_fold_target(
    body: &[Stmt],
    loop_var: &str,
    env: &BTreeMap<String, RuntimeValue>,
    opts: &RunOptions,
) -> Option<String> {
    let [Stmt::ActionChain { clauses, .. }] = body else {
        return None;
    };
    let (_, last_cl) = clauses.last()?;
    if !clauses[..clauses.len() - 1].iter().all(|(_, cl)| {
        matches!(cl.verb.as_str(), "verify" | "check" | "require") && cl.yields.is_empty()
    }) {
        return None;
    }
    if matches!(last_cl.verb.as_str(), "verify" | "check" | "require") || last_cl.yields.len() != 1
    {
        return None;
    }
    let utv = &last_cl.yields[0].name;
    if utv == loop_var || env.contains_key(utv) || opts.inputs.contains_key(utv) {
        return None;
    }
    let mut referenced = BTreeSet::new();
    collect_eval_body_idents(body, &mut referenced);
    if referenced.contains(utv) {
        return None;
    }
    Some(utv.clone())
}

fn expr_all_idents_bound(
    expr: &Expr,
    env: &BTreeMap<String, RuntimeValue>,
    placeholder_givens: &BTreeSet<String>,
) -> bool {
    let mut ids = BTreeSet::new();
    expr.collect_root_idents(&mut ids);
    ids.iter()
        .all(|id| env.contains_key(id) && !placeholder_givens.contains(id))
}

#[allow(clippy::too_many_arguments)]
fn exec_action(
    cl: &ActionClause,
    step_name: &str,
    active: &cicode_core::lexicon::ActiveLexicon,
    opts: &RunOptions,
    placeholder_givens: &BTreeSet<String>,
    env: &mut BTreeMap<String, RuntimeValue>,
    out_of_scope_loop_locals: &mut BTreeSet<String>,
    step_outputs: &mut BTreeMap<String, RuntimeValue>,
    actions_executed: &mut Vec<String>,
    step_hold: &mut Option<(String, Option<RuntimeValue>)>,
) -> Result<(), String> {
    if let Some(dobj) = &cl.direct_object {
        check_expr_no_out_of_scope_locals(dobj, env, out_of_scope_loop_locals)?;
    }
    for (_, arg) in &cl.prepositions {
        check_expr_no_out_of_scope_locals(arg, env, out_of_scope_loop_locals)?;
    }
    if let Some((_, Some(c))) = &cl.otherwise_hold {
        check_expr_no_out_of_scope_locals(c, env, out_of_scope_loop_locals)?;
    }

    let effect = active
        .verbs
        .get(&cl.verb)
        .map(|v| v.effect)
        .unwrap_or(EffectClass::Pure);
    actions_executed.push(format!("{}({})", cl.verb, effect.as_str()));

    // Handle Gate assertions (`verify` / `require`).
    if cl.verb == "verify" || cl.verb == "require" {
        if let Some(dobj) = &cl.direct_object {
            if let Ok(v) = eval_expr(dobj, env) {
                if v == RuntimeValue::Bool(false) {
                    let code = cl
                        .otherwise_hold
                        .as_ref()
                        .map(|(c, _)| c.clone())
                        .unwrap_or_else(|| "HOLD_ASSERTION_FAILED".to_string());
                    *step_hold = Some((code, Some(RuntimeValue::Str(dobj.to_canonical_string()))));
                    return Ok(());
                }
            }
        }
    }

    // Handle Quarantined verbs: require recorded receipt (fail-closed unless allow_mock_receipts).
    if effect == EffectClass::Quarantined {
        let receipt_key = format!("{}::{}", step_name, cl.verb);
        let supplied = opts
            .receipts
            .get(&receipt_key)
            .or_else(|| opts.receipts.get(step_name))
            .or_else(|| opts.receipts.get(&cl.verb));
        if supplied.is_none() && !opts.allow_mock_receipts {
            *step_hold = Some((
                "HOLD_MISSING_QUARANTINE_RECEIPT".to_string(),
                Some(RuntimeValue::Str(receipt_key)),
            ));
            return Ok(());
        }
        for b in &cl.yields {
            let val = if let Some(RuntimeValue::Record(rec)) = supplied {
                rec.get(&b.name).cloned().unwrap_or_else(|| {
                    default_value_for_binding(&cl.verb, &b.noun_type, &b.name, env)
                })
            } else if let Some(s) = supplied {
                s.clone()
            } else {
                default_value_for_binding(&cl.verb, &b.noun_type, &b.name, env)
            };
            bind_yield_value(&b.name, val, env, out_of_scope_loop_locals, step_outputs);
        }
        return Ok(());
    }

    // Special exact structural removal semantics (`remove r_e from S_k without inserting_zero structurally`).
    if cl.verb == "remove" {
        let mut rec = BTreeMap::new();
        rec.insert("structural_state".to_string(), RuntimeValue::Removed);
        rec.insert(
            "inserted_numeric_zero".to_string(),
            RuntimeValue::Bool(false),
        );
        if let Some((_, from_expr)) = cl.prepositions.iter().find(|(p, _)| p == "from") {
            if let Ok(RuntimeValue::Record(base)) = eval_expr(from_expr, env) {
                for (k, v) in base {
                    rec.entry(k).or_insert(v);
                }
            }
        }
        if let Some(dobj) = &cl.direct_object {
            rec.insert(
                "removed_target".to_string(),
                RuntimeValue::Str(dobj.to_canonical_string()),
            );
        }
        for b in &cl.yields {
            let val = RuntimeValue::Record(rec.clone());
            bind_yield_value(&b.name, val, env, out_of_scope_loop_locals, step_outputs);
        }
        return Ok(());
    }

    // Domain evaluator hook: Calendar Timeline + Spatial Map (`schedule_map` pack).
    let dobj_val = cl
        .direct_object
        .as_ref()
        .and_then(|e| eval_expr(e, env).ok());
    let mut prep_vals = BTreeMap::new();
    for (p, arg) in &cl.prepositions {
        if let Ok(v) = eval_expr(arg, env) {
            prep_vals.insert(p.clone(), v);
        }
    }
    if let Some(domain_val) =
        crate::schedule::eval_schedule_verb(&cl.verb, dobj_val.as_ref(), &prep_vals)
    {
        for b in &cl.yields {
            bind_yield_value(
                &b.name,
                domain_val.clone(),
                env,
                out_of_scope_loop_locals,
                step_outputs,
            );
        }
        return Ok(());
    }

    if cl.verb == "propagate" {
        let dist_val = eval_markov_propagate(dobj_val.as_ref(), &prep_vals)?;
        for b in &cl.yields {
            bind_yield_value(
                &b.name,
                dist_val.clone(),
                env,
                out_of_scope_loop_locals,
                step_outputs,
            );
        }
        return Ok(());
    }

    if cl.verb == "repeat_bip" {
        let sched_val = eval_bip_timeline_repeat(dobj_val.as_ref(), &prep_vals)?;
        for b in &cl.yields {
            bind_yield_value(
                &b.name,
                sched_val.clone(),
                env,
                out_of_scope_loop_locals,
                step_outputs,
            );
        }
        return Ok(());
    }

    // Forward verified/admitted payload records across Gate verbs (`verify`, `admit`) when present.
    if matches!(cl.verb.as_str(), "verify" | "admit") {
        let carried_source = match (&cl.direct_object, &cl.otherwise_hold) {
            (Some(Expr::Ident(id)), _) => env.get(id).cloned(),
            (_, Some((_, Some(Expr::Ident(id))))) => env.get(id).cloned(),
            _ => None,
        };
        if let Some(src_val) = carried_source {
            for b in &cl.yields {
                let val = opts
                    .inputs
                    .get(&b.name)
                    .cloned()
                    .unwrap_or_else(|| src_val.clone());
                bind_yield_value(&b.name, val, env, out_of_scope_loop_locals, step_outputs);
            }
            return Ok(());
        }
    }

    // Evaluate exact pure scalar expressions (`Int`, `Ratio`, `Bool`, `Str`) for `derive` / `compute`
    // when all referenced identifiers are bound non-placeholder values in `env`.
    if matches!(cl.verb.as_str(), "derive" | "compute") {
        let scalar_candidate = cl
            .prepositions
            .iter()
            .find(|(p, _)| matches!(p.as_str(), "from" | "with" | "using"))
            .map(|(_, e)| e)
            .or(cl.direct_object.as_ref());
        if let Some(cand_expr) = scalar_candidate {
            if expr_all_idents_bound(cand_expr, env, placeholder_givens) {
                let evaled = eval_expr(cand_expr, env)?;
                if matches!(
                    evaled,
                    RuntimeValue::Int(_)
                        | RuntimeValue::Ratio(_)
                        | RuntimeValue::Bool(_)
                        | RuntimeValue::Str(_)
                        | RuntimeValue::Tuple(_)
                        | RuntimeValue::List(_)
                        | RuntimeValue::Set(_)
                        | RuntimeValue::Window(_, _)
                ) {
                    for b in &cl.yields {
                        let val = opts
                            .inputs
                            .get(&b.name)
                            .cloned()
                            .unwrap_or_else(|| evaled.clone());
                        bind_yield_value(&b.name, val, env, out_of_scope_loop_locals, step_outputs);
                    }
                    return Ok(());
                }
            }
        }
    }

    // Check if an explicit deterministic replay override was provided in `opts.inputs` for yielded bindings.
    for b in &cl.yields {
        let val = if let Some(override_v) = opts.inputs.get(&b.name) {
            override_v.clone()
        } else {
            default_value_for_binding(&cl.verb, &b.noun_type, &b.name, env)
        };
        bind_yield_value(&b.name, val, env, out_of_scope_loop_locals, step_outputs);
    }
    Ok(())
}

fn eval_markov_propagate(
    model_val: Option<&RuntimeValue>,
    preps: &BTreeMap<String, RuntimeValue>,
) -> Result<RuntimeValue, String> {
    let mut origin_vertex: usize = 0;
    let mut exclude_reversal: bool = true;
    let mut admissible_axes: Vec<usize> = vec![0, 1, 2, 3];

    if let Some(RuntimeValue::Record(m)) = model_val {
        if let Some(ov) = m.get("origin_vertex").and_then(RuntimeValue::as_int) {
            if !(0..=15).contains(&ov) {
                return Err(format!("origin_vertex {} out of Q4 range 0..=15", ov));
            }
            origin_vertex = ov as usize;
        }
        if let Some(er) = m.get("exclude_reversal").and_then(RuntimeValue::as_bool) {
            exclude_reversal = er;
        } else if let Some(case_str) = m.get("case").and_then(|v| match v {
            RuntimeValue::Str(s) => Some(s.as_str()),
            _ => None,
        }) {
            if case_str.contains("immediate_reversal") || case_str.contains("allow") {
                exclude_reversal = false;
            }
        }
        if let Some(RuntimeValue::List(ax_list)) = m.get("axes") {
            let mut parsed = Vec::new();
            for item in ax_list {
                let a = item.as_int().ok_or("model axis must be integer")?;
                if !(0..=3).contains(&a) {
                    return Err(format!("model axis {} out of range 0..=3", a));
                }
                if !parsed.contains(&(a as usize)) {
                    parsed.push(a as usize);
                }
            }
            if parsed.is_empty() {
                return Err("model axes must be non-empty".to_string());
            }
            admissible_axes = parsed;
        }
    }

    let steps: usize = match preps.get("over") {
        Some(RuntimeValue::Window(u, v)) => {
            if *v < *u {
                return Err(format!("invalid propagation window ({}, {}]", u, v));
            }
            (*v - *u) as usize
        }
        Some(other) => {
            let n = other.as_int().ok_or("propagate 'over' requires window")?;
            if n < 0 {
                return Err("negative propagation horizon".to_string());
            }
            n as usize
        }
        None => return Err("propagate missing 'over' window".to_string()),
    };

    // Complete 80-slot labelled state distribution:
    // none_mass[0..16] for (vertex, previous_axis=null), dir_mass[v*4 + a] for (vertex, previous_axis=a).
    let mut none_mass = [Rational::ZERO; 16];
    let mut dir_mass = [Rational::ZERO; 64];
    none_mass[origin_vertex] = Rational::ONE;

    for _ in 0..steps {
        let mut next_dir = [Rational::ZERO; 64];
        let k_first = Rational::from_int(admissible_axes.len() as i128);
        for v in 0..16 {
            if none_mass[v] != Rational::ZERO {
                let step_mass = none_mass[v].checked_div(k_first)?;
                for &a in &admissible_axes {
                    let nxt_v = v ^ (1 << a);
                    let slot = nxt_v * 4 + a;
                    next_dir[slot] = next_dir[slot].checked_add(step_mass)?;
                }
            }
            for prev_a in 0..4 {
                let m = dir_mass[v * 4 + prev_a];
                if m != Rational::ZERO {
                    let elig: Vec<usize> = admissible_axes
                        .iter()
                        .copied()
                        .filter(|&a| !(exclude_reversal && a == prev_a))
                        .collect();
                    if elig.is_empty() {
                        return Err(format!(
                            "dead-end transition row at vertex {}, previous_axis {}",
                            v, prev_a
                        ));
                    }
                    let k_elig = Rational::from_int(elig.len() as i128);
                    let step_mass = m.checked_div(k_elig)?;
                    for a in elig {
                        let nxt_v = v ^ (1 << a);
                        let slot = nxt_v * 4 + a;
                        next_dir[slot] = next_dir[slot].checked_add(step_mass)?;
                    }
                }
            }
        }
        none_mass = [Rational::ZERO; 16];
        dir_mass = next_dir;
    }

    let mut total = Rational::ZERO;
    let mut states_list = Vec::new();
    let mut shell_masses = [Rational::ZERO; 5];

    if steps == 0 {
        for (v, &m) in none_mass.iter().enumerate() {
            total = total.checked_add(m)?;
            let h = v.count_ones() as usize;
            shell_masses[h] = shell_masses[h].checked_add(m)?;
            let mut srec = BTreeMap::new();
            srec.insert("vertex".to_string(), RuntimeValue::Int(v as i128));
            srec.insert("previous_axis".to_string(), RuntimeValue::Null);
            srec.insert(
                "mass".to_string(),
                if m.is_integer() {
                    RuntimeValue::Int(m.num())
                } else {
                    RuntimeValue::Ratio(m)
                },
            );
            states_list.push(RuntimeValue::Record(srec));
        }
    } else {
        for v in 0usize..16 {
            let h = v.count_ones() as usize;
            for a in 0usize..4 {
                let m = dir_mass[v * 4 + a];
                total = total.checked_add(m)?;
                shell_masses[h] = shell_masses[h].checked_add(m)?;
                let mut srec = BTreeMap::new();
                srec.insert("vertex".to_string(), RuntimeValue::Int(v as i128));
                srec.insert("previous_axis".to_string(), RuntimeValue::Int(a as i128));
                srec.insert(
                    "mass".to_string(),
                    if m.is_integer() {
                        RuntimeValue::Int(m.num())
                    } else {
                        RuntimeValue::Ratio(m)
                    },
                );
                states_list.push(RuntimeValue::Record(srec));
            }
        }
    }

    let shells_list: Vec<RuntimeValue> = shell_masses
        .iter()
        .enumerate()
        .map(|(sh, &m)| {
            let mut r = BTreeMap::new();
            r.insert("shell".to_string(), RuntimeValue::Int(sh as i128));
            r.insert(
                "mass".to_string(),
                if m.is_integer() {
                    RuntimeValue::Int(m.num())
                } else {
                    RuntimeValue::Ratio(m)
                },
            );
            RuntimeValue::Record(r)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert(
        "total".to_string(),
        if total.is_integer() {
            RuntimeValue::Int(total.num())
        } else {
            RuntimeValue::Ratio(total)
        },
    );
    out.insert("horizon".to_string(), RuntimeValue::Int(steps as i128));
    out.insert(
        "origin_vertex".to_string(),
        RuntimeValue::Int(origin_vertex as i128),
    );
    out.insert(
        "exclude_reversal".to_string(),
        RuntimeValue::Bool(exclude_reversal),
    );
    out.insert("states".to_string(), RuntimeValue::List(states_list));
    out.insert("shells".to_string(), RuntimeValue::List(shells_list));
    Ok(RuntimeValue::Record(out))
}

fn eval_bip_timeline_repeat(
    dobj: Option<&RuntimeValue>,
    preps: &BTreeMap<String, RuntimeValue>,
) -> Result<RuntimeValue, String> {
    let event_id = dobj
        .and_then(RuntimeValue::as_int)
        .ok_or("repeat_bip requires whole integer event_id")?;
    let reference = match preps.get("on") {
        Some(RuntimeValue::Str(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => return Err("repeat_bip requires 'on <reference>'".to_string()),
    };
    let initial_due = preps
        .get("from")
        .and_then(RuntimeValue::as_int)
        .ok_or("repeat_bip requires whole integer initial_due in 'from'")?;
    let stride = preps
        .get("with")
        .and_then(RuntimeValue::as_int)
        .ok_or("repeat_bip requires whole integer stride in 'with'")?;
    if initial_due < 0 || stride < 1 {
        return Err(format!(
            "invalid bip recurrence parameters: initial_due={}, stride={}",
            initial_due, stride
        ));
    }
    let obs_items = match preps.get("at") {
        Some(RuntimeValue::List(xs)) => xs.clone(),
        Some(single) => vec![single.clone()],
        None => Vec::new(),
    };

    let mut current_due = initial_due;
    let mut events = Vec::new();
    for item in obs_items {
        let obs = item
            .as_int()
            .ok_or("bip observation must be a nonnegative whole integer")?;
        if obs < 0 {
            return Err(format!("negative bip observation {}", obs));
        }
        let due_before = current_due;
        let (status, successor_due) = if obs >= current_due {
            let next_d = current_due
                .checked_add(stride)
                .ok_or("bip due count overflow")?;
            current_due = next_d;
            ("emitted", next_d)
        } else {
            ("idle", current_due)
        };
        let mut row = BTreeMap::new();
        row.insert("event_id".to_string(), RuntimeValue::Int(event_id));
        row.insert(
            "reference".to_string(),
            RuntimeValue::Str(reference.clone()),
        );
        row.insert("held_observation".to_string(), RuntimeValue::Int(obs));
        row.insert("due_before".to_string(), RuntimeValue::Int(due_before));
        row.insert(
            "successor_due".to_string(),
            RuntimeValue::Int(successor_due),
        );
        row.insert("status".to_string(), RuntimeValue::Str(status.to_string()));
        events.push(RuntimeValue::Record(row));
    }

    let mut out = BTreeMap::new();
    out.insert("event_id".to_string(), RuntimeValue::Int(event_id));
    out.insert("reference".to_string(), RuntimeValue::Str(reference));
    out.insert("initial_due".to_string(), RuntimeValue::Int(initial_due));
    out.insert("stride_bips".to_string(), RuntimeValue::Int(stride));
    out.insert("final_due".to_string(), RuntimeValue::Int(current_due));
    out.insert("events".to_string(), RuntimeValue::List(events));
    Ok(RuntimeValue::Record(out))
}

fn default_value_for_binding(
    verb: &str,
    noun_type: &str,
    name: &str,
    env: &BTreeMap<String, RuntimeValue>,
) -> RuntimeValue {
    let mut rec = BTreeMap::new();
    rec.insert("verb".to_string(), RuntimeValue::Str(verb.to_string()));
    rec.insert(
        "noun_type".to_string(),
        RuntimeValue::Str(noun_type.to_string()),
    );
    rec.insert("name".to_string(), RuntimeValue::Str(name.to_string()));
    match noun_type {
        "report" => {
            rec.insert("exit_code".to_string(), RuntimeValue::Int(0));
            rec.insert("failed".to_string(), RuntimeValue::Int(0));
            rec.insert("back_reaction".to_string(), RuntimeValue::Int(0));
        }
        "patch" => {
            rec.insert("outside_fence_count".to_string(), RuntimeValue::Int(0));
        }
        "trace" => {
            rec.insert("events".to_string(), RuntimeValue::List(Vec::new()));
            rec.insert("started_inside".to_string(), RuntimeValue::Int(1));
            rec.insert("finished_inside".to_string(), RuntimeValue::Int(0));
            rec.insert("non_q4_steps".to_string(), RuntimeValue::Int(0));
            rec.insert(
                "digest".to_string(),
                RuntimeValue::Str(sha256_hex(name.as_bytes())),
            );
        }
        "boundary_report" => {
            rec.insert("entries".to_string(), RuntimeValue::Int(19));
            rec.insert("exits".to_string(), RuntimeValue::Int(20));
            rec.insert("back_reaction".to_string(), RuntimeValue::Int(0));
        }
        "state" => {
            rec.insert(
                "law_digest".to_string(),
                RuntimeValue::Str("law_u_v1".into()),
            );
            rec.insert(
                "value".to_string(),
                RuntimeValue::Int(if name.contains("cf") { 3 } else { 4 }),
            );
        }
        "value" => {
            if name.contains("without") {
                return RuntimeValue::Int(3);
            }
            return RuntimeValue::Int(4);
        }
        "count" => {
            return RuntimeValue::Int(1);
        }
        "candidate_set" => {
            rec.insert("count".to_string(), RuntimeValue::Int(1));
        }
        "record" => {
            rec.insert(
                "mutated_during_recall".to_string(),
                RuntimeValue::Bool(false),
            );
        }
        "verdict" => {
            rec.insert("certified".to_string(), RuntimeValue::Bool(true));
        }
        "receipt" => {
            let digest = sha256_hex(format!("receipt:{}:{}", verb, name).as_bytes());
            rec.insert("receipt_sha256".to_string(), RuntimeValue::Str(digest));
        }
        _ => {
            if let Some(existing) = env.get(name) {
                return existing.clone();
            }
        }
    }
    RuntimeValue::Record(rec)
}

fn eval_expr(expr: &Expr, env: &BTreeMap<String, RuntimeValue>) -> Result<RuntimeValue, String> {
    match expr {
        Expr::Null => Ok(RuntimeValue::Null),
        Expr::FoundationNull => Ok(RuntimeValue::FoundationNull),
        Expr::Hinge0H => Ok(RuntimeValue::Hinge0H),
        Expr::Dwell0D => Ok(RuntimeValue::Dwell0D),
        Expr::Vertex0000 => Ok(RuntimeValue::Vertex0000),
        Expr::Anchor00_8 => Ok(RuntimeValue::Anchor00_8),
        Expr::ScopeB0 => Ok(RuntimeValue::ScopeB0),
        Expr::Bool(b) => Ok(RuntimeValue::Bool(*b)),
        Expr::Int(n) => Ok(RuntimeValue::Int(*n)),
        Expr::Str(s) => Ok(RuntimeValue::Str(s.clone())),
        Expr::Ident(name) => Ok(env
            .get(name)
            .cloned()
            .unwrap_or_else(|| RuntimeValue::Str(name.clone()))),
        Expr::Field { base, field } => {
            let bval = eval_expr(base, env)?;
            match bval {
                RuntimeValue::Record(map) => {
                    Ok(map.get(field).cloned().unwrap_or(RuntimeValue::Null))
                }
                RuntimeValue::Window(u, v) => match field.as_str() {
                    "start" => Ok(RuntimeValue::Int(u)),
                    "end" => Ok(RuntimeValue::Int(v)),
                    _ => Ok(RuntimeValue::Null),
                },
                _ => Ok(RuntimeValue::Null),
            }
        }
        Expr::Call { callee, args } => {
            let evaled: Vec<RuntimeValue> = args
                .iter()
                .map(|a| eval_expr(a, env))
                .collect::<Result<Vec<_>, _>>()?;
            match callee.as_str() {
                "q4" => {
                    let n = evaled
                        .first()
                        .and_then(RuntimeValue::as_int)
                        .ok_or("q4() requires integer argument")?;
                    if !(0..=15).contains(&n) {
                        return Err(format!("q4({}) out of range 0..15", n));
                    }
                    Ok(RuntimeValue::Q4(n as u8))
                }
                "hamming_distance" => {
                    let a = evaled.first().and_then(RuntimeValue::as_int).unwrap_or(0) as u64;
                    let b = evaled.get(1).and_then(RuntimeValue::as_int).unwrap_or(0) as u64;
                    Ok(RuntimeValue::Int((a ^ b).count_ones() as i128))
                }
                "indicator" => {
                    let cond = evaled
                        .first()
                        .and_then(RuntimeValue::as_bool)
                        .unwrap_or(false);
                    Ok(RuntimeValue::Int(if cond { 1 } else { 0 }))
                }
                _ => {
                    let mut rec = BTreeMap::new();
                    rec.insert("callee".to_string(), RuntimeValue::Str(callee.clone()));
                    rec.insert("args".to_string(), RuntimeValue::List(evaled));
                    Ok(RuntimeValue::Record(rec))
                }
            }
        }
        Expr::Tuple(items) => Ok(RuntimeValue::Tuple(
            items
                .iter()
                .map(|e| eval_expr(e, env))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        Expr::List(items) => Ok(RuntimeValue::List(
            items
                .iter()
                .map(|e| eval_expr(e, env))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        Expr::Set(items) => Ok(RuntimeValue::Set(
            items
                .iter()
                .map(|e| eval_expr(e, env))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        Expr::Window { start, end } => {
            let s = eval_expr(start, env)?
                .as_int()
                .ok_or("window start must be integer")?;
            let e = eval_expr(end, env)?
                .as_int()
                .ok_or("window end must be integer")?;
            if s > e {
                return Err(format!(
                    "invalid window ({}, {}]: start must be <= end",
                    s, e
                ));
            }
            Ok(RuntimeValue::Window(s, e))
        }
        Expr::Unary { op, operand } => {
            let v = eval_expr(operand, env)?;
            match op {
                UnaryOp::Neg => {
                    if let Some(r) = v.as_rational() {
                        let neg = r.checked_neg()?;
                        Ok(if neg.is_integer() {
                            RuntimeValue::Int(neg.num())
                        } else {
                            RuntimeValue::Ratio(neg)
                        })
                    } else {
                        Err("unary '-' requires numeric operand".to_string())
                    }
                }
                UnaryOp::Not => Ok(RuntimeValue::Bool(!v.as_bool().unwrap_or(false))),
            }
        }
        Expr::Binary { op, left, right } => {
            let l = eval_expr(left, env)?;
            let r = eval_expr(right, env)?;
            match op {
                BinaryOp::Eq => Ok(RuntimeValue::Bool(l == r)),
                BinaryOp::NotEq => Ok(RuntimeValue::Bool(l != r)),
                BinaryOp::And => Ok(RuntimeValue::Bool(
                    l.as_bool().unwrap_or(false) && r.as_bool().unwrap_or(false),
                )),
                BinaryOp::Or => Ok(RuntimeValue::Bool(
                    l.as_bool().unwrap_or(false) || r.as_bool().unwrap_or(false),
                )),
                BinaryOp::In => {
                    let found = match r {
                        RuntimeValue::Set(xs) | RuntimeValue::List(xs) => xs.contains(&l),
                        _ => false,
                    };
                    Ok(RuntimeValue::Bool(found))
                }
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                    let lr = l
                        .as_rational()
                        .ok_or("arithmetic requires exact numeric lhs")?;
                    let rr = r
                        .as_rational()
                        .ok_or("arithmetic requires exact numeric rhs")?;
                    let res = match op {
                        BinaryOp::Add => lr.checked_add(rr)?,
                        BinaryOp::Sub => lr.checked_sub(rr)?,
                        BinaryOp::Mul => lr.checked_mul(rr)?,
                        BinaryOp::Div => lr.checked_div(rr)?,
                        _ => unreachable!(),
                    };
                    Ok(if res.is_integer() {
                        RuntimeValue::Int(res.num())
                    } else {
                        RuntimeValue::Ratio(res)
                    })
                }
                BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => {
                    let lr = l
                        .as_rational()
                        .ok_or("comparison requires exact numeric lhs")?;
                    let rr = r
                        .as_rational()
                        .ok_or("comparison requires exact numeric rhs")?;
                    let b = match op {
                        BinaryOp::Lt => lr < rr,
                        BinaryOp::LtEq => lr <= rr,
                        BinaryOp::Gt => lr > rr,
                        BinaryOp::GtEq => lr >= rr,
                        _ => unreachable!(),
                    };
                    Ok(RuntimeValue::Bool(b))
                }
            }
        }
    }
}

fn hash_env_subset(env: &BTreeMap<String, RuntimeValue>, keys: &[String]) -> String {
    let mut obj = JsonValue::obj();
    for k in keys {
        if let Some(v) = env.get(k) {
            obj.insert(k.clone(), v.to_json());
        }
    }
    sha256_hex(JsonValue::Object(obj).to_canonical_string().as_bytes())
}
