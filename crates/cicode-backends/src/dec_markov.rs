//! Parameterized pure-`num` D.E.C. lowering for `lexicon markov` (`propagate <model> over <cuts>`).
//!
//! Propagates the complete labelled `(vertex, previous_axis)` state distribution (`16` initial
//! `(v, null)` slots + `64` directed `(v, axis)` slots) before any optional Hamming-shell projection.

use cicode_core::dag::CiDag;
use cicode_core::json::{JsonValue, parse_json};
use cicode_front::ast::{ActionClause, ChainJoin, Expr, ScopeDecl, Stmt};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarkovLoweringParams {
    pub origin_vertex: i128,
    pub exclude_reversal: bool,
    pub admissible_axes: Vec<i128>,
    pub case_name: String,
}

impl Default for MarkovLoweringParams {
    fn default() -> Self {
        Self {
            origin_vertex: 0,
            exclude_reversal: true,
            admissible_axes: vec![0, 1, 2, 3],
            case_name: "q4/incoming_axis_memory".to_string(),
        }
    }
}

impl MarkovLoweringParams {
    pub fn from_setup_json(setup_text: &str, case_selector: Option<&str>) -> Result<Self, String> {
        let root = parse_json(setup_text)?;
        let q4 = root
            .get("r05_q4")
            .ok_or("setup JSON missing 'r05_q4' object")?;
        let origin_vertex = q4
            .get("origin_vertex")
            .and_then(JsonValue::as_int)
            .ok_or("r05_q4 missing integer 'origin_vertex'")?;
        if !(0..=15).contains(&origin_vertex) {
            return Err(format!(
                "r05_q4 origin_vertex {} out of 0..=15",
                origin_vertex
            ));
        }
        let axes_arr = q4
            .get("axes")
            .and_then(JsonValue::as_array)
            .ok_or("r05_q4 missing 'axes' array")?;
        let mut admissible_axes = Vec::new();
        for item in axes_arr {
            let a = item.as_int().ok_or("r05_q4 axis must be integer")?;
            if !(0..=3).contains(&a) {
                return Err(format!("r05_q4 axis {} out of 0..=3", a));
            }
            if !admissible_axes.contains(&a) {
                admissible_axes.push(a);
            }
        }
        if admissible_axes.is_empty() {
            return Err("r05_q4 axes must be non-empty".to_string());
        }
        let sel = case_selector.unwrap_or("incoming_axis_memory");
        let clean_sel = sel.strip_prefix("q4/").unwrap_or(sel);
        let cases = q4
            .get("cases")
            .and_then(JsonValue::as_object)
            .ok_or("r05_q4 missing 'cases' object")?;
        let rule_desc = cases
            .get(clean_sel)
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("r05_q4 cases missing '{}'", clean_sel))?;
        let exclude_reversal = match rule_desc {
            "exclude immediate reversal" => true,
            "allow immediate reversal" => false,
            other => {
                return Err(format!(
                    "unsupported r05_q4 transition law '{}' for case '{}'",
                    other, clean_sel
                ));
            }
        };
        Ok(Self {
            origin_vertex,
            exclude_reversal,
            admissible_axes,
            case_name: format!("q4/{}", clean_sel),
        })
    }
}

pub fn emit_dec_markov(
    dag: &CiDag,
    scope: &ScopeDecl,
    params: &MarkovLoweringParams,
) -> Result<String, String> {
    if !dag.lexicon_pins.contains_key("markov") {
        return Err("dec-markov requires 'use lexicon markov'".to_string());
    }

    // Locate the `propagate <model> over <cuts> yielding ... <dist>` action in the scope.
    let mut found_propagate: Option<(&ActionClause, String)> = None;
    for st in &scope.steps {
        for stmt in &st.body {
            if let Stmt::ActionChain { clauses, .. } = stmt {
                for (join, cl) in clauses {
                    let _ = join;
                    if cl.verb == "propagate" {
                        let out_name = cl
                            .yields
                            .first()
                            .ok_or("propagate step must yield a distribution binding")?
                            .name
                            .clone();
                        found_propagate = Some((cl, out_name));
                    }
                }
            } else {
                return Err(format!(
                    "line {}: unsupported imperative statement in dec-markov scope '{}'",
                    st.line, scope.name
                ));
            }
        }
    }
    let Some((prop_clause, dist_var)) = found_propagate else {
        return Err(format!(
            "scope '{}' contains no 'propagate' action",
            scope.name
        ));
    };

    // Resolve `cuts = (lo, hi]` from `over` preposition or matching `given` default.
    let over_expr = prop_clause
        .prepositions
        .iter()
        .find(|(p, _)| p == "over")
        .map(|(_, e)| e)
        .ok_or("propagate requires 'over <window>'")?;

    let (cut_lo, cut_hi) = resolve_window_bounds(over_expr, scope)?;
    if cut_hi < cut_lo || cut_lo < 0 {
        return Err(format!(
            "invalid propagation window ({}, {}]: require 0 <= lo <= hi",
            cut_lo, cut_hi
        ));
    }

    // Allow `.ci` premise overrides for `origin_vertex`, `exclude_reversal` / `model`, and `legal_axes`!
    let mut eff = params.clone();
    for g in &scope.givens {
        if g.name == "origin_vertex" {
            if let Some(Expr::Int(v)) = &g.default_expr {
                if !(0..=15).contains(v) {
                    return Err(format!("origin_vertex {} out of Q4 range 0..=15", v));
                }
                eff.origin_vertex = *v;
            }
        } else if g.noun_type == "finite_model" {
            if let Some(Expr::Str(tag)) = &g.default_expr {
                if tag.contains("immediate_reversal") || tag.contains("allow_reversal") {
                    eff.exclude_reversal = false;
                } else if tag.contains("incoming_axis_memory") || tag.contains("exclude_reversal") {
                    eff.exclude_reversal = true;
                }
                if let Some(rest) = tag.split("origin=").nth(1) {
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(ov) = digits.parse::<i128>() {
                        if (0..=15).contains(&ov) {
                            eff.origin_vertex = ov;
                        }
                    }
                }
            }
        } else if g.name == "legal_axes" || g.name == "axes" {
            if let Some(Expr::List(xs)) = &g.default_expr {
                let mut parsed = Vec::new();
                for x in xs {
                    if let Expr::Int(a) = x {
                        if !(0..=3).contains(a) {
                            return Err(format!("axis {} out of 0..=3", a));
                        }
                        if !parsed.contains(a) {
                            parsed.push(*a);
                        }
                    }
                }
                if !parsed.is_empty() {
                    eff.admissible_axes = parsed;
                }
            }
        }
    }

    // Verify `emit` references the yielded distribution.
    if scope.emits.is_empty() {
        return Err("dec-markov scope must emit its propagated distribution".to_string());
    }

    // Lower `falsify when:` assertions on `<dist_var>.total`.
    let mut falsify_asserts = Vec::new();
    for (fexpr, line) in &scope.falsifiers {
        let lowered = lower_markov_falsifier(fexpr, &dist_var).ok_or_else(|| {
            format!(
                "line {}: unsupported falsifier expression in dec-markov",
                line
            )
        })?;
        falsify_asserts.push(format!("    assert not ({})", lowered));
    }
    if falsify_asserts.is_empty() {
        falsify_asserts.push("    assert not (endpoint_total != 1)".to_string());
    }

    let axes_lit: Vec<String> = eff
        .admissible_axes
        .iter()
        .map(ToString::to_string)
        .collect();
    let excl_lit = if eff.exclude_reversal { 1 } else { 0 };
    let _ = ChainJoin::First;

    let code = format!(
        "\
# AUTO-GENERATED BY `cicode compile --target dec-markov`
# Source scope: {scope_name}
# Graph SHA-256: {graph_sha}
# Lowering symbol: propagate_q4_full_state (80-slot complete (vertex, previous_axis) state space)
use aod::sys:
    num_to_text, write_stdout
use dec::stdlib::q4:
    q4_flip_axis, q4_hamming
use dec::stdlib::text:
    join_text

struct FullQ4Dist:
    none_mass: [num]
    dir_mass: [num]
    total: num

dec zeros_loop(rem: num, acc: [num]) -> [num]:
    select(rem <= 0, acc, zeros_loop(rem - 1, push(acc, 0)))

dec add_slot(xs: [num], idx: num, delta: num) -> [num]:
    concat(slice(xs, 0, idx), concat([xs[idx] + delta], slice(xs, idx + 1, len(xs))))

dec sum_vec_loop(xs: [num], idx: num, n: num, acc: num) -> num:
    select(idx >= n, acc, sum_vec_loop(xs, idx + 1, n, acc + xs[idx]))

dec filter_elig_loop(axes: [num], idx: num, n: num, exclude_rev: num, prev_a: num, acc: [num]) -> [num]:
    select(
        idx >= n,
        acc,
        filter_elig_loop(
            axes,
            idx + 1,
            n,
            exclude_rev,
            prev_a,
            select(
                (exclude_rev == 1) and (axes[idx] == prev_a),
                acc,
                push(acc, axes[idx]),
            ),
        ),
    )

dec scatter_axes_loop(v: num, step_mass: num, elig: [num], idx: num, n: num, dir_acc: [num]) -> [num]:
    select(
        idx >= n,
        dir_acc,
        scatter_axes_loop(
            v,
            step_mass,
            elig,
            idx + 1,
            n,
            add_slot(dir_acc, (q4_flip_axis(v, elig[idx]) * 4) + elig[idx], step_mass),
        ),
    )

dec step_prev_axes_loop(v: num, prev_a: num, cur_dir: [num], exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    select(
        prev_a >= 4,
        dir_acc,
        step_prev_axes_one(v, prev_a, cur_dir, exclude_rev, axes, dir_acc),
    )

dec step_prev_axes_one(v: num, prev_a: num, cur_dir: [num], exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    let m = cur_dir[(v * 4) + prev_a]
    let empty_a: [num] = []
    let elig = filter_elig_loop(axes, 0, len(axes), exclude_rev, prev_a, empty_a)
    let next_dir = select(
        m == 0,
        dir_acc,
        scatter_axes_loop(v, m / len(elig), elig, 0, len(elig), dir_acc),
    )
    step_prev_axes_loop(v, prev_a + 1, cur_dir, exclude_rev, axes, next_dir)

dec step_vertices_loop(v: num, dist: FullQ4Dist, exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    select(
        v >= 16,
        dir_acc,
        step_vertices_one(v, dist, exclude_rev, axes, dir_acc),
    )

dec step_vertices_one(v: num, dist: FullQ4Dist, exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    let nm = dist.none_mass[v]
    let after_none = select(
        nm == 0,
        dir_acc,
        scatter_axes_loop(v, nm / len(axes), axes, 0, len(axes), dir_acc),
    )
    let after_dir = step_prev_axes_loop(v, 0, dist.dir_mass, exclude_rev, axes, after_none)
    step_vertices_loop(v + 1, dist, exclude_rev, axes, after_dir)

dec q4_full_step_one(dist: FullQ4Dist, exclude_rev: num, axes: [num]) -> FullQ4Dist:
    let empty_n: [num] = []
    let z16 = zeros_loop(16, empty_n)
    let z64 = zeros_loop(64, empty_n)
    let next_dir = step_vertices_loop(0, dist, exclude_rev, axes, z64)
    let tot = sum_vec_loop(next_dir, 0, 64, 0)
    FullQ4Dist(z16, next_dir, tot)

dec propagate_steps_loop(rem: num, dist: FullQ4Dist, exclude_rev: num, axes: [num]) -> FullQ4Dist:
    select(
        rem <= 0,
        dist,
        propagate_steps_loop(rem - 1, q4_full_step_one(dist, exclude_rev, axes), exclude_rev, axes),
    )

dec propagate_q4_full_state(origin_vertex: num, exclude_rev: num, axes: [num], cut_lo: num, cut_hi: num) -> FullQ4Dist:
    assert origin_vertex >= 0 and origin_vertex <= 15
    assert cut_lo >= 0 and cut_hi >= cut_lo and len(axes) >= 1
    let empty_n: [num] = []
    let z16 = add_slot(zeros_loop(16, empty_n), origin_vertex, 1)
    let z64 = zeros_loop(64, empty_n)
    let init = FullQ4Dist(z16, z64, 1)
    propagate_steps_loop(cut_hi - cut_lo, init, exclude_rev, axes)

dec emit_none_states_loop(none_mass: [num], v: num) -> num:
    select(
        v >= 16,
        0,
        emit_none_states_step(none_mass, v),
    )

dec emit_none_states_step(none_mass: [num], v: num) -> num:
    let _w = write_stdout(join_text([\"state (\", num_to_text(v), \",null) \", num_to_text(none_mass[v]), \"\\n\"]))
    emit_none_states_loop(none_mass, v + 1)

dec emit_dir_states_loop(dir_mass: [num], slot: num) -> num:
    select(
        slot >= 64,
        0,
        emit_dir_states_step(dir_mass, slot),
    )

dec emit_dir_states_step(dir_mass: [num], slot: num) -> num:
    let v = slot // 4
    let a = slot % 4
    let _w = write_stdout(join_text([\"state (\", num_to_text(v), \",\", num_to_text(a), \") \", num_to_text(dir_mass[slot]), \"\\n\"]))
    emit_dir_states_loop(dir_mass, slot + 1)

dec shell_sum_dir_loop(dir_mass: [num], slot: num, target_h: num, acc: num) -> num:
    select(
        slot >= 64,
        acc,
        shell_sum_dir_loop(
            dir_mass,
            slot + 1,
            target_h,
            acc + select(q4_hamming(slot // 4) == target_h, dir_mass[slot], 0),
        ),
    )

dec shell_sum_none_loop(none_mass: [num], v: num, target_h: num, acc: num) -> num:
    select(
        v >= 16,
        acc,
        shell_sum_none_loop(
            none_mass,
            v + 1,
            target_h,
            acc + select(q4_hamming(v) == target_h, none_mass[v], 0),
        ),
    )

dec emit_shells_loop(dist: FullQ4Dist, steps: num, h: num) -> num:
    select(
        h >= 5,
        0,
        emit_shells_step(dist, steps, h),
    )

dec emit_shells_step(dist: FullQ4Dist, steps: num, h: num) -> num:
    let sh_mass = select(
        steps == 0,
        shell_sum_none_loop(dist.none_mass, 0, h, 0),
        shell_sum_dir_loop(dist.dir_mass, 0, h, 0),
    )
    let _w = write_stdout(join_text([\"shell \", num_to_text(h), \" \", num_to_text(sh_mass), \"\\n\"]))
    emit_shells_loop(dist, steps, h + 1)

dec main() -> ():
    let origin_vertex = {origin_vertex}
    let exclude_rev = {excl_lit}
    let axes = [{axes_joined}]
    let cut_lo = {cut_lo}
    let cut_hi = {cut_hi}
    let {dist_var} = propagate_q4_full_state(origin_vertex, exclude_rev, axes, cut_lo, cut_hi)
    let endpoint_total = {dist_var}.total
{falsifiers}
    let _hdr = write_stdout(join_text([\"scope {scope_name} symbol propagate_q4_full_state origin \", num_to_text(origin_vertex), \" window (\", num_to_text(cut_lo), \",\", num_to_text(cut_hi), \"] exclude_reversal \", num_to_text(exclude_rev), \" total \", num_to_text(endpoint_total), \"\\n\"]))
    let steps = cut_hi - cut_lo
    let _states = select(steps == 0, emit_none_states_loop({dist_var}.none_mass, 0), emit_dir_states_loop({dist_var}.dir_mass, 0))
    let _shells = emit_shells_loop({dist_var}, steps, 0)
",
        scope_name = scope.name,
        graph_sha = dag.graph_sha256,
        origin_vertex = eff.origin_vertex,
        excl_lit = excl_lit,
        axes_joined = axes_lit.join(", "),
        cut_lo = cut_lo,
        cut_hi = cut_hi,
        dist_var = dist_var,
        falsifiers = falsify_asserts.join("\n"),
    );

    Ok(code)
}

fn resolve_window_bounds(expr: &Expr, scope: &ScopeDecl) -> Result<(i128, i128), String> {
    match expr {
        Expr::Window { start, end } => {
            let lo = eval_const_int(start)?;
            let hi = eval_const_int(end)?;
            Ok((lo, hi))
        }
        Expr::Ident(name) => {
            let g = scope
                .givens
                .iter()
                .find(|g| g.name == *name)
                .ok_or_else(|| format!("unknown window premise '{}'", name))?;
            let def = g.default_expr.as_ref().ok_or_else(|| {
                format!(
                    "window premise '{}' requires concrete (lo, hi] bounds",
                    name
                )
            })?;
            resolve_window_bounds(def, scope)
        }
        _ => Err("expected half-open window literal (lo, hi]".to_string()),
    }
}

fn eval_const_int(expr: &Expr) -> Result<i128, String> {
    match expr {
        Expr::Int(n) => Ok(*n),
        Expr::Unary {
            op: cicode_front::ast::UnaryOp::Neg,
            operand,
        } => eval_const_int(operand)?
            .checked_neg()
            .ok_or_else(|| "integer window endpoint negation overflow".to_string()),
        _ => Err("expected exact integer window endpoint".to_string()),
    }
}

fn lower_markov_falsifier(expr: &Expr, dist_var: &str) -> Option<String> {
    match expr {
        Expr::Int(n) => Some(n.to_string()),
        Expr::Field { base, field } => {
            if matches!(base.as_ref(), Expr::Ident(id) if id == dist_var) && field == "total" {
                Some("endpoint_total".to_string())
            } else {
                None
            }
        }
        Expr::Binary { op, left, right } => {
            let l = lower_markov_falsifier(left, dist_var)?;
            let r = lower_markov_falsifier(right, dist_var)?;
            Some(format!("({} {} {})", l, op.as_str(), r))
        }
        _ => None,
    }
}
