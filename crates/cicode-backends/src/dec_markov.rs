//! Parameterized pure-`num` D.E.C. lowering for `lexicon markov` (`propagate <model> over <cuts>`).
//!
//! Propagates the complete labelled `(vertex, previous_axis)` state distribution (`16` initial
//! `(v, null)` slots + `64` directed `(v, axis)` slots) before any optional Hamming-shell projection.

use cicode_core::dag::CiDag;
use cicode_core::json::{JsonValue, parse_json};
use cicode_front::ast::{ActionClause, ChainJoin, Expr, ScopeDecl, Stmt};

use crate::jit::check_scope_no_reserved_idents;
use crate::{
    DomainPureVal, build_domain_pure_env, eval_const_i128_in_scope, eval_const_int_list_in_scope,
    eval_const_window_in_scope, is_valid_dec_ident, lower_domain_bool_expr, ordered_scope_steps,
    sanitize_dec_comment,
};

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
            if admissible_axes.contains(&a) {
                return Err(format!("r05_q4 duplicate axis {}", a));
            }
            admissible_axes.push(a);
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

pub(crate) fn parse_model_tag_origin(tag: &str) -> Result<Option<i128>, String> {
    let Some(rest) = tag.split("origin=").nth(1) else {
        return Ok(None);
    };
    let mut tok = String::new();
    for (idx, ch) in rest.chars().enumerate() {
        if idx == 0 && ch == '-' {
            tok.push('-');
        } else if ch.is_ascii_digit() {
            tok.push(ch);
        } else {
            break;
        }
    }
    if tok.is_empty() || tok == "-" {
        return Err(format!(
            "invalid origin=<int> in finite_model tag '{}'",
            tag
        ));
    }
    let ov = tok
        .parse::<i128>()
        .map_err(|_| format!("invalid origin=<int> in finite_model tag '{}'", tag))?;
    if !(0..=15).contains(&ov) {
        return Err(format!("origin_vertex {} out of Q4 range 0..=15", ov));
    }
    Ok(Some(ov))
}

pub fn emit_dec_markov(
    dag: &CiDag,
    scope: &ScopeDecl,
    params: &MarkovLoweringParams,
) -> Result<String, String> {
    check_scope_no_reserved_idents(scope)?;
    if !dag.lexicon_pins.contains_key("markov") {
        return Err("dec-markov requires 'use lexicon markov'".to_string());
    }

    let mut domain_env = build_domain_pure_env(scope, "dec-markov")?;

    // Inspect EVERY statement in EVERY step in canonical topological order:
    // locate the unique `propagate <model> over <cuts> yielding ... <dist>` action,
    // lower `verify` / `check` / `require` gates and `Stmt::Hold`, and fail closed on any other statement or verb.
    let mut found_propagate: Option<(&ActionClause, String)> = None;
    let mut pre_prop_asserts: Vec<String> = Vec::new();
    let mut post_prop_asserts: Vec<String> = Vec::new();
    for st in ordered_scope_steps(dag, scope)? {
        for stmt in &st.body {
            match stmt {
                Stmt::ActionChain { clauses, .. } => {
                    for (join, cl) in clauses {
                        let _ = join;
                        for b in &cl.yields {
                            if !is_valid_dec_ident(&b.name) {
                                return Err(format!(
                                    "line {}: identifier '{}' is not a valid D.E.C. binding identifier in dec-markov lowering",
                                    b.line, b.name
                                ));
                            }
                        }
                        if cl.verb == "propagate" {
                            if found_propagate.is_some() {
                                return Err(format!(
                                    "line {}: duplicate 'propagate' action in dec-markov scope '{}'",
                                    cl.line, scope.name
                                ));
                            }
                            if cl.yields.len() != 1 {
                                return Err(
                                    "propagate step must yield a single distribution binding"
                                        .to_string(),
                                );
                            }
                            let out_name = cl.yields[0].name.clone();
                            domain_env.fields.insert(
                                (out_name.clone(), "total".to_string()),
                                DomainPureVal::Num("__cicode_mk_endpoint_total".to_string()),
                            );
                            found_propagate = Some((cl, out_name));
                        } else if matches!(cl.verb.as_str(), "verify" | "check" | "require") {
                            if !cl.prepositions.is_empty() {
                                return Err(format!(
                                    "line {}: prepositional gate '{}' is unsupported in dec-markov lowering",
                                    cl.line, cl.verb
                                ));
                            }
                            let obj = cl.direct_object.as_ref().ok_or_else(|| {
                                format!(
                                    "line {}: gate '{}' requires a boolean condition in dec-markov",
                                    cl.line, cl.verb
                                )
                            })?;
                            let cond_dec = lower_domain_bool_expr(obj, &domain_env)
                                .map_err(|e| format!("line {}: {}", cl.line, e))?;
                            let assert_line = format!("    assert ({})", cond_dec);
                            if found_propagate.is_some() {
                                post_prop_asserts.push(assert_line);
                            } else {
                                pre_prop_asserts.push(assert_line);
                            }
                            for b in &cl.yields {
                                domain_env
                                    .vars
                                    .insert(b.name.clone(), DomainPureVal::Bool("1".to_string()));
                            }
                        } else {
                            return Err(format!(
                                "line {}: unsupported action verb '{}' in dec-markov scope '{}'",
                                cl.line, cl.verb, scope.name
                            ));
                        }
                    }
                }
                Stmt::Hold { code, .. } => {
                    let target = if found_propagate.is_some() {
                        &mut post_prop_asserts
                    } else {
                        &mut pre_prop_asserts
                    };
                    target.push(format!("    # hold {}", sanitize_dec_comment(code)));
                    target.push("    assert 0 == 1".to_string());
                }
                Stmt::When { line, .. }
                | Stmt::ForEach { line, .. }
                | Stmt::Quarantine { line, .. }
                | Stmt::WhileLoop { line, .. } => {
                    return Err(format!(
                        "line {}: unsupported imperative statement in dec-markov scope '{}'",
                        line, scope.name
                    ));
                }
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

    let (cut_lo, cut_hi) = eval_const_window_in_scope(over_expr, Some(scope), 0)?;
    if cut_hi < cut_lo || cut_lo < 0 {
        return Err(format!(
            "invalid propagation window ({}, {}]: require 0 <= lo <= hi",
            cut_lo, cut_hi
        ));
    }

    // Validate all declared window/origin/axes premise overrides fail-closed!
    let mut eff = params.clone();
    for g in &scope.givens {
        if g.noun_type == "window" {
            if let Some(def) = &g.default_expr {
                let (w_lo, w_hi) = eval_const_window_in_scope(def, Some(scope), 0)?;
                if w_hi < w_lo || w_lo < 0 {
                    return Err(format!(
                        "invalid window premise '{}' = ({}, {}]: require 0 <= lo <= hi",
                        g.name, w_lo, w_hi
                    ));
                }
            }
        }
        if g.name == "origin_vertex" {
            if let Some(def) = &g.default_expr {
                let v = eval_const_i128_in_scope(def, Some(scope), 0)?;
                if !(0..=15).contains(&v) {
                    return Err(format!("origin_vertex {} out of Q4 range 0..=15", v));
                }
                eff.origin_vertex = v;
            }
        } else if g.noun_type == "finite_model" {
            if let Some(def) = &g.default_expr {
                let Expr::Str(tag) = def else {
                    return Err(format!(
                        "finite_model premise '{}' default must be string literal, got '{}'",
                        g.name,
                        def.to_canonical_string()
                    ));
                };
                if tag.contains("immediate_reversal") || tag.contains("allow_reversal") {
                    eff.exclude_reversal = false;
                } else if tag.contains("incoming_axis_memory") || tag.contains("exclude_reversal") {
                    eff.exclude_reversal = true;
                }
                if let Some(ov) = parse_model_tag_origin(tag)? {
                    eff.origin_vertex = ov;
                }
            }
        } else if g.name == "legal_axes" || g.name == "axes" {
            if let Some(def) = &g.default_expr {
                let xs = eval_const_int_list_in_scope(def, Some(scope), 0)?;
                if xs.is_empty() {
                    return Err(format!("premise '{}' must be non-empty", g.name));
                }
                let mut parsed = Vec::with_capacity(xs.len());
                for a in xs {
                    if !(0..=3).contains(&a) {
                        return Err(format!("axis {} out of 0..=3", a));
                    }
                    if parsed.contains(&a) {
                        return Err(format!("duplicate axis {} in '{}'", a, g.name));
                    }
                    parsed.push(a);
                }
                eff.admissible_axes = parsed;
            }
        }
    }

    // Verify `emit` references the yielded distribution.
    if scope.emits.is_empty()
        || !scope
            .emits
            .iter()
            .all(|(e, _)| matches!(e, Expr::Ident(id) if id == &dist_var))
    {
        return Err("dec-markov scope must emit its propagated distribution".to_string());
    }

    // Lower `falsify when:` assertions (explicitly validating operators and failing closed on unsupported forms).
    let mut falsify_asserts = post_prop_asserts;
    let mut saw_falsifier = false;
    for (fexpr, line) in &scope.falsifiers {
        let lowered = lower_domain_bool_expr(fexpr, &domain_env).map_err(|e| {
            format!(
                "line {}: unsupported falsifier expression in dec-markov: {}",
                line, e
            )
        })?;
        falsify_asserts.push(format!("    assert not ({})", lowered));
        saw_falsifier = true;
    }
    if !saw_falsifier {
        falsify_asserts.push("    assert not (__cicode_mk_endpoint_total != 1)".to_string());
    }

    let pre_prop_block = if pre_prop_asserts.is_empty() {
        String::new()
    } else {
        format!("{}\n", pre_prop_asserts.join("\n"))
    };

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

struct __cicode_mk_FullQ4Dist:
    none_mass: [num]
    dir_mass: [num]
    total: num

dec __cicode_mk_zeros_loop(rem: num, acc: [num]) -> [num]:
    select(rem <= 0, acc, __cicode_mk_zeros_loop(rem - 1, push(acc, 0)))

dec __cicode_mk_add_slot(xs: [num], idx: num, delta: num) -> [num]:
    concat(slice(xs, 0, idx), concat([xs[idx] + delta], slice(xs, idx + 1, len(xs))))

dec __cicode_mk_sum_vec_loop(xs: [num], idx: num, n: num, acc: num) -> num:
    select(idx >= n, acc, __cicode_mk_sum_vec_loop(xs, idx + 1, n, acc + xs[idx]))

dec __cicode_mk_filter_elig_loop(axes: [num], idx: num, n: num, exclude_rev: num, prev_a: num, acc: [num]) -> [num]:
    select(
        idx >= n,
        acc,
        __cicode_mk_filter_elig_loop(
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

dec __cicode_mk_scatter_axes_loop(v: num, step_mass: num, elig: [num], idx: num, n: num, dir_acc: [num]) -> [num]:
    select(
        idx >= n,
        dir_acc,
        __cicode_mk_scatter_axes_loop(
            v,
            step_mass,
            elig,
            idx + 1,
            n,
            __cicode_mk_add_slot(dir_acc, (q4_flip_axis(v, elig[idx]) * 4) + elig[idx], step_mass),
        ),
    )

dec __cicode_mk_step_prev_axes_loop(v: num, prev_a: num, cur_dir: [num], exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    select(
        prev_a >= 4,
        dir_acc,
        __cicode_mk_step_prev_axes_one(v, prev_a, cur_dir, exclude_rev, axes, dir_acc),
    )

dec __cicode_mk_step_prev_axes_one(v: num, prev_a: num, cur_dir: [num], exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    let m = cur_dir[(v * 4) + prev_a]
    let empty_a: [num] = []
    let elig = __cicode_mk_filter_elig_loop(axes, 0, len(axes), exclude_rev, prev_a, empty_a)
    let next_dir = select(
        m == 0,
        dir_acc,
        __cicode_mk_scatter_axes_loop(v, m / len(elig), elig, 0, len(elig), dir_acc),
    )
    __cicode_mk_step_prev_axes_loop(v, prev_a + 1, cur_dir, exclude_rev, axes, next_dir)

dec __cicode_mk_step_vertices_loop(v: num, dist: __cicode_mk_FullQ4Dist, exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    select(
        v >= 16,
        dir_acc,
        __cicode_mk_step_vertices_one(v, dist, exclude_rev, axes, dir_acc),
    )

dec __cicode_mk_step_vertices_one(v: num, dist: __cicode_mk_FullQ4Dist, exclude_rev: num, axes: [num], dir_acc: [num]) -> [num]:
    let nm = dist.none_mass[v]
    let after_none = select(
        nm == 0,
        dir_acc,
        __cicode_mk_scatter_axes_loop(v, nm / len(axes), axes, 0, len(axes), dir_acc),
    )
    let after_dir = __cicode_mk_step_prev_axes_loop(v, 0, dist.dir_mass, exclude_rev, axes, after_none)
    __cicode_mk_step_vertices_loop(v + 1, dist, exclude_rev, axes, after_dir)

dec __cicode_mk_q4_full_step_one(dist: __cicode_mk_FullQ4Dist, exclude_rev: num, axes: [num]) -> __cicode_mk_FullQ4Dist:
    let empty_n: [num] = []
    let z16 = __cicode_mk_zeros_loop(16, empty_n)
    let z64 = __cicode_mk_zeros_loop(64, empty_n)
    let next_dir = __cicode_mk_step_vertices_loop(0, dist, exclude_rev, axes, z64)
    let tot = __cicode_mk_sum_vec_loop(next_dir, 0, 64, 0)
    __cicode_mk_FullQ4Dist(z16, next_dir, tot)

dec __cicode_mk_propagate_steps_loop(rem: num, dist: __cicode_mk_FullQ4Dist, exclude_rev: num, axes: [num]) -> __cicode_mk_FullQ4Dist:
    select(
        rem <= 0,
        dist,
        __cicode_mk_propagate_steps_loop(rem - 1, __cicode_mk_q4_full_step_one(dist, exclude_rev, axes), exclude_rev, axes),
    )

dec propagate_q4_full_state(origin_vertex: num, exclude_rev: num, axes: [num], cut_lo: num, cut_hi: num) -> __cicode_mk_FullQ4Dist:
    assert origin_vertex >= 0 and origin_vertex <= 15
    assert cut_lo >= 0 and cut_hi >= cut_lo and len(axes) >= 1
    let empty_n: [num] = []
    let z16 = __cicode_mk_add_slot(__cicode_mk_zeros_loop(16, empty_n), origin_vertex, 1)
    let z64 = __cicode_mk_zeros_loop(64, empty_n)
    let init = __cicode_mk_FullQ4Dist(z16, z64, 1)
    __cicode_mk_propagate_steps_loop(cut_hi - cut_lo, init, exclude_rev, axes)

dec __cicode_mk_emit_none_states_loop(none_mass: [num], v: num) -> num:
    select(
        v >= 16,
        0,
        __cicode_mk_emit_none_states_step(none_mass, v),
    )

dec __cicode_mk_emit_none_states_step(none_mass: [num], v: num) -> num:
    let _w = write_stdout(join_text([\"state (\", num_to_text(v), \",null) \", num_to_text(none_mass[v]), \"\\n\"]))
    __cicode_mk_emit_none_states_loop(none_mass, v + 1)

dec __cicode_mk_emit_dir_states_loop(dir_mass: [num], slot: num) -> num:
    select(
        slot >= 64,
        0,
        __cicode_mk_emit_dir_states_step(dir_mass, slot),
    )

dec __cicode_mk_emit_dir_states_step(dir_mass: [num], slot: num) -> num:
    let v = slot // 4
    let a = slot % 4
    let _w = write_stdout(join_text([\"state (\", num_to_text(v), \",\", num_to_text(a), \") \", num_to_text(dir_mass[slot]), \"\\n\"]))
    __cicode_mk_emit_dir_states_loop(dir_mass, slot + 1)

dec __cicode_mk_shell_sum_dir_loop(dir_mass: [num], slot: num, target_h: num, acc: num) -> num:
    select(
        slot >= 64,
        acc,
        __cicode_mk_shell_sum_dir_loop(
            dir_mass,
            slot + 1,
            target_h,
            acc + select(q4_hamming(slot // 4) == target_h, dir_mass[slot], 0),
        ),
    )

dec __cicode_mk_shell_sum_none_loop(none_mass: [num], v: num, target_h: num, acc: num) -> num:
    select(
        v >= 16,
        acc,
        __cicode_mk_shell_sum_none_loop(
            none_mass,
            v + 1,
            target_h,
            acc + select(q4_hamming(v) == target_h, none_mass[v], 0),
        ),
    )

dec __cicode_mk_emit_shells_loop(dist: __cicode_mk_FullQ4Dist, steps: num, h: num) -> num:
    select(
        h >= 5,
        0,
        __cicode_mk_emit_shells_step(dist, steps, h),
    )

dec __cicode_mk_emit_shells_step(dist: __cicode_mk_FullQ4Dist, steps: num, h: num) -> num:
    let sh_mass = select(
        steps == 0,
        __cicode_mk_shell_sum_none_loop(dist.none_mass, 0, h, 0),
        __cicode_mk_shell_sum_dir_loop(dist.dir_mass, 0, h, 0),
    )
    let _w = write_stdout(join_text([\"shell \", num_to_text(h), \" \", num_to_text(sh_mass), \"\\n\"]))
    __cicode_mk_emit_shells_loop(dist, steps, h + 1)

dec main() -> ():
    let __cicode_mk_origin_vertex = {origin_vertex}
    let __cicode_mk_exclude_rev = {excl_lit}
    let __cicode_mk_axes = [{axes_joined}]
    let __cicode_mk_cut_lo = {cut_lo}
    let __cicode_mk_cut_hi = {cut_hi}
{pre_prop_block}    let {dist_var} = propagate_q4_full_state(__cicode_mk_origin_vertex, __cicode_mk_exclude_rev, __cicode_mk_axes, __cicode_mk_cut_lo, __cicode_mk_cut_hi)
    let __cicode_mk_endpoint_total = {dist_var}.total
{falsifiers}
    let __cicode_mk_hdr = write_stdout(join_text([\"scope {scope_name} symbol propagate_q4_full_state origin \", num_to_text(__cicode_mk_origin_vertex), \" window (\", num_to_text(__cicode_mk_cut_lo), \",\", num_to_text(__cicode_mk_cut_hi), \"] exclude_reversal \", num_to_text(__cicode_mk_exclude_rev), \" total \", num_to_text(__cicode_mk_endpoint_total), \"\\n\"]))
    let __cicode_mk_steps = __cicode_mk_cut_hi - __cicode_mk_cut_lo
    let __cicode_mk_states = select(__cicode_mk_steps == 0, __cicode_mk_emit_none_states_loop({dist_var}.none_mass, 0), __cicode_mk_emit_dir_states_loop({dist_var}.dir_mass, 0))
    let __cicode_mk_shells = __cicode_mk_emit_shells_loop({dist_var}, __cicode_mk_steps, 0)
",
        scope_name = sanitize_dec_comment(&scope.name),
        graph_sha = sanitize_dec_comment(&dag.graph_sha256),
        origin_vertex = eff.origin_vertex,
        excl_lit = excl_lit,
        axes_joined = axes_lit.join(", "),
        cut_lo = cut_lo,
        cut_hi = cut_hi,
        pre_prop_block = pre_prop_block,
        dist_var = dist_var,
        falsifiers = falsify_asserts.join("\n"),
    );

    Ok(code)
}
