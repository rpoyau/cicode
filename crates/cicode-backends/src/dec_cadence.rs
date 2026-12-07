//! Pure-`num` D.E.C. lowering for:
//! 1. Shared Main declaration consumer imports (`aod.main.cadence_ratio`, `Target::DecCadence`).
//! 2. Completed-bip recurrence timeline scopes (`lexicon bip_timeline`, `Target::DecTimeline`).

use std::collections::BTreeMap;

use cicode_core::dag::CiDag;
use cicode_core::json::JsonValue;
use cicode_front::ast::{Expr, ScopeDecl, Stmt};

use crate::jit::check_scope_no_reserved_idents;
use crate::{eval_const_i128_in_scope, eval_const_int_list_in_scope, eval_const_window_in_scope};

pub fn emit_dec_cadence(
    dag: &CiDag,
    scope: &ScopeDecl,
    imported_declarations: &BTreeMap<String, JsonValue>,
) -> Result<String, String> {
    check_scope_no_reserved_idents(scope)?;
    let decl = imported_declarations.get("aod.main.cadence_ratio").ok_or(
        "dec-cadence requires an admitted 'use declaration aod.main.cadence_ratio ...' import",
    )?;

    let decl_sha = decl
        .get("declaration_sha256")
        .and_then(JsonValue::as_str)
        .ok_or("imported declaration missing declaration_sha256")?;
    let unit_path = decl
        .get("source")
        .and_then(|s| s.get("unit"))
        .and_then(JsonValue::as_str)
        .unwrap_or("typst/sections/06_wave_state_relational_time.typ");
    let premises: Vec<String> = decl
        .get("premises")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    // Resolve adapter module::symbol from `adapter_entry` given or scope convention.
    let mut adapter_module = None;
    let mut adapter_fn = None;
    let mut profile_str = "coupled_wavelet_reference".to_string();
    let mut compared_id: i128 = 1;
    let mut reference_id: i128 = 2;
    let mut win_lo: i128 = 0;
    let mut win_hi: i128 = 100;
    let mut comp_returns_opt: Option<Vec<i128>> = None;
    let mut ref_returns_opt: Option<Vec<i128>> = None;

    for g in &scope.givens {
        match (g.name.as_str(), &g.default_expr) {
            ("adapter_entry", Some(Expr::Str(s))) => {
                let parts: Vec<&str> = s.split("::").collect();
                if parts.len() == 3 && parts[0] == "local" {
                    adapter_module = Some(parts[1].to_string());
                    adapter_fn = Some(parts[2].to_string());
                } else {
                    return Err(format!(
                        "invalid adapter_entry '{}'; expected 'local::<module>::<fn>'",
                        s
                    ));
                }
            }
            ("adapter_entry", Some(other)) => {
                return Err(format!(
                    "adapter_entry premise must be string literal, got '{}'",
                    other.to_canonical_string()
                ));
            }
            ("profile", Some(Expr::Str(p))) => profile_str = p.clone(),
            ("profile", Some(other)) => {
                return Err(format!(
                    "profile premise must be string literal, got '{}'",
                    other.to_canonical_string()
                ));
            }
            ("boundary", Some(Expr::Str(_))) => {}
            ("boundary", Some(other)) => {
                return Err(format!(
                    "boundary premise must be string literal, got '{}'",
                    other.to_canonical_string()
                ));
            }
            ("compared_lineage", Some(expr)) => {
                compared_id = eval_const_i128_in_scope(expr, Some(scope), 0)?;
            }
            ("reference_lineage", Some(expr)) => {
                reference_id = eval_const_i128_in_scope(expr, Some(scope), 0)?;
            }
            ("window", Some(expr)) => {
                let (lo, hi) = eval_const_window_in_scope(expr, Some(scope), 0)?;
                win_lo = lo;
                win_hi = hi;
            }
            ("bound_contacts", Some(expr)) => {
                let cs = eval_const_int_list_in_scope(expr, Some(scope), 0)?;
                if let Some(neg) = cs.iter().find(|&&t| t < 0) {
                    return Err(format!(
                        "HOLD_INVALID_CONTACT: negative bound_contacts entry {} is forbidden",
                        neg
                    ));
                }
            }
            ("compared_returns", Some(expr)) => {
                let rs = eval_const_int_list_in_scope(expr, Some(scope), 0)?;
                if let Some(neg) = rs.iter().find(|&&t| t < 0) {
                    return Err(format!(
                        "HOLD_INVALID_RETURN_HISTORY: negative compared_returns timestamp {} is forbidden",
                        neg
                    ));
                }
                comp_returns_opt = Some(rs);
            }
            ("reference_returns", Some(expr)) => {
                let rs = eval_const_int_list_in_scope(expr, Some(scope), 0)?;
                if let Some(neg) = rs.iter().find(|&&t| t < 0) {
                    return Err(format!(
                        "HOLD_INVALID_RETURN_HISTORY: negative reference_returns timestamp {} is forbidden",
                        neg
                    ));
                }
                ref_returns_opt = Some(rs);
            }
            _ => {}
        }
    }

    // Also extract inline constant arguments on `evaluate_cadence` clauses if supplied directly.
    for st in &scope.steps {
        for stmt in &st.body {
            if let Stmt::ActionChain { clauses, .. } = stmt {
                for (_, cl) in clauses {
                    if cl.verb == "evaluate_cadence" {
                        if let Some(dobj) = &cl.direct_object {
                            if !matches!(dobj, Expr::Ident(_)) {
                                compared_id = eval_const_i128_in_scope(dobj, Some(scope), 0)?;
                            }
                        }
                        for (prep, arg) in &cl.prepositions {
                            match prep.as_str() {
                                "relative_to" if !matches!(arg, Expr::Ident(_)) => {
                                    reference_id = eval_const_i128_in_scope(arg, Some(scope), 0)?;
                                }
                                "over" if !matches!(arg, Expr::Ident(_)) => {
                                    let (lo, hi) = eval_const_window_in_scope(arg, Some(scope), 0)?;
                                    win_lo = lo;
                                    win_hi = hi;
                                }
                                "with" if !matches!(arg, Expr::Ident(_)) => {
                                    let cs = eval_const_int_list_in_scope(arg, Some(scope), 0)?;
                                    if let Some(neg) = cs.iter().find(|&&t| t < 0) {
                                        return Err(format!(
                                            "HOLD_INVALID_CONTACT: negative bound_contacts entry {} is forbidden",
                                            neg
                                        ));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    if compared_id == reference_id {
        return Err(
            "HOLD_ALIASED_LINEAGE: compared_lineage and reference_lineage must be distinct"
                .to_string(),
        );
    }
    if win_lo < 0 || win_lo >= win_hi {
        return Err(format!(
            "HOLD_INVALID_WINDOW: expected nonnegative half-open window 0 <= lo < hi, got ({}, {}]",
            win_lo, win_hi
        ));
    }
    if let (Some(cr), Some(rr)) = (&comp_returns_opt, &ref_returns_opt) {
        if cr.is_empty() && rr.is_empty() {
            return Err(
                "HOLD_MISSING_HISTORY: compared_returns and reference_returns cannot both be empty"
                    .to_string(),
            );
        }
    }

    let (module, entry_fn) = match (adapter_module, adapter_fn) {
        (Some(m), Some(f)) => (m, f),
        _ => match scope.name.as_str() {
            s if s.contains("manual_two") || s.contains("manual2") => (
                "manual_two_cadence_adapter".to_string(),
                "run_manual_two_cadence".to_string(),
            ),
            _ => (
                "manual_one_cadence_adapter".to_string(),
                "run_manual_one_cadence".to_string(),
            ),
        },
    };

    Ok(format!(
        "\
# AUTO-GENERATED BY `cicode compile --target dec-cadence`
# Consumer scope: {scope_name}
# Graph SHA-256: {graph_sha}
# Imported Main declaration: aod.main.cadence_ratio
# Declaration SHA-256: {decl_sha}
# Main unit: {unit_path}
# Premises: {premises}
use local::{module}:
    {entry_fn}
use aod::sys:
    write_stdout
use dec::stdlib::text:
    join_text

dec main() -> ():
    let compared_lineage = {compared_id}
    let reference_lineage = {reference_id}
    let win_lo = {win_lo}
    let win_hi = {win_hi}
    assert compared_lineage != reference_lineage
    assert win_lo >= 0 and win_lo < win_hi
    let _hdr = write_stdout(join_text([\"declaration aod.main.cadence_ratio sha256 {decl_sha_esc} scope {scope_name_esc} profile {profile_str}\\n\"]))
    let _ok = {entry_fn}(\"{decl_sha_esc}\", compared_lineage, reference_lineage, win_lo, win_hi)
    assert _ok == 1
",
        scope_name = scope.name,
        scope_name_esc = escape_dec_str(&scope.name),
        graph_sha = dag.graph_sha256,
        decl_sha = decl_sha,
        decl_sha_esc = escape_dec_str(decl_sha),
        unit_path = unit_path,
        premises = premises.join(", "),
        module = module,
        entry_fn = entry_fn,
        compared_id = compared_id,
        reference_id = reference_id,
        win_lo = win_lo,
        win_hi = win_hi,
        profile_str = escape_dec_str(&profile_str),
    ))
}

pub fn emit_dec_timeline(dag: &CiDag, scope: &ScopeDecl) -> Result<String, String> {
    check_scope_no_reserved_idents(scope)?;
    if !dag.lexicon_pins.contains_key("bip_timeline") {
        return Err("dec-timeline requires 'use lexicon bip_timeline'".to_string());
    }

    let mut reference_clock = "ref_clock".to_string();
    let mut event_id: i128 = 0;
    let mut initial_due: i128 = 0;
    let mut stride_bips: i128 = 1;
    let mut observations: Vec<i128> = Vec::new();

    for g in &scope.givens {
        match (g.name.as_str(), &g.default_expr) {
            ("reference_clock", Some(Expr::Str(s))) => reference_clock = s.clone(),
            ("reference_clock", Some(other)) => {
                return Err(format!(
                    "reference_clock premise must be string literal, got '{}'",
                    other.to_canonical_string()
                ));
            }
            ("event_id", Some(expr)) => {
                event_id = eval_const_i128_in_scope(expr, Some(scope), 0)?;
            }
            ("initial_due", Some(expr)) => {
                initial_due = eval_const_i128_in_scope(expr, Some(scope), 0)?;
            }
            ("stride_bips", Some(expr)) => {
                stride_bips = eval_const_i128_in_scope(expr, Some(scope), 0)?;
            }
            ("observations", Some(expr)) => {
                observations = eval_const_int_list_in_scope(expr, Some(scope), 0)?;
            }
            _ => {}
        }
    }

    // Also honor inline constant operands directly on `repeat_bip` action clauses.
    for st in &scope.steps {
        for stmt in &st.body {
            if let Stmt::ActionChain { clauses, .. } = stmt {
                for (_, cl) in clauses {
                    if cl.verb == "repeat_bip" {
                        if let Some(dobj) = &cl.direct_object {
                            if !matches!(dobj, Expr::Ident(_)) {
                                event_id = eval_const_i128_in_scope(dobj, Some(scope), 0)?;
                            }
                        }
                        for (prep, arg) in &cl.prepositions {
                            match prep.as_str() {
                                "on" if !matches!(arg, Expr::Ident(_)) => match arg {
                                    Expr::Str(s) => reference_clock = s.clone(),
                                    other => {
                                        return Err(format!(
                                            "repeat_bip 'on' reference must be string, got '{}'",
                                            other.to_canonical_string()
                                        ));
                                    }
                                },
                                "from" if !matches!(arg, Expr::Ident(_)) => {
                                    initial_due = eval_const_i128_in_scope(arg, Some(scope), 0)?;
                                }
                                "with" if !matches!(arg, Expr::Ident(_)) => {
                                    stride_bips = eval_const_i128_in_scope(arg, Some(scope), 0)?;
                                }
                                "at" if !matches!(arg, Expr::Ident(_)) => {
                                    observations =
                                        eval_const_int_list_in_scope(arg, Some(scope), 0)?;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    if stride_bips < 1 || initial_due < 0 {
        return Err(
            "HOLD_INVALID_BIP_RECURRENCE: stride_bips >= 1 and initial_due >= 0 required"
                .to_string(),
        );
    }
    if let Some(neg_obs) = observations.iter().find(|&&v| v < 0) {
        return Err(format!(
            "HOLD_INVALID_BIP_OBSERVATION: negative bip observation {} is forbidden",
            neg_obs
        ));
    }

    let obs_lits: Vec<String> = observations.iter().map(ToString::to_string).collect();
    Ok(format!(
        "\
# AUTO-GENERATED BY `cicode compile --target dec-timeline`
# Source scope: {scope_name}
# Graph SHA-256: {graph_sha}
use aod::sys:
    num_to_text, write_stdout
use dec::stdlib::text:
    join_text

dec step_bip_loop(obs_list: [num], idx: num, n: num, ev_id: num, stride: num, cur_due: num) -> num:
    select(
        idx >= n,
        cur_due,
        step_bip_one(obs_list, idx, n, ev_id, stride, cur_due),
    )

dec step_bip_one(obs_list: [num], idx: num, n: num, ev_id: num, stride: num, cur_due: num) -> num:
    let obs = obs_list[idx]
    assert obs >= 0
    let fired = obs >= cur_due
    let next_due = select(fired, cur_due + stride, cur_due)
    let status = select(fired, \"emitted\", \"idle\")
    let _w = write_stdout(join_text([\"event \", num_to_text(ev_id), \" ref {reference_clock} obs \", num_to_text(obs), \" status \", status, \" due \", num_to_text(next_due), \"\\n\"]))
    step_bip_loop(obs_list, idx + 1, n, ev_id, stride, next_due)

dec main() -> ():
    let ev_id = {event_id}
    let init_due = {initial_due}
    let stride = {stride_bips}
    assert stride >= 1 and init_due >= 0
    let obs: [num] = [{obs_joined}]
    let _final_due = step_bip_loop(obs, 0, len(obs), ev_id, stride, init_due)
",
        scope_name = scope.name,
        graph_sha = dag.graph_sha256,
        reference_clock = escape_dec_str(&reference_clock),
        event_id = event_id,
        initial_due = initial_due,
        stride_bips = stride_bips,
        obs_joined = obs_lits.join(", "),
    ))
}

fn escape_dec_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

#[cfg(test)]
mod tests {
    use super::escape_dec_str;

    #[test]
    fn escapes_dec_string_special_chars() {
        assert_eq!(
            escape_dec_str("a\\b\"c\nd\re\tf"),
            "a\\\\b\\\"c\\nd\\re\\tf"
        );
    }
}
