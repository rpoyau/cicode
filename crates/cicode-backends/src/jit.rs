//! Native pure-`num` D.E.C. execution backends:
//! - `Target::DecPure` (`emit_dec_pure`): executable pure-`num` lowering for arithmetic,
//!   `when ... otherwise` guards, bounded `for each` loops, `falsify when:` assertions,
//!   runtime `cli_args()` parameters, and `local::` D.E.C. adapters.
//! - `run_dec_aot`: static ELF compilation & execution via `AOD_DEC_BIN` (`dec build`).
//! - `JitSession` (`open`, `admit`, `admit_with_options`, `invoke`, `close`): callable Rust
//!   library API and CLI engine delegating native machine-code generation & execution to
//!   `dec jit --evidence`, with content-addressed frontend/backend caching and joined
//!   `aod.dec.jit.events.v1` + `CICODE_JIT` JSONL witness emission.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use cicode_core::dag::CiDag;
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_core::sha256::sha256_hex;
use cicode_front::ast::{
    ActionClause, BinaryOp, Expr, ScopeDecl, Stmt, UnaryOp, scope_semantic_sha256,
};
use cicode_front::checker::{CheckResult, check_program_with_base, check_source_with_base};
use cicode_front::compact_manual::{CompactCatalog, expand_compact_bytes, is_compact_source};

use crate::dec_markov::MarkovLoweringParams;
use crate::markov_analysis::atomic_publish_files;
use crate::{
    CompileContext, Target, compile_scope_with_context, is_valid_dec_ident, ordered_scope_steps,
    parse_local_adapter_entry, sanitize_dec_comment,
};

pub const JIT_ABI_V1: &str = "dec-num-jit-linux-x86_64-v1";
pub const JIT_EVENTS_SCHEMA: &str = "aod.dec.jit.events.v1";

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Pure-`num` Executable D.E.C. Lowering (`Target::DecPure`)
// ============================================================================

pub fn scope_has_foundation_null(scope: &ScopeDecl) -> bool {
    for g in &scope.givens {
        if g.noun_type == "foundation" {
            return true;
        }
        if g.default_expr
            .as_ref()
            .is_some_and(Expr::contains_foundation_null)
            || g.domain_expr
                .as_ref()
                .is_some_and(Expr::contains_foundation_null)
        {
            return true;
        }
    }
    for st in &scope.steps {
        if stmts_have_foundation_null(&st.body) {
            return true;
        }
    }
    for (e, _) in &scope.emits {
        if e.contains_foundation_null() {
            return true;
        }
    }
    for (e, _) in &scope.falsifiers {
        if e.contains_foundation_null() {
            return true;
        }
    }
    false
}

fn stmts_have_foundation_null(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Quarantine { body, .. } => {
                if stmts_have_foundation_null(body) {
                    return true;
                }
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (cond, body, _) in branches {
                    if cond.contains_foundation_null() || stmts_have_foundation_null(body) {
                        return true;
                    }
                }
                if let Some(ob) = otherwise {
                    if stmts_have_foundation_null(ob) {
                        return true;
                    }
                }
            }
            Stmt::ForEach { iter, body, .. } => {
                if iter.contains_foundation_null() || stmts_have_foundation_null(body) {
                    return true;
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                if cond.contains_foundation_null() || stmts_have_foundation_null(body) {
                    return true;
                }
            }
            Stmt::Hold { carrying, .. } => {
                if carrying
                    .as_ref()
                    .is_some_and(Expr::contains_foundation_null)
                {
                    return true;
                }
            }
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    if cl
                        .direct_object
                        .as_ref()
                        .is_some_and(Expr::contains_foundation_null)
                        || cl
                            .prepositions
                            .iter()
                            .any(|(_, e)| e.contains_foundation_null())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn is_reserved_cicode_ident(name: &str) -> bool {
    name.starts_with("_cicode_")
        || name.starts_with("__cicode_")
        || name.starts_with("__Cicode")
        || name.starts_with("__dec_jit_")
}

fn check_no_reserved_ident(name: &str) -> Result<(), String> {
    if is_reserved_cicode_ident(name) {
        return Err(format!(
            "reserved internal identifier '{}' starting with '_cicode_' / '__cicode_' / '__Cicode' / '__dec_jit_' is forbidden in dec-pure lowering",
            name
        ));
    }
    Ok(())
}

fn check_expr_no_reserved_idents(expr: &Expr) -> Result<(), String> {
    match expr {
        Expr::Ident(id) => check_no_reserved_ident(id),
        Expr::Field { base, field } => {
            check_no_reserved_ident(field)?;
            check_expr_no_reserved_idents(base)
        }
        Expr::Call { callee, args } => {
            check_no_reserved_ident(callee)?;
            for a in args {
                check_expr_no_reserved_idents(a)?;
            }
            Ok(())
        }
        Expr::Tuple(xs) | Expr::List(xs) | Expr::Set(xs) => {
            for x in xs {
                check_expr_no_reserved_idents(x)?;
            }
            Ok(())
        }
        Expr::Window { start, end } => {
            check_expr_no_reserved_idents(start)?;
            check_expr_no_reserved_idents(end)
        }
        Expr::Unary { operand, .. } => check_expr_no_reserved_idents(operand),
        Expr::Binary { left, right, .. } => {
            check_expr_no_reserved_idents(left)?;
            check_expr_no_reserved_idents(right)
        }
        _ => Ok(()),
    }
}

fn check_stmts_no_reserved_idents(stmts: &[Stmt]) -> Result<(), String> {
    for s in stmts {
        match s {
            Stmt::Quarantine { body, .. } => check_stmts_no_reserved_idents(body)?,
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (cond, body, _) in branches {
                    check_expr_no_reserved_idents(cond)?;
                    check_stmts_no_reserved_idents(body)?;
                }
                if let Some(ob) = otherwise {
                    check_stmts_no_reserved_idents(ob)?;
                }
            }
            Stmt::ForEach {
                var,
                iter,
                body,
                otherwise_hold,
                ..
            } => {
                check_no_reserved_ident(var)?;
                check_expr_no_reserved_idents(iter)?;
                check_stmts_no_reserved_idents(body)?;
                if let Some((_, Some(c))) = otherwise_hold {
                    check_expr_no_reserved_idents(c)?;
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                check_expr_no_reserved_idents(cond)?;
                check_stmts_no_reserved_idents(body)?;
            }
            Stmt::Hold { carrying, .. } => {
                if let Some(c) = carrying {
                    check_expr_no_reserved_idents(c)?;
                }
            }
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    if let Some(d) = &cl.direct_object {
                        check_expr_no_reserved_idents(d)?;
                    }
                    for (_, e) in &cl.prepositions {
                        check_expr_no_reserved_idents(e)?;
                    }
                    if let Some((_, Some(c))) = &cl.otherwise_hold {
                        check_expr_no_reserved_idents(c)?;
                    }
                    for b in &cl.yields {
                        check_no_reserved_ident(&b.name)?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn check_scope_no_reserved_idents(scope: &ScopeDecl) -> Result<(), String> {
    check_no_reserved_ident(&scope.name)?;
    for g in scope.givens.iter().chain(scope.midstream_givens.iter()) {
        check_no_reserved_ident(&g.name)?;
        if let Some(d) = &g.domain_expr {
            check_expr_no_reserved_idents(d)?;
        }
        if let Some(e) = &g.default_expr {
            check_expr_no_reserved_idents(e)?;
        }
    }
    for st in &scope.steps {
        check_no_reserved_ident(&st.name)?;
        check_stmts_no_reserved_idents(&st.body)?;
    }
    for (e, _) in &scope.emits {
        check_expr_no_reserved_idents(e)?;
    }
    for (e, _) in &scope.falsifiers {
        check_expr_no_reserved_idents(e)?;
    }
    Ok(())
}

const DEC_CLI_ARG_PARSER_HELPERS: &str = "\
dec __cicode_trap_num() -> num:
    assert 0 == 1
    0

dec __cicode_find_slash(s: [num], pos: num, n: num) -> num:
    select(
        pos >= n,
        -1,
        select(s[pos] == 47, pos, __cicode_find_slash(s, pos + 1, n)),
    )

dec __cicode_parse_uint_range(s: [num], pos: num, hi: num, acc: num) -> num:
    select(
        pos >= hi,
        acc,
        __cicode_parse_uint_step(s, pos, hi, acc),
    )

dec __cicode_parse_uint_step(s: [num], pos: num, hi: num, acc: num) -> num:
    let c = s[pos]
    assert c >= 48 and c <= 57
    __cicode_parse_uint_range(s, pos + 1, hi, acc * 10 + (c - 48))

dec __cicode_parse_cli_slash(s: [num], start: num, slash_p: num, n: num, sign_v: num) -> num:
    assert slash_p > start and (slash_p + 1) < n
    let neg_den = s[slash_p + 1] == 45
    let den_start = select(neg_den, slash_p + 2, slash_p + 1)
    let den_sign = select(neg_den, -1, 1)
    assert den_start < n
    let np = __cicode_parse_uint_range(s, start, slash_p, 0)
    let dp = __cicode_parse_uint_range(s, den_start, n, 0)
    assert dp > 0
    (sign_v * np) / (den_sign * dp)

dec _cicode_parse_cli_arg(s: [num], is_int: num) -> num:
    let n = len(s)
    assert n >= 1
    let is_neg = s[0] == 45
    let start = select(is_neg, 1, 0)
    assert start < n
    let sign_v = select(is_neg, -1, 1)
    let slash_p = __cicode_find_slash(s, start, n)
    select(
        slash_p < 0,
        sign_v * __cicode_parse_uint_range(s, start, n, 0),
        select(
            is_int == 1,
            __cicode_trap_num(),
            __cicode_parse_cli_slash(s, start, slash_p, n, sign_v),
        ),
    )
";

const DEC_CLI_BOOL_PARSER_HELPERS: &str = "\
dec _cicode_parse_cli_bool(s: [num]) -> num:
    assert s == \"true\" or s == \"false\"
    select(s == \"true\", 1, 0)
";

const DEC_WINDOW_HELPER: &str = "\
dec __cicode_mk_window(lo: num, hi: num) -> [num]:
    assert den_part(lo) == 1 and den_part(hi) == 1 and lo <= hi
    [lo, hi]
";

const DEC_NUM_LIST_FMT_HELPERS: &str = "\
dec __cicode_fmt_num_list_loop(xs: [num], idx: num, n: num, acc: [num]) -> [num]:
    select(
        idx >= n,
        concat(acc, \"]\"),
        __cicode_fmt_num_list_loop(
            xs,
            idx + 1,
            n,
            concat(select(idx == 0, acc, concat(acc, \", \")), num_to_text(xs[idx])),
        ),
    )

dec __cicode_fmt_num_list(xs: [num]) -> [num]:
    __cicode_fmt_num_list_loop(xs, 0, len(xs), \"[\")
";

const DEC_NUM_LIST_2D_FMT_HELPERS: &str = "\
dec __cicode_fmt_num_list_2d_loop(xss: [[num]], idx: num, n: num, acc: [num]) -> [num]:
    select(
        idx >= n,
        concat(acc, \"]\"),
        __cicode_fmt_num_list_2d_loop(
            xss,
            idx + 1,
            n,
            concat(select(idx == 0, acc, concat(acc, \", \")), __cicode_fmt_num_list(xss[idx])),
        ),
    )

dec __cicode_fmt_num_list_2d(xss: [[num]]) -> [num]:
    __cicode_fmt_num_list_2d_loop(xss, 0, len(xss), \"[\")
";

fn is_bool_premise_noun(nt: &str) -> bool {
    matches!(nt, "bool" | "boolean" | "predicate" | "verdict")
}

fn is_strict_num_premise_noun(nt: &str) -> bool {
    matches!(
        nt,
        "int"
            | "integer"
            | "count"
            | "lineage"
            | "event"
            | "num"
            | "rational"
            | "fraction"
            | "ratio"
            | "threshold"
            | "score"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PureSeqKind {
    List,
    Tuple,
    Set,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PureDecType {
    Num,
    Bool,
    Hinge0H,
    Dwell0D,
    Vertex0000,
    Text,
    Window,
    EmptyList(PureSeqKind),
    List(PureSeqKind, Box<PureDecType>),
}

impl PureDecType {
    fn dec_type_str(&self) -> Result<&'static str, String> {
        match self {
            Self::Num | Self::Bool | Self::Hinge0H | Self::Dwell0D | Self::Vertex0000 => Ok("num"),
            Self::Text | Self::Window | Self::EmptyList(_) => Ok("[num]"),
            Self::List(_, inner) => match inner.as_ref() {
                Self::Num | Self::Bool => Ok("[num]"),
                Self::EmptyList(_) => Ok("[[num]]"),
                Self::List(_, sub) if matches!(**sub, Self::Num | Self::Bool) => Ok("[[num]]"),
                _ => Err(
                    "nested sequence depth > 2 is unsupported in pure-num dec-pure lowering"
                        .to_string(),
                ),
            },
        }
    }

    fn is_non_numeric_onto(&self) -> bool {
        matches!(self, Self::Hinge0H | Self::Dwell0D | Self::Vertex0000)
    }

    fn is_1d_scalar_seq(&self) -> bool {
        match self {
            Self::EmptyList(_) => true,
            Self::List(_, inner) => matches!(**inner, Self::Num | Self::Bool),
            _ => false,
        }
    }

    fn is_2d_scalar_seq(&self) -> bool {
        match self {
            Self::List(_, inner) => match inner.as_ref() {
                Self::EmptyList(_) => true,
                Self::List(_, sub) => matches!(**sub, Self::Num | Self::Bool),
                _ => false,
            },
            _ => false,
        }
    }

    fn seq_kind(&self) -> Option<PureSeqKind> {
        match self {
            Self::EmptyList(k) | Self::List(k, _) => Some(*k),
            _ => None,
        }
    }
}

fn unify_seq_elem_pair(a: &PureDecType, b: &PureDecType) -> Option<PureDecType> {
    match (a, b) {
        (PureDecType::Num, PureDecType::Num) => Some(PureDecType::Num),
        (PureDecType::Bool, PureDecType::Bool) => Some(PureDecType::Bool),
        (PureDecType::EmptyList(ka), PureDecType::EmptyList(_)) => {
            Some(PureDecType::EmptyList(*ka))
        }
        (PureDecType::EmptyList(_), PureDecType::List(kb, inner))
        | (PureDecType::List(kb, inner), PureDecType::EmptyList(_))
            if matches!(**inner, PureDecType::Num | PureDecType::Bool) =>
        {
            Some(PureDecType::List(*kb, inner.clone()))
        }
        (PureDecType::List(ka, ia), PureDecType::List(_, ib))
            if ia == ib && matches!(**ia, PureDecType::Num | PureDecType::Bool) =>
        {
            Some(PureDecType::List(*ka, ia.clone()))
        }
        _ => None,
    }
}

fn unify_branch_var_types(a: &PureDecType, b: &PureDecType) -> Option<PureDecType> {
    if a == b {
        return Some(a.clone());
    }
    match (a, b) {
        (PureDecType::EmptyList(ka), PureDecType::EmptyList(kb)) if ka == kb => {
            Some(PureDecType::EmptyList(*ka))
        }
        (PureDecType::EmptyList(ka), PureDecType::List(kb, inner))
        | (PureDecType::List(kb, inner), PureDecType::EmptyList(ka))
            if ka == kb && matches!(**inner, PureDecType::Num | PureDecType::Bool) =>
        {
            Some(PureDecType::List(*kb, inner.clone()))
        }
        (PureDecType::List(ka, ia), PureDecType::List(kb, ib)) if ka == kb => {
            match (ia.as_ref(), ib.as_ref()) {
                (PureDecType::EmptyList(_), PureDecType::List(sk, sub))
                | (PureDecType::List(sk, sub), PureDecType::EmptyList(_))
                    if matches!(**sub, PureDecType::Num | PureDecType::Bool) =>
                {
                    Some(PureDecType::List(
                        *ka,
                        Box::new(PureDecType::List(*sk, sub.clone())),
                    ))
                }
                (PureDecType::List(ska, sa), PureDecType::List(_, sb))
                    if sa == sb && matches!(**sa, PureDecType::Num | PureDecType::Bool) =>
                {
                    Some(PureDecType::List(
                        *ka,
                        Box::new(PureDecType::List(*ska, sa.clone())),
                    ))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn check_valid_dec_binding_name(name: &str) -> Result<(), String> {
    check_no_reserved_ident(name)?;
    if !is_valid_dec_ident(name) {
        return Err(format!(
            "identifier '{}' is not a valid D.E.C. binding identifier in dec-pure lowering",
            name
        ));
    }
    Ok(())
}

fn format_typed_let_line(
    var_name: &str,
    expr_dec: &str,
    ty: &PureDecType,
) -> Result<String, String> {
    if matches!(ty, PureDecType::EmptyList(_)) && expr_dec == "[]" {
        Ok(format!("    let {}: [num] = []", var_name))
    } else if ty.is_2d_scalar_seq() {
        Ok(format!("    let {}: [[num]] = {}", var_name, expr_dec))
    } else {
        let _ = ty.dec_type_str()?;
        Ok(format!("    let {} = {}", var_name, expr_dec))
    }
}

fn emit_diverging_dummy_expr(
    ty: &PureDecType,
    lines: &mut Vec<String>,
    counter: &mut usize,
) -> Result<String, String> {
    match ty {
        PureDecType::Num | PureDecType::Bool | PureDecType::Vertex0000 => Ok("0".to_string()),
        PureDecType::Hinge0H => Ok("0_H".to_string()),
        PureDecType::Dwell0D => Ok("0_D".to_string()),
        PureDecType::Text => Ok("\"\"".to_string()),
        PureDecType::Window | PureDecType::EmptyList(_) | PureDecType::List(_, _) => {
            let dec_ty = ty.dec_type_str()?;
            *counter += 1;
            let dvar = format!("__cicode_dummy_{}", *counter);
            lines.push(format!("    let {}: {} = []", dvar, dec_ty));
            Ok(dvar)
        }
    }
}

fn scope_body_mentions_ident(scope: &ScopeDecl, target: &str) -> bool {
    let mut ids = BTreeSet::new();
    for st in &scope.steps {
        collect_body_idents(&st.body, &mut ids);
    }
    for (e, _) in &scope.emits {
        e.collect_root_idents(&mut ids);
    }
    for (f, _) in &scope.falsifiers {
        f.collect_root_idents(&mut ids);
    }
    ids.contains(target)
}

struct PureLoweringCtx {
    struct_defs: Vec<String>,
    helper_fns: Vec<String>,
    helper_counter: usize,
    adapter_syms: BTreeSet<String>,
    needs_window_helper: bool,
}

/// Lowers a converged pure-`num` `ScopeDecl` into a directly executable D.E.C. unit (`dec main() -> ():`).
pub fn emit_dec_pure(dag: &CiDag, scope: &ScopeDecl) -> Result<String, String> {
    if scope_has_foundation_null(scope) {
        return Err(
            "IllicitNullInfinityCoercion: foundational Null / ∞ cannot be lowered to executable pure-num D.E.C."
                .to_string(),
        );
    }
    check_scope_no_reserved_idents(scope)?;

    let ordered_steps = ordered_scope_steps(dag, scope)?;

    let mut adapter_imports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ctx = PureLoweringCtx {
        struct_defs: Vec::new(),
        helper_fns: Vec::new(),
        helper_counter: 0,
        adapter_syms: BTreeSet::new(),
        needs_window_helper: false,
    };
    let mut main_lines: Vec<String> = Vec::new();
    let mut var_types: BTreeMap<String, PureDecType> = BTreeMap::new();
    let mut cli_arg_slot: usize = 1;
    let mut needs_num_cli_helper = false;
    let mut needs_bool_cli_helper = false;

    // 1. Lower `given` premises (supporting `adapter_entry = "local::<mod>::<fn>"` and CLI `-- <args>` overrides).
    for g in &scope.givens {
        if g.name == "adapter_entry" {
            let Some(Expr::Str(spec)) = &g.default_expr else {
                return Err(
                    "adapter_entry premise in dec-pure must be a 'local::<module>::<fn>' string literal"
                        .to_string(),
                );
            };
            let (module, sym) = parse_local_adapter_entry(spec)?;
            let entry = adapter_imports.entry(module).or_default();
            if !entry.contains(&sym) {
                entry.push(sym.clone());
            }
            ctx.adapter_syms.insert(sym);
            if scope_body_mentions_ident(scope, "adapter_entry") {
                main_lines.push(format!(
                    "    let adapter_entry = \"{}\"",
                    escape_dec_str(spec)
                ));
                var_types.insert("adapter_entry".to_string(), PureDecType::Text);
            }
            continue;
        }

        check_valid_dec_binding_name(&g.name)?;

        let is_bool_noun = is_bool_premise_noun(&g.noun_type);
        let is_int_type = matches!(
            g.noun_type.as_str(),
            "int" | "integer" | "count" | "lineage" | "event"
        );
        let is_strict_num_noun = is_strict_num_premise_noun(&g.noun_type);
        let is_num_cli_type = is_strict_num_noun || g.noun_type == "value";
        let is_int_flag = if is_int_type { 1 } else { 0 };

        match &g.default_expr {
            Some(def_expr) => {
                let (def_dec, def_ty) = lower_typed_pure_expr(
                    def_expr,
                    &var_types,
                    &ctx.adapter_syms,
                    &mut ctx.needs_window_helper,
                )?;
                if is_bool_noun && def_ty != PureDecType::Bool {
                    return Err(format!(
                        "line {}: boolean premise '{}' ('{}') requires a boolean default expression in dec-pure lowering",
                        g.line, g.name, g.noun_type
                    ));
                }
                if is_strict_num_noun && def_ty != PureDecType::Num {
                    return Err(format!(
                        "line {}: numeric premise '{}' ('{}') requires an exact numeric default expression in dec-pure lowering",
                        g.line, g.name, g.noun_type
                    ));
                }
                if def_ty == PureDecType::Num && is_num_cli_type {
                    needs_num_cli_helper = true;
                    main_lines.push(format!(
                        "    let {} = select(len(__cicode_cli) > {}, _cicode_parse_cli_arg(__cicode_cli[{}], {}), {})",
                        g.name, cli_arg_slot, cli_arg_slot, is_int_flag, def_dec
                    ));
                    cli_arg_slot += 1;
                } else if def_ty == PureDecType::Bool && (is_bool_noun || g.noun_type == "value") {
                    needs_bool_cli_helper = true;
                    main_lines.push(format!(
                        "    let {} = select(len(__cicode_cli) > {}, _cicode_parse_cli_bool(__cicode_cli[{}]), {})",
                        g.name, cli_arg_slot, cli_arg_slot, def_dec
                    ));
                    cli_arg_slot += 1;
                } else {
                    main_lines.push(format_typed_let_line(&g.name, &def_dec, &def_ty)?);
                }
                var_types.insert(g.name.clone(), def_ty);
            }
            None => {
                if is_bool_noun {
                    needs_bool_cli_helper = true;
                    main_lines.push(format!("    assert len(__cicode_cli) > {}", cli_arg_slot));
                    main_lines.push(format!(
                        "    let {} = _cicode_parse_cli_bool(__cicode_cli[{}])",
                        g.name, cli_arg_slot
                    ));
                    cli_arg_slot += 1;
                    var_types.insert(g.name.clone(), PureDecType::Bool);
                } else {
                    needs_num_cli_helper = true;
                    main_lines.push(format!("    assert len(__cicode_cli) > {}", cli_arg_slot));
                    main_lines.push(format!(
                        "    let {} = _cicode_parse_cli_arg(__cicode_cli[{}], {})",
                        g.name, cli_arg_slot, is_int_flag
                    ));
                    cli_arg_slot += 1;
                    var_types.insert(g.name.clone(), PureDecType::Num);
                }
            }
        }
    }

    // 2. Lower steps strictly in canonical `CiDag` topological order (`dag.nodes`).
    for st in ordered_steps {
        lower_pure_step_stmts(&st.body, &mut main_lines, &mut var_types, &mut ctx)?;
    }

    // 3. Lower `falsify when:` guards (requiring boolean conditions).
    for (fexpr, line) in &scope.falsifiers {
        let (lowered, fty) = lower_typed_pure_expr(
            fexpr,
            &var_types,
            &ctx.adapter_syms,
            &mut ctx.needs_window_helper,
        )
        .map_err(|e| format!("line {}: {}", line, e))?;
        if fty != PureDecType::Bool {
            return Err(format!(
                "line {}: 'falsify when' condition must be boolean in dec-pure lowering",
                line
            ));
        }
        main_lines.push(format!("    assert not ({})", lowered));
    }

    // 4. Lower `emit` outputs via `write_stdout`.
    let mut needs_list_fmt = false;
    let mut needs_list_2d_fmt = false;
    for (idx, (e, line)) in scope.emits.iter().enumerate() {
        let (lowered, ety) = lower_typed_pure_expr(
            e,
            &var_types,
            &ctx.adapter_syms,
            &mut ctx.needs_window_helper,
        )
        .map_err(|err| format!("line {}: {}", line, err))?;
        let is_literal_empty_seq =
            matches!(e, Expr::List(xs) | Expr::Tuple(xs) | Expr::Set(xs) if xs.is_empty());

        if is_literal_empty_seq {
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(\"[]\\n\")",
                idx + 1
            ));
        } else if ety == PureDecType::Text {
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(concat({}, \"\\n\"))",
                idx + 1,
                lowered
            ));
        } else if ety == PureDecType::Window || ety.is_1d_scalar_seq() {
            needs_list_fmt = true;
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(concat(__cicode_fmt_num_list({}), \"\\n\"))",
                idx + 1,
                lowered
            ));
        } else if ety.is_2d_scalar_seq() {
            needs_list_fmt = true;
            needs_list_2d_fmt = true;
            let val_var = format!("__cicode_emit_val_{}", idx + 1);
            main_lines.push(format!("    let {}: [[num]] = {}", val_var, lowered));
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(concat(__cicode_fmt_num_list_2d({}), \"\\n\"))",
                idx + 1,
                val_var
            ));
        } else if ety == PureDecType::Vertex0000 {
            main_lines.push(format!(
                "    let __cicode_emit_val_{} = {}",
                idx + 1,
                lowered
            ));
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(\"0000\\n\")",
                idx + 1
            ));
        } else if ety == PureDecType::Dwell0D {
            main_lines.push(format!(
                "    let __cicode_emit_val_{} = {}",
                idx + 1,
                lowered
            ));
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(\"0_D\\n\")",
                idx + 1
            ));
        } else {
            main_lines.push(format!(
                "    let __cicode_emit_{} = write_stdout(concat(num_to_text({}), \"\\n\"))",
                idx + 1,
                lowered
            ));
        }
    }

    let mut header = String::new();
    header.push_str(&format!(
        "# AUTO-GENERATED BY `cicode compile --target dec-pure`\n# Source scope: {}\n# Graph SHA-256: {}\n# AST SHA-256: {}\n",
        sanitize_dec_comment(&scope.name),
        sanitize_dec_comment(&dag.graph_sha256),
        scope_semantic_sha256(scope)
    ));
    header.push_str("use aod::sys:\n    cli_args, num_to_text, write_stdout\n");
    for (m, syms) in &adapter_imports {
        header.push_str(&format!("use local::{}:\n    {}\n", m, syms.join(", ")));
    }
    header.push('\n');

    if needs_num_cli_helper {
        header.push_str(DEC_CLI_ARG_PARSER_HELPERS);
        header.push('\n');
    }
    if needs_bool_cli_helper {
        header.push_str(DEC_CLI_BOOL_PARSER_HELPERS);
        header.push('\n');
    }
    if ctx.needs_window_helper {
        header.push_str(DEC_WINDOW_HELPER);
        header.push('\n');
    }
    if needs_list_fmt {
        header.push_str(DEC_NUM_LIST_FMT_HELPERS);
        header.push('\n');
    }
    if needs_list_2d_fmt {
        header.push_str(DEC_NUM_LIST_2D_FMT_HELPERS);
        header.push('\n');
    }

    for sd in &ctx.struct_defs {
        header.push_str(sd);
        header.push('\n');
    }
    for hf in &ctx.helper_fns {
        header.push_str(hf);
        header.push('\n');
    }

    header.push_str("dec main() -> ():\n");
    header.push_str("    let __cicode_cli = cli_args()\n");
    for l in &main_lines {
        header.push_str(l);
        header.push('\n');
    }
    if main_lines.is_empty() {
        header.push_str("    let __cicode_noop = 0\n");
    }

    Ok(header)
}

struct PreparedWhenBranch {
    is_diverging: bool,
    params: Vec<(String, PureDecType)>,
    body_lines: Vec<String>,
    end_vars: BTreeMap<String, PureDecType>,
}

fn prepare_when_branch(
    body: &[Stmt],
    out_vars: &[String],
    outer_vars: &BTreeMap<String, PureDecType>,
    ctx: &mut PureLoweringCtx,
) -> Result<PreparedWhenBranch, String> {
    let is_diverging = stmts_diverge_on_hold(body);
    let mut needed = BTreeSet::new();
    collect_body_idents(body, &mut needed);
    if !is_diverging {
        for v in out_vars {
            if outer_vars.contains_key(v) {
                needed.insert(v.clone());
            }
        }
    }
    let mut params = Vec::new();
    for id in needed {
        if let Some(ty) = outer_vars.get(&id) {
            let _ = ty.dec_type_str()?;
            params.push((id, ty.clone()));
        }
    }

    let mut branch_vars: BTreeMap<String, PureDecType> = params.iter().cloned().collect();
    let mut body_lines: Vec<String> = Vec::new();
    lower_pure_step_stmts(body, &mut body_lines, &mut branch_vars, ctx)?;

    Ok(PreparedWhenBranch {
        is_diverging,
        params,
        body_lines,
        end_vars: branch_vars,
    })
}

fn emit_when_branch_helper(
    prep: PreparedWhenBranch,
    out_targets: &[(String, PureDecType)],
    ret_type_str: &str,
    struct_name: Option<&str>,
    ctx: &mut PureLoweringCtx,
) -> Result<String, String> {
    ctx.helper_counter += 1;
    let fn_name = format!("__cicode_when_br_{}", ctx.helper_counter);
    let mut lines = prep.body_lines;

    if out_targets.is_empty() {
        lines.push("    0".to_string());
    } else if prep.is_diverging {
        if let Some(sname) = struct_name {
            let mut d_args = Vec::with_capacity(out_targets.len());
            for (_, ty) in out_targets {
                d_args.push(emit_diverging_dummy_expr(
                    ty,
                    &mut lines,
                    &mut ctx.helper_counter,
                )?);
            }
            lines.push(format!("    {}({})", sname, d_args.join(", ")));
        } else {
            let d =
                emit_diverging_dummy_expr(&out_targets[0].1, &mut lines, &mut ctx.helper_counter)?;
            lines.push(format!("    {}", d));
        }
    } else if let Some(sname) = struct_name {
        let field_vals: Vec<String> = out_targets.iter().map(|(v, _)| v.clone()).collect();
        lines.push(format!("    {}({})", sname, field_vals.join(", ")));
    } else {
        lines.push(format!("    {}", out_targets[0].0));
    }

    let mut sig_parts = Vec::with_capacity(prep.params.len());
    let mut call_parts = Vec::with_capacity(prep.params.len());
    for (id, ty) in &prep.params {
        sig_parts.push(format!("{}: {}", id, ty.dec_type_str()?));
        call_parts.push(id.clone());
    }

    let helper = format!(
        "dec {}({}) -> {}:\n{}\n",
        fn_name,
        sig_parts.join(", "),
        ret_type_str,
        lines.join("\n")
    );
    ctx.helper_fns.push(helper);
    Ok(format!("{}({})", fn_name, call_parts.join(", ")))
}

fn lower_pure_step_stmts(
    stmts: &[Stmt],
    main_lines: &mut Vec<String>,
    var_types: &mut BTreeMap<String, PureDecType>,
    ctx: &mut PureLoweringCtx,
) -> Result<(), String> {
    for stmt in stmts {
        match stmt {
            Stmt::ActionChain { clauses, .. } => {
                for (join, cl) in clauses {
                    let _ = join;
                    lower_pure_clause(cl, main_lines, var_types, ctx)?;
                }
            }
            Stmt::When {
                branches,
                otherwise,
                line,
            } => {
                // 1. Collect all outward yielded variables across every non-holding branch.
                let mut non_div_yield_set = BTreeSet::new();
                for (_, body, _) in branches {
                    if !stmts_diverge_on_hold(body) {
                        collect_non_diverging_yields(body, &mut non_div_yield_set);
                    }
                }
                if let Some(ob) = otherwise {
                    if !stmts_diverge_on_hold(ob) {
                        collect_non_diverging_yields(ob, &mut non_div_yield_set);
                    }
                }
                let out_vars: Vec<String> = non_div_yield_set.into_iter().collect();
                for v in &out_vars {
                    check_valid_dec_binding_name(v)?;
                }

                // 2. Lower all branch conditions (requiring boolean expressions) & prepare branch bodies.
                let mut cond_strs = Vec::with_capacity(branches.len());
                let mut prepped_branches = Vec::with_capacity(branches.len());
                for (cond, body, bline) in branches {
                    let (cs, cty) = lower_typed_pure_expr(
                        cond,
                        var_types,
                        &ctx.adapter_syms,
                        &mut ctx.needs_window_helper,
                    )
                    .map_err(|e| format!("line {}: {}", bline, e))?;
                    if cty != PureDecType::Bool {
                        return Err(format!(
                            "line {}: 'when' condition must be boolean in dec-pure lowering",
                            bline
                        ));
                    }
                    cond_strs.push(cs);
                    prepped_branches.push(prepare_when_branch(body, &out_vars, var_types, ctx)?);
                }
                let prepped_otherwise = match otherwise {
                    Some(ob) => Some(prepare_when_branch(ob, &out_vars, var_types, ctx)?),
                    None => None,
                };

                // 3. Validate completeness & unify types of `out_vars` across ALL non-holding branches
                //    (including implicit fallthrough when `otherwise` is `None`!).
                let mut unified_types: BTreeMap<String, PureDecType> = BTreeMap::new();
                let mut check_non_holding =
                    |end_map: &BTreeMap<String, PureDecType>| -> Result<(), String> {
                        for v in &out_vars {
                            let Some(vty) = end_map.get(v) else {
                                return Err(format!(
                                    "line {}: variable '{}' is not bound across all non-holding 'when' branches in dec-pure lowering",
                                    line, v
                                ));
                            };
                            if let Some(prev) = unified_types.get(v) {
                                let Some(u) = unify_branch_var_types(prev, vty) else {
                                    return Err(format!(
                                        "line {}: incompatible types for yielded variable '{}' across 'when' branches in dec-pure lowering",
                                        line, v
                                    ));
                                };
                                unified_types.insert(v.clone(), u);
                            } else {
                                unified_types.insert(v.clone(), vty.clone());
                            }
                        }
                        Ok(())
                    };

                for pb in &prepped_branches {
                    if !pb.is_diverging {
                        check_non_holding(&pb.end_vars)?;
                    }
                }
                match &prepped_otherwise {
                    Some(pob) => {
                        if !pob.is_diverging {
                            check_non_holding(&pob.end_vars)?;
                        }
                    }
                    None => {
                        // Implicit `otherwise` fallthrough yields `{}` — every outward var must already be bound in outer `var_types`!
                        check_non_holding(var_types)?;
                    }
                }

                let mut out_targets = Vec::with_capacity(out_vars.len());
                for v in &out_vars {
                    let ty = unified_types
                        .get(v)
                        .cloned()
                        .or_else(|| var_types.get(v).cloned())
                        .unwrap_or(PureDecType::Num);
                    let _ = ty.dec_type_str()?;
                    out_targets.push((v.clone(), ty));
                }

                let (ret_type_str, struct_name_opt) = if out_targets.is_empty() {
                    ("num".to_string(), None)
                } else if out_targets.len() == 1 {
                    (out_targets[0].1.dec_type_str()?.to_string(), None)
                } else {
                    ctx.helper_counter += 1;
                    let sname = format!("__CicodeWhenOut_{}", ctx.helper_counter);
                    let mut sdef = format!("struct {}:\n", sname);
                    for (idx, (_, ty)) in out_targets.iter().enumerate() {
                        sdef.push_str(&format!("    f{}: {}\n", idx, ty.dec_type_str()?));
                    }
                    ctx.struct_defs.push(sdef);
                    (sname.clone(), Some(sname))
                };

                let mut acc = match prepped_otherwise {
                    Some(pob) => emit_when_branch_helper(
                        pob,
                        &out_targets,
                        &ret_type_str,
                        struct_name_opt.as_deref(),
                        ctx,
                    )?,
                    None => {
                        if out_targets.is_empty() {
                            "0".to_string()
                        } else if let Some(sname) = &struct_name_opt {
                            let args: Vec<String> =
                                out_targets.iter().map(|(v, _)| v.clone()).collect();
                            format!("{}({})", sname, args.join(", "))
                        } else {
                            out_targets[0].0.clone()
                        }
                    }
                };

                for (cond_s, pb) in cond_strs
                    .into_iter()
                    .zip(prepped_branches.into_iter())
                    .rev()
                {
                    let br_call = emit_when_branch_helper(
                        pb,
                        &out_targets,
                        &ret_type_str,
                        struct_name_opt.as_deref(),
                        ctx,
                    )?;
                    acc = format!("select({}, {}, {})", cond_s, br_call, acc);
                }

                if out_targets.is_empty() {
                    ctx.helper_counter += 1;
                    main_lines.push(format!(
                        "    let __cicode_guard_{} = {}",
                        ctx.helper_counter, acc
                    ));
                } else if out_targets.len() == 1 {
                    let (v0, ty0) = out_targets.into_iter().next().unwrap();
                    main_lines.push(format!("    let {} = {}", v0, acc));
                    var_types.insert(v0, ty0);
                } else {
                    ctx.helper_counter += 1;
                    let out_var = format!("__cicode_when_out_{}", ctx.helper_counter);
                    main_lines.push(format!("    let {} = {}", out_var, acc));
                    for (idx, (vi, tyi)) in out_targets.into_iter().enumerate() {
                        main_lines.push(format!("    let {} = {}.f{}", vi, out_var, idx));
                        var_types.insert(vi, tyi);
                    }
                }
            }
            Stmt::ForEach {
                noun_type,
                var,
                bounded,
                iter,
                max_bound,
                body,
                line,
                ..
            } => {
                if !*bounded {
                    return Err(format!(
                        "line {}: unbounded loop forbidden in dec-pure lowering",
                        line
                    ));
                }
                if body.is_empty() {
                    return Err(format!(
                        "line {}: empty 'for each' body cannot be lowered in dec-pure",
                        line
                    ));
                }
                check_valid_dec_binding_name(var)?;

                let mut yielded_in_body = BTreeSet::new();
                collect_non_diverging_yields(body, &mut yielded_in_body);
                if yielded_in_body.contains(var) {
                    return Err(format!(
                        "line {}: 'for each' loop variable '{}' collides with yielded accumulator",
                        line, var
                    ));
                }
                let mutated_prebound: Vec<String> = yielded_in_body
                    .iter()
                    .filter(|v| var_types.contains_key(*v))
                    .cloned()
                    .collect();
                if mutated_prebound.len() > 1 {
                    return Err(format!(
                        "line {}: 'for each' updating multiple outer accumulators ({}) is unsupported in dec-pure",
                        line,
                        mutated_prebound.join(", ")
                    ));
                }

                if stmt_terminates_in_multi_yield(body) {
                    return Err(format!(
                        "line {}: 'for each' terminating in multi-yield statement is unsupported in dec-pure",
                        line
                    ));
                }

                let user_target_var = find_stmts_yield_var(body);
                if mutated_prebound.len() == 1
                    && user_target_var.as_deref() != Some(mutated_prebound[0].as_str())
                {
                    return Err(format!(
                        "line {}: 'for each' body updates outer accumulator '{}' without yielding it as the step result",
                        line, mutated_prebound[0]
                    ));
                }
                if user_target_var.is_none() && !stmts_are_pure_guards(body) {
                    return Err(format!(
                        "line {}: non-accumulating statement in 'for each' body cannot be lowered in dec-pure",
                        line
                    ));
                }
                if let Some(utv) = &user_target_var {
                    check_valid_dec_binding_name(utv)?;
                    if utv == var {
                        return Err(format!(
                            "line {}: 'for each' loop variable '{}' collides with yielded accumulator",
                            line, var
                        ));
                    }
                }

                let (iter_dec, iter_ty) = lower_typed_pure_expr(
                    iter,
                    var_types,
                    &ctx.adapter_syms,
                    &mut ctx.needs_window_helper,
                )?;
                if !iter_ty.is_1d_scalar_seq() {
                    return Err(format!(
                        "line {}: 'for each' iterable must be a homogeneous 1D exact numeric or boolean sequence in dec-pure lowering",
                        line
                    ));
                }
                let elem_ty = match &iter_ty {
                    PureDecType::List(_, inner) if **inner == PureDecType::Bool => {
                        if noun_type.as_deref().is_some_and(is_strict_num_premise_noun) {
                            return Err(format!(
                                "line {}: 'for each' numeric loop variable '{}' cannot iterate over boolean sequence in dec-pure lowering",
                                line, var
                            ));
                        }
                        PureDecType::Bool
                    }
                    PureDecType::List(_, inner) if **inner == PureDecType::Num => {
                        if noun_type.as_deref().is_some_and(is_bool_premise_noun) {
                            return Err(format!(
                                "line {}: 'for each' boolean loop variable '{}' cannot iterate over numeric sequence in dec-pure lowering",
                                line, var
                            ));
                        }
                        PureDecType::Num
                    }
                    PureDecType::EmptyList(_) => {
                        if noun_type.as_deref().is_some_and(is_bool_premise_noun) {
                            PureDecType::Bool
                        } else {
                            PureDecType::Num
                        }
                    }
                    _ => unreachable!(),
                };

                ctx.helper_counter += 1;
                let loop_id = ctx.helper_counter;
                let target_var = user_target_var
                    .clone()
                    .unwrap_or_else(|| format!("__cicode_loop_acc_{}", loop_id));
                let fn_name = format!("__cicode_fold_foreach_{}", loop_id);
                let iter_var = format!("__cicode_iter_{}", loop_id);

                // Pass currently bound variables needed by `body` without colliding with `__cicode_*` parameters.
                let mut needed_idents = BTreeSet::new();
                collect_body_idents(body, &mut needed_idents);
                needed_idents.remove(var);
                if let Some(utv) = &user_target_var {
                    needed_idents.remove(utv);
                }
                let mut extra_vars: Vec<(String, PureDecType)> = Vec::new();
                for id in needed_idents {
                    if let Some(ty) = var_types.get(&id) {
                        let _ = ty.dec_type_str()?;
                        extra_vars.push((id, ty.clone()));
                    }
                }

                let pre_bound_ty = user_target_var
                    .as_ref()
                    .and_then(|utv| var_types.get(utv).cloned());
                let pre_bound = pre_bound_ty.is_some();
                let expected_acc_ty = match &pre_bound_ty {
                    Some(existing_ty) => {
                        if !matches!(existing_ty, PureDecType::Num | PureDecType::Bool) {
                            return Err(format!(
                                "line {}: 'for each' accumulator '{}' must be exact numeric or boolean in dec-pure lowering",
                                line,
                                user_target_var.as_deref().unwrap_or_default()
                            ));
                        }
                        existing_ty.clone()
                    }
                    None => PureDecType::Num,
                };
                let explicit_acc_mode = pre_bound;

                if let Some(utv) = &user_target_var {
                    if !explicit_acc_mode && !is_implicit_additive_fold_body(body, utv) {
                        return Err(format!(
                            "line {}: 'for each' accumulator '{}' must be initialized before multi-clause, multi-statement, self-referential, or conditional loop body in dec-pure",
                            line, utv
                        ));
                    }
                }

                let mut step_vars: BTreeMap<String, PureDecType> =
                    extra_vars.iter().cloned().collect();
                step_vars.insert(var.clone(), elem_ty);
                let mut step_lines = vec![format!("    let {} = __cicode_xs[__cicode_idx]", var)];
                if let Some(utv) = &user_target_var {
                    if explicit_acc_mode {
                        step_lines.push(format!("    let {} = __cicode_acc", utv));
                        step_vars.insert(utv.clone(), expected_acc_ty.clone());
                    }
                }

                lower_pure_step_stmts(body, &mut step_lines, &mut step_vars, ctx)?;

                let next_acc_expr = match &user_target_var {
                    Some(utv) => {
                        let Some(acc_ty) = step_vars.get(utv) else {
                            return Err(format!(
                                "line {}: 'for each' body failed to bind accumulator '{}'",
                                line, utv
                            ));
                        };
                        if *acc_ty != expected_acc_ty {
                            return Err(format!(
                                "line {}: 'for each' body accumulator '{}' has incompatible type in dec-pure",
                                line, utv
                            ));
                        }
                        if explicit_acc_mode {
                            utv.clone()
                        } else {
                            format!("__cicode_acc + ({})", utv)
                        }
                    }
                    None => "__cicode_acc".to_string(),
                };

                let mut sig_params = vec![
                    "__cicode_xs: [num]".to_string(),
                    "__cicode_idx: num".to_string(),
                    "__cicode_n: num".to_string(),
                    "__cicode_acc: num".to_string(),
                ];
                let mut fwd_args = vec![
                    "__cicode_xs".to_string(),
                    "__cicode_idx".to_string(),
                    "__cicode_n".to_string(),
                    "__cicode_acc".to_string(),
                ];
                let mut rec_args = vec![
                    "__cicode_xs".to_string(),
                    "__cicode_idx + 1".to_string(),
                    "__cicode_n".to_string(),
                    next_acc_expr,
                ];
                let init_acc = match &user_target_var {
                    Some(utv) if pre_bound => utv.clone(),
                    _ => "0".to_string(),
                };
                let mut call_args = vec![
                    iter_var.clone(),
                    "0".to_string(),
                    format!("len({})", iter_var),
                    init_acc,
                ];
                for (ev, ty) in &extra_vars {
                    sig_params.push(format!("{}: {}", ev, ty.dec_type_str()?));
                    fwd_args.push(ev.clone());
                    rec_args.push(ev.clone());
                    call_args.push(ev.clone());
                }

                step_lines.push(format!("    {}({})", fn_name, rec_args.join(", ")));

                let helper = format!(
                    "dec {fn_name}({sig}) -> num:\n    select(\n        __cicode_idx >= __cicode_n,\n        __cicode_acc,\n        {fn_name}_step({fwd}),\n    )\n\ndec {fn_name}_step({sig}) -> num:\n{step_body}\n",
                    fn_name = fn_name,
                    sig = sig_params.join(", "),
                    fwd = fwd_args.join(", "),
                    step_body = step_lines.join("\n"),
                );
                ctx.helper_fns.push(helper);

                main_lines.push(format_typed_let_line(&iter_var, &iter_dec, &iter_ty)?);
                if let Some(mb) = max_bound {
                    main_lines.push(format!("    assert len({}) <= {}", iter_var, mb));
                }
                main_lines.push(format!(
                    "    let {} = {}({})",
                    target_var,
                    fn_name,
                    call_args.join(", ")
                ));
                if user_target_var.is_some() {
                    var_types.insert(target_var, expected_acc_ty);
                }
            }
            Stmt::Hold { code, .. } => {
                main_lines.push(format!("    # hold {}", sanitize_dec_comment(code)));
                main_lines.push("    assert 0 == 1".to_string());
            }
            Stmt::Quarantine { line, .. } => {
                return Err(format!(
                    "line {}: quarantine zone is unsupported in pure-num dec-pure lowering",
                    line
                ));
            }
            Stmt::WhileLoop { line, .. } => {
                return Err(format!(
                    "line {}: unbounded while loop forbidden in dec-pure",
                    line
                ));
            }
        }
    }
    Ok(())
}

fn lower_pure_clause(
    cl: &ActionClause,
    main_lines: &mut Vec<String>,
    var_types: &mut BTreeMap<String, PureDecType>,
    ctx: &mut PureLoweringCtx,
) -> Result<(), String> {
    if cl.verb == "verify" || cl.verb == "check" || cl.verb == "require" {
        if !cl.prepositions.is_empty() {
            return Err(format!(
                "line {}: prepositional gate '{}' is unsupported in pure-num dec-pure lowering",
                cl.line, cl.verb
            ));
        }
        let obj = cl.direct_object.as_ref().ok_or_else(|| {
            format!(
                "line {}: gate '{}' requires a boolean condition in dec-pure",
                cl.line, cl.verb
            )
        })?;
        let (cond, cty) = lower_typed_pure_expr(
            obj,
            var_types,
            &ctx.adapter_syms,
            &mut ctx.needs_window_helper,
        )
        .map_err(|e| format!("line {}: {}", cl.line, e))?;
        if cty != PureDecType::Bool {
            return Err(format!(
                "line {}: gate '{}' condition must be boolean in dec-pure lowering",
                cl.line, cl.verb
            ));
        }
        main_lines.push(format!("    assert {}", cond));
        for b in &cl.yields {
            check_valid_dec_binding_name(&b.name)?;
            main_lines.push(format!("    let {} = 1", b.name));
            var_types.insert(b.name.clone(), PureDecType::Bool);
        }
        return Ok(());
    }

    if !matches!(cl.verb.as_str(), "derive" | "compute") {
        return Err(format!(
            "line {}: verb '{}' is unsupported in pure-num dec-pure lowering",
            cl.line, cl.verb
        ));
    }

    if cl.prepositions.len() > 1 || cl.prepositions.iter().any(|(p, _)| p != "from") {
        return Err(format!(
            "line {}: verb '{}' with secondary modifier prepositions is unsupported in pure-num dec-pure lowering",
            cl.line, cl.verb
        ));
    }
    let from_expr = cl.prepositions.first().map(|(_, e)| e);
    if let (Some(dobj), Some(fe)) = (cl.direct_object.as_ref(), from_expr) {
        if dobj.to_canonical_string() != fe.to_canonical_string() {
            return Err(format!(
                "line {}: verb '{}' with distinct direct object and 'from' expression is unsupported in pure-num dec-pure lowering",
                cl.line, cl.verb
            ));
        }
    }
    let src_expr = from_expr.or(cl.direct_object.as_ref()).ok_or_else(|| {
        format!(
            "line {}: verb '{}' lacks value expression in dec-pure lowering",
            cl.line, cl.verb
        )
    })?;
    let (val_expr, val_ty) = lower_typed_pure_expr(
        src_expr,
        var_types,
        &ctx.adapter_syms,
        &mut ctx.needs_window_helper,
    )
    .map_err(|e| format!("line {}: {}", cl.line, e))?;

    if cl.yields.is_empty() {
        ctx.helper_counter += 1;
        let tmp_name = format!("__cicode_tmp_{}", ctx.helper_counter);
        main_lines.push(format_typed_let_line(&tmp_name, &val_expr, &val_ty)?);
    } else {
        for b in &cl.yields {
            check_valid_dec_binding_name(&b.name)?;
            main_lines.push(format_typed_let_line(&b.name, &val_expr, &val_ty)?);
            var_types.insert(b.name.clone(), val_ty.clone());
        }
    }
    Ok(())
}

fn stmt_diverges_on_hold(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Hold { .. } => true,
        Stmt::Quarantine { body, .. } => stmts_diverge_on_hold(body),
        Stmt::When {
            branches,
            otherwise: Some(ob),
            ..
        } => {
            !branches.is_empty()
                && branches.iter().all(|(_, b, _)| stmts_diverge_on_hold(b))
                && stmts_diverge_on_hold(ob)
        }
        _ => false,
    }
}

fn stmts_diverge_on_hold(stmts: &[Stmt]) -> bool {
    stmts.iter().any(stmt_diverges_on_hold)
}

fn stmt_terminates_in_multi_yield(stmts: &[Stmt]) -> bool {
    let Some(last_stmt) = stmts.last() else {
        return false;
    };
    if stmt_diverges_on_hold(last_stmt) {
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
                if !stmts_diverge_on_hold(b) {
                    collect_non_diverging_yields(b, &mut out);
                }
            }
            if let Some(ob) = otherwise {
                if !stmts_diverge_on_hold(ob) {
                    collect_non_diverging_yields(ob, &mut out);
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

fn find_stmt_yield_var(stmt: &Stmt) -> Option<String> {
    if stmt_diverges_on_hold(stmt) {
        return None;
    }
    match stmt {
        Stmt::When {
            branches,
            otherwise,
            ..
        } => {
            for (_, body, _) in branches {
                if let Some(v) = find_stmts_yield_var(body) {
                    return Some(v);
                }
            }
            if let Some(ob) = otherwise {
                return find_stmts_yield_var(ob);
            }
            None
        }
        Stmt::ForEach { body, .. } | Stmt::Quarantine { body, .. } => find_stmts_yield_var(body),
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

fn find_stmts_yield_var(stmts: &[Stmt]) -> Option<String> {
    if stmts_diverge_on_hold(stmts) {
        return None;
    }
    let mut last = None;
    for s in stmts {
        if let Some(v) = find_stmt_yield_var(s) {
            last = Some(v);
        }
    }
    last
}

fn collect_non_diverging_yields(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    if stmts_diverge_on_hold(stmts) {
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
                    collect_non_diverging_yields(b, out);
                }
                if let Some(ob) = otherwise {
                    collect_non_diverging_yields(ob, out);
                }
            }
            Stmt::ForEach { body, .. } | Stmt::Quarantine { body, .. } => {
                collect_non_diverging_yields(body, out);
            }
            Stmt::Hold { .. } | Stmt::WhileLoop { .. } => {}
        }
    }
}

fn stmts_are_pure_guards(stmts: &[Stmt]) -> bool {
    !stmts.is_empty()
        && stmts.iter().all(|s| match s {
            Stmt::Hold { .. } => true,
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                branches.iter().all(|(_, b, _)| stmts_are_pure_guards(b))
                    && otherwise
                        .as_ref()
                        .is_none_or(|ob| stmts_are_pure_guards(ob))
            }
            Stmt::ForEach { body, .. } => stmts_are_pure_guards(body),
            Stmt::ActionChain { clauses, .. } => clauses.iter().all(|(_, cl)| {
                matches!(cl.verb.as_str(), "verify" | "check" | "require") && cl.yields.is_empty()
            }),
            Stmt::Quarantine { .. } | Stmt::WhileLoop { .. } => false,
        })
}

fn is_implicit_additive_fold_body(stmts: &[Stmt], target_var: &str) -> bool {
    let [Stmt::ActionChain { clauses, .. }] = stmts else {
        return false;
    };
    let Some((_, last_cl)) = clauses.last() else {
        return false;
    };
    clauses[..clauses.len() - 1].iter().all(|(_, cl)| {
        matches!(cl.verb.as_str(), "verify" | "check" | "require") && cl.yields.is_empty()
    }) && !matches!(last_cl.verb.as_str(), "verify" | "check" | "require")
        && last_cl.yields.len() == 1
        && last_cl.yields[0].name == target_var
        && !body_mentions_ident(stmts, target_var)
}

fn body_mentions_ident(stmts: &[Stmt], target: &str) -> bool {
    let mut ids = BTreeSet::new();
    collect_body_idents(stmts, &mut ids);
    ids.contains(target)
}

fn collect_body_idents(stmts: &[Stmt], out: &mut BTreeSet<String>) {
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
                    collect_body_idents(b, out);
                }
                if let Some(ob) = otherwise {
                    collect_body_idents(ob, out);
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
                collect_body_idents(body, &mut sub);
                sub.remove(var);
                out.extend(sub);
                if let Some((_, Some(c))) = otherwise_hold {
                    c.collect_root_idents(out);
                }
            }
            Stmt::Quarantine { body, .. } => {
                collect_body_idents(body, out);
            }
            Stmt::Hold { carrying, .. } => {
                if let Some(c) = carrying {
                    c.collect_root_idents(out);
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                cond.collect_root_idents(out);
                collect_body_idents(body, out);
            }
        }
    }
}

fn lower_typed_pure_expr(
    expr: &Expr,
    var_types: &BTreeMap<String, PureDecType>,
    adapter_syms: &BTreeSet<String>,
    needs_window_helper: &mut bool,
) -> Result<(String, PureDecType), String> {
    match expr {
        Expr::FoundationNull => {
            Err("IllicitNullInfinityCoercion: Null / ∞ cannot be coerced to num".to_string())
        }
        Expr::Null => Err("null sentinel cannot be coerced to bare num in dec-pure".to_string()),
        Expr::Hinge0H => Ok(("0_H".to_string(), PureDecType::Hinge0H)),
        Expr::Dwell0D => Ok(("0_D".to_string(), PureDecType::Dwell0D)),
        Expr::Vertex0000 => Ok(("0".to_string(), PureDecType::Vertex0000)),
        Expr::Anchor00_8 | Expr::ScopeB0 => {
            Err("OntologicalCategoryMismatch: anchor/scope token is not numeric".to_string())
        }
        Expr::Bool(b) => Ok((if *b { "1" } else { "0" }.to_string(), PureDecType::Bool)),
        Expr::Int(n) => Ok((n.to_string(), PureDecType::Num)),
        Expr::Str(s) => Ok((format!("\"{}\"", escape_dec_str(s)), PureDecType::Text)),
        Expr::Ident(id) => {
            check_no_reserved_ident(id)?;
            if matches!(
                id.as_str(),
                "Null" | "null_infinity" | "infinity" | "inf" | "INF" | "Infinity"
            ) {
                return Err(
                    "IllicitNullInfinityCoercion: Null / ∞ cannot be coerced to num".to_string(),
                );
            }
            let Some(ty) = var_types.get(id) else {
                return Err(format!(
                    "unbound or symbolic identifier '{}' is unsupported in pure-num dec-pure lowering",
                    id
                ));
            };
            Ok((id.clone(), ty.clone()))
        }
        Expr::Field { field, .. } => Err(format!(
            "symbolic or record field access '.{}' is unsupported in pure-num dec-pure lowering",
            field
        )),
        Expr::Call { callee, args } => {
            check_no_reserved_ident(callee)?;
            if matches!(callee.as_str(), "inf" | "infinity" | "float_inf") {
                return Err(
                    "IllicitNullInfinityCoercion: float/infinite constructor forbidden".to_string(),
                );
            }
            if !adapter_syms.contains(callee) {
                return Err(format!(
                    "uninterpreted function call '{}()' is unsupported in pure-num dec-pure lowering",
                    callee
                ));
            }
            let mut lowered_args = Vec::with_capacity(args.len());
            for a in args {
                let (la, aty) =
                    lower_typed_pure_expr(a, var_types, adapter_syms, needs_window_helper)?;
                if aty != PureDecType::Num {
                    return Err(format!(
                        "non-numeric argument to adapter '{}()' is unsupported in pure-num dec-pure lowering",
                        callee
                    ));
                }
                lowered_args.push(la);
            }
            Ok((
                format!("{}({})", callee, lowered_args.join(", ")),
                PureDecType::Num,
            ))
        }
        Expr::List(items) | Expr::Tuple(items) | Expr::Set(items) => {
            let kind = match expr {
                Expr::List(_) => PureSeqKind::List,
                Expr::Tuple(_) => PureSeqKind::Tuple,
                Expr::Set(_) => PureSeqKind::Set,
                _ => unreachable!(),
            };
            if items.is_empty() {
                return Ok(("[]".to_string(), PureDecType::EmptyList(kind)));
            }
            let mut lowered_items = Vec::with_capacity(items.len());
            let mut unified_elem: Option<PureDecType> = None;
            for item in items {
                let (li, ity) =
                    lower_typed_pure_expr(item, var_types, adapter_syms, needs_window_helper)?;
                if !(matches!(ity, PureDecType::Num | PureDecType::Bool) || ity.is_1d_scalar_seq())
                {
                    return Err(
                        "non-numeric/non-boolean or >2D sequence element is unsupported in pure-num dec-pure lowering"
                            .to_string(),
                    );
                }
                unified_elem = match unified_elem {
                    None => Some(ity),
                    Some(prev) => Some(unify_seq_elem_pair(&prev, &ity).ok_or_else(|| {
                        "heterogeneous tuple/list/set is unsupported in pure-num dec-pure lowering"
                            .to_string()
                    })?),
                };
                lowered_items.push(li);
            }
            let list_ty = PureDecType::List(kind, Box::new(unified_elem.unwrap()));
            let _ = list_ty.dec_type_str()?;
            Ok((format!("[{}]", lowered_items.join(", ")), list_ty))
        }
        Expr::Window { start, end } => {
            let (ls, sty) =
                lower_typed_pure_expr(start, var_types, adapter_syms, needs_window_helper)?;
            let (le, ety) =
                lower_typed_pure_expr(end, var_types, adapter_syms, needs_window_helper)?;
            if sty != PureDecType::Num || ety != PureDecType::Num {
                return Err(
                    "window bounds must be exact numeric expressions in dec-pure lowering"
                        .to_string(),
                );
            }
            *needs_window_helper = true;
            Ok((
                format!("__cicode_mk_window({}, {})", ls, le),
                PureDecType::Window,
            ))
        }
        Expr::Unary { op, operand } => {
            let (inner, ity) =
                lower_typed_pure_expr(operand, var_types, adapter_syms, needs_window_helper)?;
            match op {
                UnaryOp::Neg => {
                    if ity.is_non_numeric_onto() {
                        return Err(
                            "OntologicalCategoryMismatch: unary '-' cannot be applied to non-numeric structural/vertex token"
                                .to_string(),
                        );
                    }
                    if ity != PureDecType::Num {
                        return Err(
                            "unary '-' requires exact numeric operand in dec-pure lowering"
                                .to_string(),
                        );
                    }
                    Ok((format!("(-({}))", inner), PureDecType::Num))
                }
                UnaryOp::Not => {
                    if ity != PureDecType::Bool {
                        return Err(
                            "logical 'not' requires boolean operand in dec-pure lowering"
                                .to_string(),
                        );
                    }
                    Ok((format!("(not ({}))", inner), PureDecType::Bool))
                }
            }
        }
        Expr::Binary { op, left, right } => {
            if *op == BinaryOp::In {
                return Err("'in' membership expression not supported in bare dec-pure".to_string());
            }
            let (l, lty) =
                lower_typed_pure_expr(left, var_types, adapter_syms, needs_window_helper)?;
            let (r, rty) =
                lower_typed_pure_expr(right, var_types, adapter_syms, needs_window_helper)?;
            match op {
                BinaryOp::And | BinaryOp::Or => {
                    if lty != PureDecType::Bool || rty != PureDecType::Bool {
                        return Err(format!(
                            "logical operator '{}' requires boolean operands in dec-pure lowering",
                            op.as_str()
                        ));
                    }
                    Ok((format!("({} {} {})", l, op.as_str(), r), PureDecType::Bool))
                }
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                    if lty.is_non_numeric_onto() || rty.is_non_numeric_onto() {
                        return Err(
                            "OntologicalCategoryMismatch: arithmetic operator cannot be applied to non-numeric structural/vertex token"
                                .to_string(),
                        );
                    }
                    if lty != PureDecType::Num || rty != PureDecType::Num {
                        return Err(format!(
                            "arithmetic operator '{}' requires exact numeric operands in dec-pure lowering",
                            op.as_str()
                        ));
                    }
                    Ok((format!("({} {} {})", l, op.as_str(), r), PureDecType::Num))
                }
                BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => {
                    if lty.is_non_numeric_onto() || rty.is_non_numeric_onto() {
                        return Err(
                            "OntologicalCategoryMismatch: ordering comparison cannot be applied to non-numeric structural/vertex token"
                                .to_string(),
                        );
                    }
                    if lty != PureDecType::Num || rty != PureDecType::Num {
                        return Err(format!(
                            "ordering operator '{}' requires exact numeric operands in dec-pure lowering",
                            op.as_str()
                        ));
                    }
                    Ok((format!("({} {} {})", l, op.as_str(), r), PureDecType::Bool))
                }
                BinaryOp::Eq | BinaryOp::NotEq => {
                    if (lty == PureDecType::Num && rty == PureDecType::Num)
                        || (lty == PureDecType::Bool && rty == PureDecType::Bool)
                        || (lty == PureDecType::Text && rty == PureDecType::Text)
                        || (lty == PureDecType::Window && rty == PureDecType::Window)
                        || (lty.is_1d_scalar_seq()
                            && rty.is_1d_scalar_seq()
                            && lty.seq_kind() == rty.seq_kind()
                            && unify_seq_elem_pair(&lty, &rty).is_some())
                    {
                        return Ok((format!("({} {} {})", l, op.as_str(), r), PureDecType::Bool));
                    }
                    if lty == PureDecType::Hinge0H && rty == PureDecType::Hinge0H {
                        let cmp = if *op == BinaryOp::Eq {
                            format!("(structural_eq({}, {}) == 1)", l, r)
                        } else {
                            format!("(structural_eq({}, {}) != 1)", l, r)
                        };
                        return Ok((cmp, PureDecType::Bool));
                    }
                    if (lty == PureDecType::Dwell0D && rty == PureDecType::Dwell0D)
                        || (lty == PureDecType::Vertex0000 && rty == PureDecType::Vertex0000)
                    {
                        let cmp = if *op == BinaryOp::Eq {
                            "(1 == 1)".to_string()
                        } else {
                            "(1 != 1)".to_string()
                        };
                        return Ok((cmp, PureDecType::Bool));
                    }
                    if lty.is_non_numeric_onto() || rty.is_non_numeric_onto() {
                        return Err(
                            "OntologicalCategoryMismatch: distinct ontological categories cannot be equated in dec-pure lowering"
                                .to_string(),
                        );
                    }
                    Err(
                        "incompatible or >1D operand types for equality comparison in dec-pure lowering"
                            .to_string(),
                    )
                }
                BinaryOp::In => unreachable!(),
            }
        }
    }
}

fn escape_dec_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

// ============================================================================
// Shared Source Resolution, Adapter Staging, & Transitive `.dec` Closure
// ============================================================================

#[derive(Clone, Debug)]
struct PreparedUnit {
    ci_path: PathBuf,
    raw_source_sha256: String,
    expanded_ci_sha256: String,
    graph_sha256: String,
    ast_sha256: String,
    scope_name: String,
    target: Target,
    dec_source: String,
    dec_sha256: String,
    lexicon_pins: BTreeMap<String, String>,
    imported_decl_digests: BTreeMap<String, String>,
    local_dec_files: BTreeMap<String, (PathBuf, Vec<u8>, String)>, // fname -> (orig, bytes, sha)
    transitive_dec_digests: BTreeMap<String, String>,              // logical_path -> sha
}

pub fn resolve_executable_target(
    res: &CheckResult,
    catalog: &CompactCatalog,
    explicit_target: Option<Target>,
) -> Result<Target, String> {
    if let Some(t) = explicit_target {
        return Ok(t);
    }
    let scope = res
        .program
        .scopes
        .first()
        .ok_or("no executable scope in CICode unit")?;
    let dag = res
        .dags
        .first()
        .ok_or("no converged CiDag in CICode unit")?;
    if !res.imported_declarations.is_empty() {
        Ok(Target::DecCadence)
    } else if dag.lexicon_pins.contains_key("markov") {
        Ok(Target::DecMarkov)
    } else if dag.lexicon_pins.contains_key("bip_timeline") {
        Ok(Target::DecTimeline)
    } else if catalog.domains.values().any(|d| d.scope_name == scope.name) {
        Ok(Target::DecNativeManual)
    } else {
        Ok(Target::DecPure)
    }
}

#[derive(Clone, Debug)]
enum PrepareError {
    InvalidSource(String),
    InvalidOperand(String),
    UnsupportedFeature(String),
}

impl From<String> for PrepareError {
    fn from(s: String) -> Self {
        Self::InvalidSource(s)
    }
}

impl From<&str> for PrepareError {
    fn from(s: &str) -> Self {
        Self::InvalidSource(s.to_string())
    }
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource(m) | Self::InvalidOperand(m) | Self::UnsupportedFeature(m) => {
                write!(f, "{}", m)
            }
        }
    }
}

fn parse_strict_exact_int(raw: &str) -> Option<i128> {
    if raw.is_empty() {
        return None;
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i128>().ok()
}

pub fn apply_operand_overrides(
    scope: &mut ScopeDecl,
    operands: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut inferred_given_types: BTreeMap<String, PureDecType> = BTreeMap::new();
    let empty_adapters = BTreeSet::new();
    let mut dummy_win = false;
    for g in &scope.givens {
        if is_bool_premise_noun(&g.noun_type) {
            inferred_given_types.insert(g.name.clone(), PureDecType::Bool);
        } else if let Some(def) = &g.default_expr {
            if let Ok((_, ty)) =
                lower_typed_pure_expr(def, &inferred_given_types, &empty_adapters, &mut dummy_win)
            {
                inferred_given_types.insert(g.name.clone(), ty);
            }
        }
    }

    for (k, raw_val) in operands {
        let g = scope
            .givens
            .iter_mut()
            .find(|g| g.name == *k)
            .ok_or_else(|| format!("unknown operand '{}' for scope '{}'", k, scope.name))?;

        let nt = g.noun_type.as_str();
        let is_str_type = matches!(
            nt,
            "str"
                | "string"
                | "text"
                | "boundary"
                | "cadence_profile"
                | "spec"
                | "summary"
                | "reference"
                | "finite_model"
        ) || (nt == "value" && matches!(&g.default_expr, Some(Expr::Str(_))));

        let is_bool_type = is_bool_premise_noun(nt)
            || inferred_given_types.get(&g.name) == Some(&PureDecType::Bool)
            || matches!(&g.default_expr, Some(Expr::Bool(_)));

        let is_int_type = matches!(nt, "int" | "integer" | "count" | "lineage" | "event");

        let is_rat_type = matches!(
            nt,
            "num" | "rational" | "fraction" | "ratio" | "score" | "threshold" | "value"
        );

        let expr = if is_str_type {
            Expr::Str(raw_val.clone())
        } else if is_bool_type {
            match raw_val.as_str() {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                _ => {
                    return Err(format!(
                        "invalid boolean operand '{}={}' for premise '{}' of type '{}'; expected 'true' or 'false'",
                        k, raw_val, g.name, g.noun_type
                    ));
                }
            }
        } else if is_int_type {
            let n = parse_strict_exact_int(raw_val).ok_or_else(|| {
                format!(
                    "invalid exact integer operand '{}={}' for premise '{}' of type '{}'",
                    k, raw_val, g.name, g.noun_type
                )
            })?;
            Expr::Int(n)
        } else if is_rat_type {
            if raw_val.contains('.') {
                return Err(format!(
                    "floating-point operand '{}={}' is forbidden for premise '{}' of type '{}'; use exact integer or p/q",
                    k, raw_val, g.name, g.noun_type
                ));
            }
            if let Some((ns, ds)) = raw_val.split_once('/') {
                let num = parse_strict_exact_int(ns).ok_or_else(|| {
                    format!("invalid rational numerator in operand '{}={}'", k, raw_val)
                })?;
                let den = parse_strict_exact_int(ds).ok_or_else(|| {
                    format!(
                        "invalid rational denominator in operand '{}={}'",
                        k, raw_val
                    )
                })?;
                if den == 0 {
                    return Err(format!("zero denominator in operand '{}={}'", k, raw_val));
                }
                Expr::Binary {
                    op: BinaryOp::Div,
                    left: Box::new(Expr::Int(num)),
                    right: Box::new(Expr::Int(den)),
                }
            } else {
                let n = parse_strict_exact_int(raw_val).ok_or_else(|| {
                    format!(
                        "invalid exact rational operand '{}={}' for premise '{}' of type '{}'",
                        k, raw_val, g.name, g.noun_type
                    )
                })?;
                Expr::Int(n)
            }
        } else {
            return Err(format!(
                "unsupported operand override type '{}' for premise '{}'",
                g.noun_type, g.name
            ));
        };
        g.default_expr = Some(expr);
    }
    Ok(())
}

fn prepare_unit(
    ci_path: &Path,
    lex_dir: Option<&Path>,
    catalog: &CompactCatalog,
    explicit_target: Option<Target>,
    stage_dir: Option<&Path>,
    aod_root: Option<&Path>,
    setup_path: Option<&Path>,
    operands: &BTreeMap<String, String>,
) -> Result<PreparedUnit, PrepareError> {
    let raw_bytes =
        fs::read(ci_path).map_err(|e| format!("failed to read {}: {}", ci_path.display(), e))?;
    let raw_source_sha256 = sha256_hex(&raw_bytes);
    let raw_str = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("{}:1:1: invalid UTF-8 input", ci_path.display()))?;

    let effective_source = if is_compact_source(raw_str) {
        let exp = expand_compact_bytes(&raw_bytes, catalog)
            .map_err(|e| format!("{}:{}", ci_path.display(), e))?;
        exp.expanded_source
    } else {
        raw_str.to_string()
    };
    let expanded_ci_sha256 = sha256_hex(effective_source.as_bytes());

    let mut reg = LexiconRegistry::with_builtins()?;
    if let Some(ld) = lex_dir {
        reg.load_dir(ld)?;
    }
    let base_dir = ci_path.parent().filter(|p| !p.as_os_str().is_empty());
    let mut checked = check_source_with_base(
        &ci_path.to_string_lossy(),
        &effective_source,
        base_dir,
        &reg,
        true,
    );
    if !checked.rubric.is_converged() {
        let first = checked
            .diagnostics
            .first()
            .map(|d| format!("{}:{}: [{}] {}", d.file, d.line, d.code, d.message))
            .unwrap_or_else(|| "CICode unit failed strict convergence".to_string());
        return Err(PrepareError::InvalidSource(first));
    }
    if checked.program.scopes.len() != 1 {
        return Err(PrepareError::UnsupportedFeature(format!(
            "executable D.E.C. backend requires exactly 1 scope, found {}",
            checked.program.scopes.len()
        )));
    }

    if !operands.is_empty() {
        let mut overridden_program = checked.program.clone();
        apply_operand_overrides(&mut overridden_program.scopes[0], operands)
            .map_err(PrepareError::InvalidOperand)?;
        checked = check_program_with_base(
            &ci_path.to_string_lossy(),
            overridden_program,
            &expanded_ci_sha256,
            Vec::new(),
            base_dir,
            &reg,
            true,
        );
        if !checked.rubric.is_converged() {
            let first = checked
                .diagnostics
                .first()
                .map(|d| format!("{}:{}: [{}] {}", d.file, d.line, d.code, d.message))
                .unwrap_or_else(|| "operand specialization produced unconverged scope".to_string());
            return Err(PrepareError::InvalidOperand(first));
        }
    }

    let scope = &checked.program.scopes[0];
    let dag = &checked.dags[0];
    let target = resolve_executable_target(&checked, catalog, explicit_target)
        .map_err(PrepareError::UnsupportedFeature)?;

    if target == Target::DecNativeManual
        && (!checked.program.use_scopes.is_empty()
            || !checked.program.noun_defs.is_empty()
            || !matches!(checked.program.use_lexicons.as_slice(), [(name, _)] if name == "core"))
    {
        return Err(PrepareError::UnsupportedFeature(
            "dec-native-manual requires one bound manual scope and one core lexicon".into(),
        ));
    }

    let markov_params = if let Some(sp) = setup_path {
        let st = fs::read_to_string(sp)
            .map_err(|e| format!("failed to read setup {}: {}", sp.display(), e))?;
        MarkovLoweringParams::from_setup_json(&st, None)?
    } else {
        MarkovLoweringParams::default()
    };

    let ctx = CompileContext {
        catalog: Some(catalog),
        markov_params: Some(&markov_params),
        imported_declarations: &checked.imported_declarations,
    };
    let dec_source = compile_scope_with_context(dag, Some(scope), target, &ctx)
        .map_err(PrepareError::UnsupportedFeature)?;
    let dec_sha256 = sha256_hex(dec_source.as_bytes());
    let ast_sha256 = scope_semantic_sha256(scope);

    let mut imported_decl_digests = BTreeMap::new();
    for (id, val) in &checked.imported_declarations {
        if let Some(sha) = val.get("declaration_sha256").and_then(JsonValue::as_str) {
            imported_decl_digests.insert(id.clone(), sha.to_string());
        }
    }

    // Collect local `.dec` adapter files and transitive `use ...:` `.dec` imports.
    let mut local_dec_files: BTreeMap<String, (PathBuf, Vec<u8>, String)> = BTreeMap::new();
    let mut transitive_dec_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(sd) = stage_dir {
        search_dirs.push(sd.to_path_buf());
    }
    if let Some(parent) = ci_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !search_dirs.iter().any(|d| d == parent) {
            search_dirs.push(parent.to_path_buf());
        }
    }

    collect_dec_imports_recursive(
        &dec_source,
        &search_dirs,
        aod_root,
        &mut local_dec_files,
        &mut transitive_dec_digests,
    )?;

    Ok(PreparedUnit {
        ci_path: ci_path.to_path_buf(),
        raw_source_sha256,
        expanded_ci_sha256,
        graph_sha256: dag.graph_sha256.clone(),
        ast_sha256,
        scope_name: scope.name.clone(),
        target,
        dec_source,
        dec_sha256,
        lexicon_pins: dag.lexicon_pins.clone(),
        imported_decl_digests,
        local_dec_files,
        transitive_dec_digests,
    })
}

fn collect_dec_imports_recursive(
    dec_text: &str,
    local_dirs: &[PathBuf],
    aod_root: Option<&Path>,
    local_files: &mut BTreeMap<String, (PathBuf, Vec<u8>, String)>,
    transitive_digests: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for line in dec_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("use ") else {
            continue;
        };
        let mod_path = rest.trim_end_matches(':').trim();
        if mod_path.starts_with("aod::") {
            // Builtin compiler intrinsic namespace (`aod::sys`, `aod::core`).
            continue;
        }
        if let Some(local_mod) = mod_path.strip_prefix("local::") {
            let fname = format!("{}.dec", local_mod.replace("::", "/"));
            let logical_key = format!("local/{}", fname);
            if transitive_digests.contains_key(&logical_key) {
                continue;
            }
            let found = local_dirs
                .iter()
                .map(|d| d.join(&fname))
                .find(|p| p.is_file())
                .ok_or_else(|| {
                    format!(
                        "unresolved local D.E.C. adapter '{}' (searched {:?})",
                        fname, local_dirs
                    )
                })?;
            let bytes = fs::read(&found)
                .map_err(|e| format!("failed to read adapter {}: {}", found.display(), e))?;
            let sha = sha256_hex(&bytes);
            transitive_digests.insert(logical_key, sha.clone());
            local_files.insert(fname, (found, bytes.clone(), sha));
            if let Ok(sub_txt) = std::str::from_utf8(&bytes) {
                collect_dec_imports_recursive(
                    sub_txt,
                    local_dirs,
                    aod_root,
                    local_files,
                    transitive_digests,
                )?;
            }
        } else if let Some(root) = aod_root {
            let rel = format!("{}.dec", mod_path.replace("::", "/"));
            if transitive_digests.contains_key(&rel) {
                continue;
            }
            let cand = root.join(&rel);
            if cand.is_file() {
                let bytes = fs::read(&cand)
                    .map_err(|e| format!("failed to read {}: {}", cand.display(), e))?;
                let sha = sha256_hex(&bytes);
                transitive_digests.insert(rel, sha);
                if let Ok(sub_txt) = std::str::from_utf8(&bytes) {
                    collect_dec_imports_recursive(
                        sub_txt,
                        local_dirs,
                        aod_root,
                        local_files,
                        transitive_digests,
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub fn resolve_dec_bin(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    std::env::var("CICODE_DEC_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AOD_DEC_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from)
}

pub fn resolve_aod_root(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    std::env::var("CICODE_AOD_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AOD_ROOT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from)
}

// ============================================================================
// Static AOT Native Execution (`cicode run --backend dec-aot`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct DecAotRequest {
    pub ci_path: PathBuf,
    pub target: Option<Target>,
    pub dec_bin: Option<PathBuf>,
    pub aod_root: Option<PathBuf>,
    pub stage_dir: Option<PathBuf>,
    pub lex_dir: Option<PathBuf>,
    pub catalog: CompactCatalog,
    pub setup_path: Option<PathBuf>,
    pub args: Vec<String>,
    pub receipt_out: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct DecAotRunResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub receipt: JsonValue,
}

pub fn run_dec_aot(req: &DecAotRequest) -> Result<DecAotRunResult, String> {
    let dec_bin = resolve_dec_bin(req.dec_bin.as_deref())
        .ok_or("dec-aot backend requires --dec-bin <PATH>, CICODE_DEC_BIN, or AOD_DEC_BIN")?;
    if !dec_bin.is_file() {
        return Err(format!(
            "configured D.E.C. compiler binary does not exist: {}",
            dec_bin.display()
        ));
    }
    let compiler_bytes = fs::read(&dec_bin)
        .map_err(|e| format!("failed to read D.E.C. binary {}: {}", dec_bin.display(), e))?;
    let compiler_sha256 = sha256_hex(&compiler_bytes);

    let aod_root = resolve_aod_root(req.aod_root.as_deref());
    let prepared = prepare_unit(
        &req.ci_path,
        req.lex_dir.as_deref(),
        &req.catalog,
        req.target,
        req.stage_dir.as_deref(),
        aod_root.as_deref(),
        req.setup_path.as_deref(),
        &BTreeMap::new(),
    )
    .map_err(|e| e.to_string())?;

    let seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let work_dir =
        std::env::temp_dir().join(format!("cicode-dec-aot-{}-{}", std::process::id(), seq));
    fs::create_dir_all(&work_dir)
        .map_err(|e| format!("failed to create AOT staging dir: {}", e))?;

    let run_res: Result<DecAotRunResult, String> = (|| {
        for (rel_name, (_, bytes, _)) in &prepared.local_dec_files {
            let dst = work_dir.join(rel_name);
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            fs::write(&dst, bytes).map_err(|e| e.to_string())?;
        }
        let main_dec_path = work_dir.join("main.dec");
        fs::write(&main_dec_path, prepared.dec_source.as_bytes())
            .map_err(|e| format!("failed to write staged main.dec: {}", e))?;

        let bin_out = work_dir.join("aot_program");
        let build_out = run_command_retry_etxtbsy(|| {
            let mut build_cmd = Command::new(&dec_bin);
            build_cmd.arg("build");
            if let Some(root) = &aod_root {
                build_cmd.arg("-I").arg(root);
            }
            build_cmd.arg(&main_dec_path).arg("-o").arg(&bin_out);
            build_cmd
        })
        .map_err(|e| format!("failed to invoke `{} build`: {}", dec_bin.display(), e))?;
        if !build_out.status.success() {
            return Err(format!(
                "dec build failed (exit {:?}): {}",
                build_out.status.code(),
                String::from_utf8_lossy(&build_out.stderr).trim()
            ));
        }
        let bin_bytes = fs::read(&bin_out)
            .map_err(|e| format!("dec build did not produce ELF binary: {}", e))?;
        let binary_sha256 = sha256_hex(&bin_bytes);

        let exec_out = run_command_retry_etxtbsy(|| {
            let mut c = Command::new(&bin_out);
            c.args(&req.args);
            c
        })
        .map_err(|e| format!("failed to execute compiled AOT binary: {}", e))?;
        let exit_code = exec_out.status.code().unwrap_or(1);
        let stdout_sha256 = sha256_hex(&exec_out.stdout);

        let receipt = JsonValue::from_entries(vec![
            (
                "args",
                JsonValue::Array(req.args.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("ast_sha256", JsonValue::Str(prepared.ast_sha256)),
            ("backend", JsonValue::Str("dec-aot".to_string())),
            ("binary_sha256", JsonValue::Str(binary_sha256)),
            ("compiler_sha256", JsonValue::Str(compiler_sha256)),
            ("dec_sha256", JsonValue::Str(prepared.dec_sha256)),
            ("exit_code", JsonValue::Int(exit_code as i128)),
            (
                "expanded_ci_sha256",
                JsonValue::Str(prepared.expanded_ci_sha256),
            ),
            ("graph_sha256", JsonValue::Str(prepared.graph_sha256)),
            (
                "schema",
                JsonValue::Str("cicode.run.dec_aot.v1".to_string()),
            ),
            ("scope", JsonValue::Str(prepared.scope_name)),
            (
                "source",
                JsonValue::Str(prepared.ci_path.to_string_lossy().to_string()),
            ),
            ("source_sha256", JsonValue::Str(prepared.raw_source_sha256)),
            ("stdout_sha256", JsonValue::Str(stdout_sha256)),
            (
                "target",
                JsonValue::Str(prepared.target.as_str().to_string()),
            ),
        ]);

        if let Some(ro) = &req.receipt_out {
            atomic_publish_files(
                Some(&req.ci_path),
                &[(
                    ro.clone(),
                    format!("{}\n", receipt.to_pretty_string()).into_bytes(),
                )],
            )?;
        }

        Ok(DecAotRunResult {
            stdout: exec_out.stdout,
            stderr: exec_out.stderr,
            exit_code,
            receipt,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    run_res
}

// ============================================================================
// Callable Rust Library API & CLI Engine for `CICODE_JIT` (`JitSession`)
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JitError {
    pub phase: String,
    pub code: String,
    pub exit_code: i32,
    pub message: String,
}

impl JitError {
    pub fn invalid_operand(message: impl Into<String>) -> Self {
        Self {
            phase: "admit".to_string(),
            code: "invalid_operand".to_string(),
            exit_code: 66,
            message: message.into(),
        }
    }
}

impl fmt::Display for JitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} / {}] (exit {}): {}",
            self.phase, self.code, self.exit_code, self.message
        )
    }
}

#[derive(Clone, Debug)]
pub struct JitConfig {
    pub dec_bin: Option<PathBuf>,
    pub aod_root: Option<PathBuf>,
    pub cache_dir: PathBuf,
    pub evidence_path: Option<PathBuf>,
    pub lex_dir: Option<PathBuf>,
    pub catalog: CompactCatalog,
    pub default_target: Option<Target>,
}

impl Default for JitConfig {
    fn default() -> Self {
        let seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        Self {
            dec_bin: None,
            aod_root: None,
            cache_dir: std::env::temp_dir().join(format!(
                "cicode-jit-cache-{}-{}",
                std::process::id(),
                seq
            )),
            evidence_path: None,
            lex_dir: None,
            catalog: CompactCatalog::builtin_manuals(),
            default_target: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct JitAdmitRequest {
    pub ci_path: PathBuf,
    pub target: Option<Target>,
    pub stage_dir: Option<PathBuf>,
    pub setup_path: Option<PathBuf>,
    pub operands: BTreeMap<String, String>,
}

impl JitAdmitRequest {
    pub fn new(ci_path: impl Into<PathBuf>) -> Self {
        Self {
            ci_path: ci_path.into(),
            target: None,
            stage_dir: None,
            setup_path: None,
            operands: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JitUnitHandle {
    session_id: String,
    unit_id: String,
    scope_name: String,
}

impl JitUnitHandle {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn unit_id(&self) -> &str {
        &self.unit_id
    }

    pub fn scope_name(&self) -> &str {
        &self.scope_name
    }
}

#[derive(Clone, Debug)]
pub struct JitInvokeResult {
    pub session_id: String,
    pub unit_id: String,
    pub call_id: u64,
    pub cache_status: String,
    pub code_sha256: String,
    pub entry_symbol: String,
    pub entry_count: u64,
    pub return_count: u64,
    pub return_value: JsonValue,
    pub stdout: Vec<u8>,
}

#[derive(Clone, Debug)]
struct AdmittedUnitRecord {
    prepared: PreparedUnit,
    work_dir: PathBuf,
    manifest_path: PathBuf,
    emitted_code_sha256: Option<String>,
}

pub struct JitSession {
    session_id: String,
    process_id: u32,
    dec_bin: PathBuf,
    aod_root: Option<PathBuf>,
    compiler_sha256: String,
    runtime_sha256: String,
    config: JitConfig,
    units: BTreeMap<String, AdmittedUnitRecord>,
    mid_events: Vec<JsonValue>,
    last_call_id: u64,
    entry_count: u64,
    return_count: u64,
    failure_exit: Option<i32>,
    evidence_flushed: bool,
    closed: bool,
}

fn run_command_retry_etxtbsy(
    mut make_cmd: impl FnMut() -> Command,
) -> std::io::Result<std::process::Output> {
    let mut attempts = 0u32;
    loop {
        match make_cmd().output() {
            Err(e) if e.raw_os_error() == Some(26) && attempts < 60 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

impl JitSession {
    pub fn open(config: JitConfig) -> Result<Self, JitError> {
        let seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let process_id = std::process::id();
        let session_id = format!("cicode-jit-pid{}-s{}", process_id, seq);
        let zero_sha = "0".repeat(64);

        // 1. Validate `--evidence` destination writability upfront (`evidence / evidence_io`, exit 73).
        if let Some(ep) = &config.evidence_path {
            validate_evidence_destination(ep)?;
        }

        // 2. Validate optional default target if explicitly configured.
        if let Some(t) = config.default_target {
            if !t.is_jit_executable() {
                let err = JitError {
                    phase: "admit".to_string(),
                    code: "unsupported_target".to_string(),
                    exit_code: 66,
                    message: format!(
                        "target '{}' is not a native JIT executable target",
                        t.as_str()
                    ),
                };
                if let Some(ep) = &config.evidence_path {
                    let hint_sha = resolve_dec_bin(config.dec_bin.as_deref())
                        .and_then(|p| fs::read(p).ok())
                        .map(|b| sha256_hex(&b))
                        .unwrap_or_else(|| zero_sha.clone());
                    write_early_failure_stream(
                        ep,
                        &session_id,
                        process_id,
                        &hint_sha,
                        &hint_sha,
                        &err,
                    )?;
                }
                return Err(err);
            }
        }

        // 3. Resolve and probe live `dec jit` backend capability (never fall back to AOT!).
        let Some(dec_bin) = resolve_dec_bin(config.dec_bin.as_deref()) else {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: "JIT backend unavailable: neither --dec-bin nor AOD_DEC_BIN is set"
                    .to_string(),
            };
            if let Some(ep) = &config.evidence_path {
                write_early_failure_stream(
                    ep,
                    &session_id,
                    process_id,
                    &zero_sha,
                    &zero_sha,
                    &err,
                )?;
            }
            return Err(err);
        };

        if let Some(ep) = &config.evidence_path {
            if paths_collide(&dec_bin, ep) {
                return Err(JitError {
                    phase: "evidence".to_string(),
                    code: "evidence_io".to_string(),
                    exit_code: 73,
                    message: format!(
                        "evidence path {} collides with configured D.E.C. binary {}",
                        ep.display(),
                        dec_bin.display()
                    ),
                });
            }
        }

        if !dec_bin.is_file() {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: format!("JIT backend binary does not exist: {}", dec_bin.display()),
            };
            if let Some(ep) = &config.evidence_path {
                write_early_failure_stream(
                    ep,
                    &session_id,
                    process_id,
                    &zero_sha,
                    &zero_sha,
                    &err,
                )?;
            }
            return Err(err);
        }

        let compiler_bytes = match fs::read(&dec_bin) {
            Ok(b) => b,
            Err(e) => {
                let err = JitError {
                    phase: "dispatch".to_string(),
                    code: "dispatch_unavailable".to_string(),
                    exit_code: 70,
                    message: format!("cannot read JIT backend {}: {}", dec_bin.display(), e),
                };
                if let Some(ep) = &config.evidence_path {
                    write_early_failure_stream(
                        ep,
                        &session_id,
                        process_id,
                        &zero_sha,
                        &zero_sha,
                        &err,
                    )?;
                }
                return Err(err);
            }
        };
        let compiler_sha256 = sha256_hex(&compiler_bytes);

        let probe = run_command_retry_etxtbsy(|| {
            let mut c = Command::new(&dec_bin);
            c.arg("jit");
            c
        });
        let jit_supported = match &probe {
            Ok(out) => {
                out.status.code() == Some(64)
                    && String::from_utf8_lossy(&out.stderr).contains("dec jit")
            }
            Err(_) => false,
        };
        if !jit_supported {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: format!(
                    "D.E.C. binary {} does not provide live `dec jit` support (refusing static AOT fallback)",
                    dec_bin.display()
                ),
            };
            if let Some(ep) = &config.evidence_path {
                write_early_failure_stream(
                    ep,
                    &session_id,
                    process_id,
                    &compiler_sha256,
                    &compiler_sha256,
                    &err,
                )?;
            }
            return Err(err);
        }

        if let Err(e) = fs::create_dir_all(&config.cache_dir) {
            let err = JitError {
                phase: "materialize".to_string(),
                code: "materialization_failed".to_string(),
                exit_code: 70,
                message: format!(
                    "failed to create JIT cache directory {}: {}",
                    config.cache_dir.display(),
                    e
                ),
            };
            if let Some(ep) = &config.evidence_path {
                write_early_failure_stream(
                    ep,
                    &session_id,
                    process_id,
                    &compiler_sha256,
                    &compiler_sha256,
                    &err,
                )?;
            }
            return Err(err);
        }

        let aod_root = resolve_aod_root(config.aod_root.as_deref());
        Ok(Self {
            session_id,
            process_id,
            dec_bin,
            aod_root,
            runtime_sha256: compiler_sha256.clone(),
            compiler_sha256,
            config,
            units: BTreeMap::new(),
            mid_events: Vec::new(),
            last_call_id: 0,
            entry_count: 0,
            return_count: 0,
            failure_exit: None,
            evidence_flushed: false,
            closed: false,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn fail_invalid_handle(&mut self, message: impl Into<String>) -> JitError {
        let bad_call = self.last_call_id + 1;
        let err = JitError {
            phase: "dispatch".to_string(),
            code: "invalid_handle".to_string(),
            exit_code: 66,
            message: message.into(),
        };
        if !self.closed {
            return self.record_terminal_failure(err, None, Some(bad_call));
        }
        err
    }

    pub fn fail_evidence_io(&mut self, message: impl Into<String>) -> JitError {
        let err = JitError {
            phase: "evidence".to_string(),
            code: "evidence_io".to_string(),
            exit_code: 73,
            message: message.into(),
        };
        if !self.closed {
            return self.record_terminal_failure(err, None, None);
        }
        err
    }

    pub fn admit(&mut self, ci_path: &Path) -> Result<JitUnitHandle, JitError> {
        let req = JitAdmitRequest::new(ci_path);
        self.admit_with_options(&req)
    }

    pub fn admit_with_options(&mut self, req: &JitAdmitRequest) -> Result<JitUnitHandle, JitError> {
        if self.closed {
            return Err(JitError {
                phase: "dispatch".to_string(),
                code: "invalid_handle".to_string(),
                exit_code: 66,
                message: format!(
                    "cannot admit unit into closed JitSession '{}'",
                    self.session_id
                ),
            });
        }

        if let Some(ep) = &self.config.evidence_path {
            if paths_collide(&req.ci_path, ep)
                || req
                    .setup_path
                    .as_deref()
                    .is_some_and(|sp| paths_collide(sp, ep))
            {
                self.evidence_flushed = true;
                return Err(JitError {
                    phase: "evidence".to_string(),
                    code: "evidence_io".to_string(),
                    exit_code: 73,
                    message: format!(
                        "evidence path {} collides with admitted unit input file",
                        ep.display()
                    ),
                });
            }
        }

        let effective_target = req.target.or(self.config.default_target);
        if let Some(t) = effective_target {
            if !t.is_jit_executable() {
                let err = JitError {
                    phase: "admit".to_string(),
                    code: "unsupported_target".to_string(),
                    exit_code: 66,
                    message: format!(
                        "target '{}' is not a native JIT executable target",
                        t.as_str()
                    ),
                };
                return Err(self.record_terminal_failure(err, None, None));
            }
        }

        let prepared = match prepare_unit(
            &req.ci_path,
            self.config.lex_dir.as_deref(),
            &self.config.catalog,
            effective_target,
            req.stage_dir.as_deref(),
            self.aod_root.as_deref(),
            req.setup_path.as_deref(),
            &req.operands,
        ) {
            Ok(p) => p,
            Err(PrepareError::InvalidOperand(msg)) => {
                let err = JitError::invalid_operand(msg);
                return Err(self.record_terminal_failure(err, None, None));
            }
            Err(PrepareError::UnsupportedFeature(msg)) => {
                let err = JitError {
                    phase: "admit".to_string(),
                    code: "unsupported_feature".to_string(),
                    exit_code: 66,
                    message: msg,
                };
                return Err(self.record_terminal_failure(err, None, None));
            }
            Err(PrepareError::InvalidSource(msg)) => {
                let err = JitError {
                    phase: "compile".to_string(),
                    code: "invalid_source".to_string(),
                    exit_code: 65,
                    message: msg,
                };
                return Err(self.record_terminal_failure(err, None, None));
            }
        };

        if let Some(ep) = &self.config.evidence_path {
            if prepared
                .local_dec_files
                .values()
                .any(|(orig, _, _)| paths_collide(orig, ep))
            {
                self.evidence_flushed = true;
                return Err(JitError {
                    phase: "evidence".to_string(),
                    code: "evidence_io".to_string(),
                    exit_code: 73,
                    message: format!(
                        "evidence path {} collides with local D.E.C. adapter file",
                        ep.display()
                    ),
                });
            }
        }

        let unit_id = compute_cache_unit_id(
            &prepared,
            &self.compiler_sha256,
            &self.config.catalog.sha256(),
            &req.operands,
        );
        let unit_dir = self.config.cache_dir.join(&unit_id);
        let work_dir = unit_dir.join("work");
        let manifest_path = unit_dir.join("manifest.json");

        // Stage `main.dec` and local `.dec` adapters idempotently inside the content-addressed unit slot.
        if !work_dir.join("main.dec").is_file() {
            let pid = self.process_id;
            let stage_res: Result<(), String> = (|| {
                fs::create_dir_all(&work_dir).map_err(|e| {
                    format!("failed to prepare cache slot {}: {}", work_dir.display(), e)
                })?;
                for (rel_name, (_, bytes, _)) in &prepared.local_dec_files {
                    let dst = work_dir.join(rel_name);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p).map_err(|e| {
                            format!("failed to prepare adapter dir {}: {}", p.display(), e)
                        })?;
                    }
                    fs::write(&dst, bytes)
                        .map_err(|e| format!("failed to stage adapter {}: {}", dst.display(), e))?;
                }
                let tmp_dec = work_dir.join(format!(".tmp-main-{}.dec", pid));
                fs::write(&tmp_dec, prepared.dec_source.as_bytes())
                    .map_err(|e| format!("failed to stage main.dec: {}", e))?;
                fs::rename(&tmp_dec, work_dir.join("main.dec"))
                    .map_err(|e| format!("failed to publish staged main.dec: {}", e))?;
                Ok(())
            })();
            if let Err(msg) = stage_res {
                let err = JitError {
                    phase: "materialize".to_string(),
                    code: "materialization_failed".to_string(),
                    exit_code: 70,
                    message: msg,
                };
                return Err(self.record_terminal_failure(err, Some(&unit_id), None));
            }
        }

        let scope_name = prepared.scope_name.clone();
        self.units
            .entry(unit_id.clone())
            .or_insert(AdmittedUnitRecord {
                prepared,
                work_dir,
                manifest_path,
                emitted_code_sha256: None,
            });

        Ok(JitUnitHandle {
            session_id: self.session_id.clone(),
            unit_id,
            scope_name,
        })
    }

    pub fn invoke(
        &mut self,
        handle: &JitUnitHandle,
        args: &[String],
    ) -> Result<JitInvokeResult, JitError> {
        if self.closed {
            return Err(JitError {
                phase: "dispatch".to_string(),
                code: "invalid_handle".to_string(),
                exit_code: 66,
                message: format!(
                    "cannot invoke unit '{}' on closed JitSession '{}'",
                    handle.unit_id, self.session_id
                ),
            });
        }
        if handle.session_id != self.session_id || !self.units.contains_key(&handle.unit_id) {
            let bad_call = self.last_call_id + 1;
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "invalid_handle".to_string(),
                exit_code: 66,
                message: format!(
                    "foreign or unregistered JitUnitHandle (handle session='{}', active session='{}', unit='{}')",
                    handle.session_id, self.session_id, handle.unit_id
                ),
            };
            return Err(self.record_terminal_failure(err, None, Some(bad_call)));
        }

        let unit_id = handle.unit_id.clone();
        let cached_manifest = load_cached_manifest(&self.units[&unit_id].manifest_path);
        let cache_status =
            if cached_manifest.is_some() || self.units[&unit_id].emitted_code_sha256.is_some() {
                "hit".to_string()
            } else {
                "miss".to_string()
            };

        // Execute real native `dec jit --evidence` on EVERY call (never returning cached stdout!).
        let sub_seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let sub_ev_path = std::env::temp_dir().join(format!(
            "cicode-sub-jit-{}-{}.jsonl",
            self.process_id, sub_seq
        ));
        let main_dec_path = self.units[&unit_id].work_dir.join("main.dec");

        let out = run_command_retry_etxtbsy(|| {
            let mut cmd = Command::new(&self.dec_bin);
            cmd.arg("jit");
            if let Some(root) = &self.aod_root {
                cmd.arg("-I").arg(root);
            }
            cmd.arg("--evidence").arg(&sub_ev_path).arg(&main_dec_path);
            if !args.is_empty() {
                cmd.arg("--").args(args);
            }
            cmd
        })
        .map_err(|e| {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: format!("failed to spawn `{} jit`: {}", self.dec_bin.display(), e),
            };
            self.record_terminal_failure(err, Some(&unit_id), None)
        })?;

        let sub_ev_text = fs::read_to_string(&sub_ev_path).unwrap_or_default();
        let _ = fs::remove_file(&sub_ev_path);

        let sub_rows = parse_jsonl_rows(&sub_ev_text).map_err(|e| {
            let err = JitError {
                phase: "evidence".to_string(),
                code: "evidence_io".to_string(),
                exit_code: 73,
                message: format!("corrupt sub-witness from `dec jit`: {}", e),
            };
            self.record_terminal_failure(err, Some(&unit_id), None)
        })?;

        if let Some(rt_sha) = sub_rows
            .first()
            .and_then(|r| r.get("runtime_sha256"))
            .and_then(JsonValue::as_str)
            .filter(|s| is_sha256_hex(s))
        {
            self.runtime_sha256 = rt_sha.to_string();
        }
        let dec_sub_pid = sub_rows
            .first()
            .and_then(|r| r.get("process_id"))
            .and_then(JsonValue::as_int)
            .unwrap_or(self.process_id as i128);

        // Check if `dec jit` reported a `failure` event.
        if let Some(fail_row) = sub_rows
            .iter()
            .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("failure"))
        {
            let phase = fail_row
                .get("phase")
                .and_then(JsonValue::as_str)
                .unwrap_or("execute")
                .to_string();
            let code = fail_row
                .get("code")
                .and_then(JsonValue::as_str)
                .unwrap_or("runtime_trap")
                .to_string();
            let exit_code = canonical_failure_exit_code(&phase, &code, out.status.code());
            let stderr_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let message = if !stderr_msg.is_empty() {
                stderr_msg
            } else {
                fail_row
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("dec jit reported failure")
                    .to_string()
            };

            // If `dec jit` entered native code before trapping (`phase == "execute"`), record `compiled`/`ready`/`entered` first!
            if phase == "execute" {
                if let Some(comp_row) = sub_rows
                    .iter()
                    .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("compiled"))
                {
                    if let Some(code_sha) = comp_row
                        .get("code_sha256")
                        .and_then(JsonValue::as_str)
                        .filter(|s| is_sha256_hex(s))
                    {
                        let code_sha = code_sha.to_string();
                        self.ensure_compiled_and_ready_emitted(&unit_id, comp_row, &cache_status)?;
                        let call_id = self.last_call_id + 1;
                        self.last_call_id = call_id;
                        self.entry_count += 1;
                        self.push_entered_event(
                            &unit_id,
                            call_id,
                            &code_sha,
                            dec_sub_pid,
                            &cache_status,
                        );
                        let err = JitError {
                            phase,
                            code,
                            exit_code,
                            message,
                        };
                        return Err(self.record_terminal_failure(
                            err,
                            Some(&unit_id),
                            Some(call_id),
                        ));
                    }
                }
                let corrupt_err = JitError {
                    phase: "evidence".to_string(),
                    code: "evidence_io".to_string(),
                    exit_code: 73,
                    message: format!(
                        "execute failure sub-witness missing valid compiled event: {}",
                        message
                    ),
                };
                return Err(self.record_terminal_failure(corrupt_err, Some(&unit_id), None));
            }
            let err = JitError {
                phase,
                code,
                exit_code,
                message,
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        }

        if !out.status.success() {
            let stderr_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let comp_opt = sub_rows
                .iter()
                .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("compiled"));
            let ent_ok = sub_rows.iter().any(|r| {
                r.get("event").and_then(JsonValue::as_str) == Some("entered")
                    && r.get("actual_backend").and_then(JsonValue::as_str) == Some("jit")
            });
            if let Some(comp_row) = comp_opt {
                if let Some(code_sha) = comp_row
                    .get("code_sha256")
                    .and_then(JsonValue::as_str)
                    .filter(|s| is_sha256_hex(s))
                {
                    if ent_ok {
                        let code_sha = code_sha.to_string();
                        self.ensure_compiled_and_ready_emitted(&unit_id, comp_row, &cache_status)?;
                        let call_id = self.last_call_id + 1;
                        self.last_call_id = call_id;
                        self.entry_count += 1;
                        self.push_entered_event(
                            &unit_id,
                            call_id,
                            &code_sha,
                            dec_sub_pid,
                            &cache_status,
                        );
                        let err = JitError {
                            phase: "execute".to_string(),
                            code: "runtime_trap".to_string(),
                            exit_code: 74,
                            message: stderr_msg,
                        };
                        return Err(self.record_terminal_failure(
                            err,
                            Some(&unit_id),
                            Some(call_id),
                        ));
                    }
                }
            }
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: if stderr_msg.is_empty() {
                    format!("dec jit exited with status {:?}", out.status.code())
                } else {
                    stderr_msg
                },
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        }

        let Some(comp_row) = sub_rows
            .iter()
            .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("compiled"))
        else {
            let err = JitError {
                phase: "materialize".to_string(),
                code: "materialization_failed".to_string(),
                exit_code: 70,
                message: "dec jit omitted compiled event".to_string(),
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        };

        let Some(code_sha256) = comp_row
            .get("code_sha256")
            .and_then(JsonValue::as_str)
            .filter(|s| is_sha256_hex(s))
            .map(ToString::to_string)
        else {
            let err = JitError {
                phase: "materialize".to_string(),
                code: "materialization_failed".to_string(),
                exit_code: 70,
                message: "missing native code_sha256".to_string(),
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        };

        // Verify deterministic `code_sha256` on warm cache hit (both on-disk manifest and in-session record)!
        let expected_warm_sha = cached_manifest
            .as_ref()
            .and_then(|m| m.get("code_sha256"))
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .or_else(|| self.units[&unit_id].emitted_code_sha256.clone());
        if let Some(prev_code_sha) = expected_warm_sha {
            if prev_code_sha != code_sha256 {
                let err = JitError {
                    phase: "materialize".to_string(),
                    code: "materialization_failed".to_string(),
                    exit_code: 70,
                    message: format!(
                        "non-deterministic JIT code_sha256 on warm cache hit ({} != {})",
                        prev_code_sha, code_sha256
                    ),
                };
                return Err(self.record_terminal_failure(err, Some(&unit_id), None));
            }
        }

        let Some(ent_row) = sub_rows
            .iter()
            .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("entered"))
        else {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: "dec jit omitted native entered event".to_string(),
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        };
        if ent_row.get("actual_backend").and_then(JsonValue::as_str) != Some("jit") {
            let err = JitError {
                phase: "dispatch".to_string(),
                code: "dispatch_unavailable".to_string(),
                exit_code: 70,
                message: "backend did not execute via native jit".to_string(),
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), None));
        }

        let Some(ret_row) = sub_rows
            .iter()
            .find(|r| r.get("event").and_then(JsonValue::as_str) == Some("returned"))
        else {
            self.ensure_compiled_and_ready_emitted(&unit_id, comp_row, &cache_status)?;
            let call_id = self.last_call_id + 1;
            self.last_call_id = call_id;
            self.entry_count += 1;
            self.push_entered_event(&unit_id, call_id, &code_sha256, dec_sub_pid, &cache_status);
            let err = JitError {
                phase: "execute".to_string(),
                code: "runtime_trap".to_string(),
                exit_code: 74,
                message: "dec jit omitted returned event".to_string(),
            };
            return Err(self.record_terminal_failure(err, Some(&unit_id), Some(call_id)));
        };

        let entry_symbol = comp_row
            .get("entry")
            .and_then(JsonValue::as_str)
            .unwrap_or("main")
            .to_string();
        let return_value = ret_row.get("value").cloned().unwrap_or_else(|| {
            JsonValue::from_entries(vec![("kind", JsonValue::Str("unit".to_string()))])
        });

        if cached_manifest.is_none() {
            let manifest_doc =
                build_cache_manifest_json(&self.units[&unit_id].prepared, &unit_id, comp_row);
            let mpath = &self.units[&unit_id].manifest_path;
            let tmp_m = mpath.with_extension(format!("tmp-{}", self.process_id));
            if fs::write(&tmp_m, format!("{}\n", manifest_doc.to_pretty_string())).is_ok() {
                let _ = fs::rename(&tmp_m, mpath);
            }
        }

        self.ensure_compiled_and_ready_emitted(&unit_id, comp_row, &cache_status)?;

        let call_id = self.last_call_id + 1;
        self.last_call_id = call_id;
        self.entry_count += 1;
        self.push_entered_event(&unit_id, call_id, &code_sha256, dec_sub_pid, &cache_status);

        self.return_count += 1;
        self.mid_events.push(JsonValue::from_entries(vec![
            ("acceptance_id", JsonValue::Str("JIT".to_string())),
            ("call_id", JsonValue::Int(call_id as i128)),
            (
                "cicode_acceptance_id",
                JsonValue::Str("CICODE_JIT".to_string()),
            ),
            ("cicode_cache", JsonValue::Str(cache_status.clone())),
            ("cicode_call_id", JsonValue::Int(call_id as i128)),
            ("cicode_session_id", JsonValue::Str(self.session_id.clone())),
            ("cicode_unit_id", JsonValue::Str(unit_id.clone())),
            ("event", JsonValue::Str("returned".to_string())),
            ("run_id", JsonValue::Str(self.session_id.clone())),
            ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
            ("seq", JsonValue::Int(0)),
            ("unit_id", JsonValue::Str(unit_id.clone())),
            ("value", return_value.clone()),
        ]));

        Ok(JitInvokeResult {
            session_id: self.session_id.clone(),
            unit_id,
            call_id,
            cache_status,
            code_sha256,
            entry_symbol,
            entry_count: self.entry_count,
            return_count: self.return_count,
            return_value,
            stdout: out.stdout,
        })
    }

    pub fn close(&mut self) -> Result<Option<PathBuf>, JitError> {
        self.closed = true;
        if let Some(ep) = &self.config.evidence_path {
            if !self.evidence_flushed {
                self.flush_evidence_stream(ep)?;
                self.evidence_flushed = true;
            }
            return Ok(Some(ep.clone()));
        }
        Ok(None)
    }

    fn ensure_compiled_and_ready_emitted(
        &mut self,
        unit_id: &str,
        comp_row: &JsonValue,
        cache_status: &str,
    ) -> Result<(), JitError> {
        if self.units[unit_id].emitted_code_sha256.is_some() {
            return Ok(());
        }
        let prep = &self.units[unit_id].prepared;
        let code_sha = comp_row
            .get("code_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let dec_unit_id = comp_row
            .get("unit_id")
            .and_then(JsonValue::as_str)
            .unwrap_or(unit_id)
            .to_string();
        let entry_sym = comp_row
            .get("entry")
            .and_then(JsonValue::as_str)
            .unwrap_or("main")
            .to_string();
        let signature = comp_row.get("signature").cloned().unwrap_or_else(|| {
            JsonValue::from_entries(vec![
                ("parameters", JsonValue::Array(Vec::new())),
                ("result", JsonValue::Str("()".to_string())),
            ])
        });

        let mut combined_sources = vec![JsonValue::from_entries(vec![
            (
                "path",
                JsonValue::Str(prep.ci_path.to_string_lossy().to_string()),
            ),
            ("sha256", JsonValue::Str(prep.raw_source_sha256.clone())),
        ])];
        if let Some(dec_srcs) = comp_row.get("sources").and_then(JsonValue::as_array) {
            combined_sources.extend(dec_srcs.iter().cloned());
        }

        let compiled_ev = JsonValue::from_entries(vec![
            ("acceptance_id", JsonValue::Str("JIT".to_string())),
            (
                "cicode_acceptance_id",
                JsonValue::Str("CICODE_JIT".to_string()),
            ),
            ("cicode_ast_sha256", JsonValue::Str(prep.ast_sha256.clone())),
            ("cicode_cache", JsonValue::Str(cache_status.to_string())),
            ("cicode_dec_sha256", JsonValue::Str(prep.dec_sha256.clone())),
            (
                "cicode_expanded_ci_sha256",
                JsonValue::Str(prep.expanded_ci_sha256.clone()),
            ),
            (
                "cicode_graph_sha256",
                JsonValue::Str(prep.graph_sha256.clone()),
            ),
            ("cicode_scope", JsonValue::Str(prep.scope_name.clone())),
            ("cicode_session_id", JsonValue::Str(self.session_id.clone())),
            (
                "cicode_source_sha256",
                JsonValue::Str(prep.raw_source_sha256.clone()),
            ),
            (
                "cicode_target",
                JsonValue::Str(prep.target.as_str().to_string()),
            ),
            ("cicode_unit_id", JsonValue::Str(unit_id.to_string())),
            ("code_sha256", JsonValue::Str(code_sha.clone())),
            ("dec_unit_id", JsonValue::Str(dec_unit_id)),
            ("entry", JsonValue::Str(entry_sym)),
            ("event", JsonValue::Str("compiled".to_string())),
            ("run_id", JsonValue::Str(self.session_id.clone())),
            ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
            ("seq", JsonValue::Int(0)),
            ("signature", signature),
            ("sources", JsonValue::Array(combined_sources)),
            ("unit_id", JsonValue::Str(unit_id.to_string())),
        ]);

        let ready_ev = JsonValue::from_entries(vec![
            ("acceptance_id", JsonValue::Str("JIT".to_string())),
            (
                "cicode_acceptance_id",
                JsonValue::Str("CICODE_JIT".to_string()),
            ),
            ("cicode_cache", JsonValue::Str(cache_status.to_string())),
            ("cicode_session_id", JsonValue::Str(self.session_id.clone())),
            ("cicode_unit_id", JsonValue::Str(unit_id.to_string())),
            ("code_sha256", JsonValue::Str(code_sha.clone())),
            ("event", JsonValue::Str("ready".to_string())),
            ("process_id", JsonValue::Int(self.process_id as i128)),
            ("run_id", JsonValue::Str(self.session_id.clone())),
            ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
            ("seq", JsonValue::Int(0)),
            ("target_abi", JsonValue::Str(JIT_ABI_V1.to_string())),
            ("unit_id", JsonValue::Str(unit_id.to_string())),
        ]);

        self.mid_events.push(compiled_ev);
        self.mid_events.push(ready_ev);
        if let Some(u) = self.units.get_mut(unit_id) {
            u.emitted_code_sha256 = Some(code_sha);
        }
        Ok(())
    }

    fn push_entered_event(
        &mut self,
        unit_id: &str,
        call_id: u64,
        code_sha256: &str,
        dec_sub_pid: i128,
        cache_status: &str,
    ) {
        let prep = &self.units[unit_id].prepared;
        self.mid_events.push(JsonValue::from_entries(vec![
            ("acceptance_id", JsonValue::Str("JIT".to_string())),
            ("actual_backend", JsonValue::Str("jit".to_string())),
            ("call_id", JsonValue::Int(call_id as i128)),
            (
                "cicode_acceptance_id",
                JsonValue::Str("CICODE_JIT".to_string()),
            ),
            ("cicode_ast_sha256", JsonValue::Str(prep.ast_sha256.clone())),
            ("cicode_cache", JsonValue::Str(cache_status.to_string())),
            ("cicode_call_id", JsonValue::Int(call_id as i128)),
            (
                "cicode_graph_sha256",
                JsonValue::Str(prep.graph_sha256.clone()),
            ),
            ("cicode_session_id", JsonValue::Str(self.session_id.clone())),
            ("cicode_unit_id", JsonValue::Str(unit_id.to_string())),
            ("code_sha256", JsonValue::Str(code_sha256.to_string())),
            ("dec_process_id", JsonValue::Int(dec_sub_pid)),
            ("entry_count", JsonValue::Int(self.entry_count as i128)),
            ("event", JsonValue::Str("entered".to_string())),
            ("process_id", JsonValue::Int(self.process_id as i128)),
            ("run_id", JsonValue::Str(self.session_id.clone())),
            ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
            ("seq", JsonValue::Int(0)),
            ("unit_id", JsonValue::Str(unit_id.to_string())),
        ]));
    }

    fn record_terminal_failure(
        &mut self,
        err: JitError,
        unit_id: Option<&str>,
        call_id: Option<u64>,
    ) -> JitError {
        self.failure_exit = Some(err.exit_code);
        self.mid_events.push(build_failure_event(
            &self.session_id,
            &err,
            unit_id,
            call_id,
        ));
        if let Some(ep) = self.config.evidence_path.clone() {
            if !self.evidence_flushed {
                let flush_res = self.flush_evidence_stream(&ep);
                self.evidence_flushed = true;
                if let Err(flush_err) = flush_res {
                    return flush_err;
                }
            }
        }
        err
    }

    fn flush_evidence_stream(&self, dest: &Path) -> Result<(), JitError> {
        publish_evidence_rows(
            dest,
            &self.session_id,
            self.process_id,
            &self.compiler_sha256,
            &self.runtime_sha256,
            &self.mid_events,
            self.entry_count,
            self.return_count,
            self.failure_exit,
        )
    }
}

impl Drop for JitSession {
    fn drop(&mut self) {
        if let Some(ep) = self.config.evidence_path.clone() {
            if !self.evidence_flushed {
                let _ = self.flush_evidence_stream(&ep);
                self.evidence_flushed = true;
            }
        }
    }
}

/// Validates writability of `evidence_path` (`evidence / evidence_io`, exit 73 on failure) and
/// atomically writes a canonical 3-row `aod.dec.jit.events.v1` failure stream (`start`, `failure`, `end`)
/// for CLI errors occurring before `JitSession::open`.
pub fn emit_pre_session_failure_evidence(
    evidence_path: &Path,
    dec_bin_hint: Option<&Path>,
    phase: &str,
    code: &str,
    exit_code: i32,
    message: &str,
) -> Result<(), JitError> {
    validate_evidence_destination(evidence_path)?;
    let seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let process_id = std::process::id();
    let session_id = format!("cicode-jit-pid{}-s{}", process_id, seq);
    let compiler_sha = resolve_dec_bin(dec_bin_hint)
        .and_then(|p| fs::read(p).ok())
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|| "0".repeat(64));
    let err = JitError {
        phase: phase.to_string(),
        code: code.to_string(),
        exit_code,
        message: message.to_string(),
    };
    write_early_failure_stream(
        evidence_path,
        &session_id,
        process_id,
        &compiler_sha,
        &compiler_sha,
        &err,
    )
}

fn build_failure_event(
    session_id: &str,
    err: &JitError,
    unit_id: Option<&str>,
    call_id: Option<u64>,
) -> JsonValue {
    let mut fields = vec![
        ("acceptance_id", JsonValue::Str("JIT".to_string())),
        (
            "cicode_acceptance_id",
            JsonValue::Str("CICODE_JIT".to_string()),
        ),
        ("cicode_session_id", JsonValue::Str(session_id.to_string())),
        ("code", JsonValue::Str(err.code.clone())),
        ("event", JsonValue::Str("failure".to_string())),
        ("message", JsonValue::Str(err.message.clone())),
        ("phase", JsonValue::Str(err.phase.clone())),
        ("run_id", JsonValue::Str(session_id.to_string())),
        ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
        ("seq", JsonValue::Int(0)),
    ];
    if let Some(uid) = unit_id {
        fields.push(("unit_id", JsonValue::Str(uid.to_string())));
    }
    if let Some(cid) = call_id {
        fields.push(("call_id", JsonValue::Int(cid as i128)));
    }
    JsonValue::from_entries(fields)
}

#[allow(clippy::too_many_arguments)]
fn publish_evidence_rows(
    dest: &Path,
    session_id: &str,
    process_id: u32,
    compiler_sha: &str,
    runtime_sha: &str,
    mid_events: &[JsonValue],
    entry_count: u64,
    return_count: u64,
    failure_exit: Option<i32>,
) -> Result<(), JitError> {
    validate_evidence_destination(dest)?;
    let mut all_rows = Vec::with_capacity(mid_events.len() + 2);
    all_rows.push(JsonValue::from_entries(vec![
        ("acceptance_id", JsonValue::Str("JIT".to_string())),
        (
            "cicode_acceptance_id",
            JsonValue::Str("CICODE_JIT".to_string()),
        ),
        ("cicode_session_id", JsonValue::Str(session_id.to_string())),
        ("compiler_sha256", JsonValue::Str(compiler_sha.to_string())),
        ("event", JsonValue::Str("start".to_string())),
        ("process_id", JsonValue::Int(process_id as i128)),
        ("requested_backend", JsonValue::Str("jit".to_string())),
        ("run_id", JsonValue::Str(session_id.to_string())),
        ("runtime_sha256", JsonValue::Str(runtime_sha.to_string())),
        ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
        ("seq", JsonValue::Int(0)),
        ("target_abi", JsonValue::Str(JIT_ABI_V1.to_string())),
    ]));
    all_rows.extend(mid_events.iter().cloned());

    let (status, exit_val) = match failure_exit {
        Some(code) => ("error", code as i128),
        None => ("ok", 0_i128),
    };
    all_rows.push(JsonValue::from_entries(vec![
        ("acceptance_id", JsonValue::Str("JIT".to_string())),
        (
            "cicode_acceptance_id",
            JsonValue::Str("CICODE_JIT".to_string()),
        ),
        ("cicode_session_id", JsonValue::Str(session_id.to_string())),
        ("entry_count", JsonValue::Int(entry_count as i128)),
        ("event", JsonValue::Str("end".to_string())),
        ("exit", JsonValue::Int(exit_val)),
        ("return_count", JsonValue::Int(return_count as i128)),
        ("run_id", JsonValue::Str(session_id.to_string())),
        ("schema", JsonValue::Str(JIT_EVENTS_SCHEMA.to_string())),
        ("seq", JsonValue::Int(0)),
        ("status", JsonValue::Str(status.to_string())),
    ]));

    let mut encoded = String::new();
    for (idx, mut row) in all_rows.into_iter().enumerate() {
        if let JsonValue::Object(map) = &mut row {
            map.insert("seq".to_string(), JsonValue::Int(idx as i128));
        }
        encoded.push_str(&row.to_canonical_string());
        encoded.push('\n');
    }

    atomic_publish_files(None, &[(dest.to_path_buf(), encoded.into_bytes())]).map_err(|e| {
        JitError {
            phase: "evidence".to_string(),
            code: "evidence_io".to_string(),
            exit_code: 73,
            message: e,
        }
    })
}

fn has_directory_only_raw_suffix(p: &Path) -> bool {
    let raw = p.as_os_str().to_string_lossy();
    raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.ends_with('/')
        || raw.ends_with('\\')
        || raw.ends_with("/.")
        || raw.ends_with("/..")
        || raw.ends_with("\\.")
        || raw.ends_with("\\..")
}

/// Validates that `dest` is a non-empty regular-file path inside an existing writable directory.
pub fn validate_output_destination(dest: &Path, label: &str) -> Result<(), String> {
    if has_directory_only_raw_suffix(dest) || dest.file_name().is_none() {
        return Err(format!(
            "{} path must not be empty and must name a regular file (got {:?})",
            label, dest
        ));
    }
    if dest.exists() && !dest.is_file() {
        return Err(format!(
            "{} path {} is not a regular file",
            label,
            dest.display()
        ));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(format!(
            "{} parent directory does not exist: {}",
            label,
            parent.display()
        ));
    }
    let seq = SESSION_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let probe = parent.join(format!(".cicode-ev-probe-{}-{}", std::process::id(), seq));
    fs::write(&probe, b"").map_err(|e| {
        format!(
            "{} destination {} is not writable: {}",
            label,
            dest.display(),
            e
        )
    })?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

pub fn validate_evidence_destination(ep: &Path) -> Result<(), JitError> {
    validate_output_destination(ep, "evidence").map_err(|message| JitError {
        phase: "evidence".to_string(),
        code: "evidence_io".to_string(),
        exit_code: 73,
        message,
    })
}

/// Resolves a path to its normalized canonicalparent + filename key for separate-path collision checks,
/// catching `./victim.ci` vs `victim.ci`, `..` segments, and symlinked parent directories.
pub fn normalize_path_for_collision(p: &Path) -> Option<PathBuf> {
    if has_directory_only_raw_suffix(p) || p.file_name().is_none() {
        return None;
    }
    if p.exists() {
        if let Ok(canon) = fs::canonicalize(p) {
            return Some(canon);
        }
    }
    let parent = p
        .parent()
        .filter(|par| !par.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let (Ok(canon_parent), Some(fname)) = (fs::canonicalize(parent), p.file_name()) {
        return Some(canon_parent.join(fname));
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(seg) => parts.push(seg.to_os_string()),
            std::path::Component::Prefix(pref) => parts.push(pref.as_os_str().to_os_string()),
        }
    }
    let mut existing_prefix = PathBuf::from("/");
    let mut split_idx = 0;
    for (idx, seg) in parts.iter().enumerate() {
        let next = existing_prefix.join(seg);
        if next.exists() {
            existing_prefix = next;
            split_idx = idx + 1;
        } else {
            break;
        }
    }
    let mut canon_base = fs::canonicalize(&existing_prefix).unwrap_or(existing_prefix);
    for seg in &parts[split_idx..] {
        canon_base.push(seg);
    }
    Some(canon_base)
}

pub fn paths_collide(a: &Path, b: &Path) -> bool {
    match (
        normalize_path_for_collision(a),
        normalize_path_for_collision(b),
    ) {
        (Some(ka), Some(kb)) => ka == kb,
        _ => false,
    }
}

fn write_early_failure_stream(
    ep: &Path,
    session_id: &str,
    process_id: u32,
    compiler_sha: &str,
    runtime_sha: &str,
    err: &JitError,
) -> Result<(), JitError> {
    let fail_ev = build_failure_event(session_id, err, None, None);
    publish_evidence_rows(
        ep,
        session_id,
        process_id,
        compiler_sha,
        runtime_sha,
        &[fail_ev],
        0,
        0,
        Some(err.exit_code),
    )
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn canonical_failure_exit_code(phase: &str, code: &str, raw_exit: Option<i32>) -> i32 {
    match phase {
        "usage" => 64,
        "compile" => 65,
        "admit" => 66,
        "dispatch" => {
            if code == "dispatch_unavailable" {
                70
            } else {
                66
            }
        }
        "materialize" => 70,
        "evidence" => 73,
        "execute" => 74,
        _ => raw_exit.filter(|&c| c > 0).unwrap_or(74),
    }
}

fn compute_cache_unit_id(
    prep: &PreparedUnit,
    compiler_sha256: &str,
    catalog_sha256: &str,
    operands: &BTreeMap<String, String>,
) -> String {
    let lex_obj = JsonValue::Object(
        prep.lexicon_pins
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect(),
    );
    let decl_obj = JsonValue::Object(
        prep.imported_decl_digests
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect(),
    );
    let ops_obj = JsonValue::Object(
        operands
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect(),
    );
    let trans_obj = JsonValue::Object(
        prep.transitive_dec_digests
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect(),
    );

    let key_doc = JsonValue::from_entries(vec![
        ("ast_sha256", JsonValue::Str(prep.ast_sha256.clone())),
        ("catalog_sha256", JsonValue::Str(catalog_sha256.to_string())),
        (
            "compiler_sha256",
            JsonValue::Str(compiler_sha256.to_string()),
        ),
        ("dec_sha256", JsonValue::Str(prep.dec_sha256.clone())),
        (
            "expanded_ci_sha256",
            JsonValue::Str(prep.expanded_ci_sha256.clone()),
        ),
        ("graph_sha256", JsonValue::Str(prep.graph_sha256.clone())),
        ("imported_declarations", decl_obj),
        ("lexicon_pins", lex_obj),
        ("operands", ops_obj),
        (
            "schema",
            JsonValue::Str("cicode.jit.cache_key.v1".to_string()),
        ),
        (
            "source_sha256",
            JsonValue::Str(prep.raw_source_sha256.clone()),
        ),
        ("target", JsonValue::Str(prep.target.as_str().to_string())),
        ("target_abi", JsonValue::Str(JIT_ABI_V1.to_string())),
        ("transitive_dec_sources", trans_obj),
    ]);
    sha256_hex(key_doc.to_canonical_string().as_bytes())
}

fn load_cached_manifest(path: &Path) -> Option<JsonValue> {
    let txt = fs::read_to_string(path).ok()?;
    let doc = parse_json(&txt).ok()?;
    if doc.get("schema").and_then(JsonValue::as_str) != Some("cicode.jit.cache_manifest.v1") {
        return None;
    }
    doc.get("code_sha256").and_then(JsonValue::as_str)?;
    Some(doc)
}

fn build_cache_manifest_json(
    prep: &PreparedUnit,
    unit_id: &str,
    comp_row: &JsonValue,
) -> JsonValue {
    JsonValue::from_entries(vec![
        ("ast_sha256", JsonValue::Str(prep.ast_sha256.clone())),
        (
            "code_sha256",
            comp_row
                .get("code_sha256")
                .cloned()
                .unwrap_or(JsonValue::Null),
        ),
        ("dec_sha256", JsonValue::Str(prep.dec_sha256.clone())),
        (
            "entry",
            comp_row.get("entry").cloned().unwrap_or(JsonValue::Null),
        ),
        ("graph_sha256", JsonValue::Str(prep.graph_sha256.clone())),
        (
            "schema",
            JsonValue::Str("cicode.jit.cache_manifest.v1".to_string()),
        ),
        (
            "signature",
            comp_row
                .get("signature")
                .cloned()
                .unwrap_or(JsonValue::Null),
        ),
        (
            "source_sha256",
            JsonValue::Str(prep.raw_source_sha256.clone()),
        ),
        ("unit_id", JsonValue::Str(unit_id.to_string())),
    ])
}

fn parse_jsonl_rows(text: &str) -> Result<Vec<JsonValue>, String> {
    let mut rows = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = parse_json(trimmed).map_err(|e| format!("line {}: {}", idx + 1, e))?;
        rows.push(val);
    }
    if rows.is_empty() {
        return Err("empty JSONL witness".to_string());
    }
    Ok(rows)
}
