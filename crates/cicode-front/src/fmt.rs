use cicode_core::dag::StepMode;
use cicode_core::lexicon::{ActiveLexicon, BannedKind, LexiconRegistry};

use crate::ast::{
    ActionClause, BinaryOp, BindingDecl, ChainJoin, Expr, GivenDecl, NounBody, Program, ScopeDecl,
    StepDecl, Stmt, UnaryOp, escape_ci_str,
};

/// Canonical idempotent `.ci` formatter (`format_program(parse(format_program(p))) == format_program(p)`).
pub fn format_program(program: &Program) -> String {
    let registry = LexiconRegistry::with_builtins().expect("builtin lexicons must load");
    format_program_with_registry(program, &registry)
}

/// Canonical idempotent `.ci` formatter parameterized on a `LexiconRegistry` (supporting custom `--lexicon-dir` packs).
pub fn format_program_with_registry(program: &Program, registry: &LexiconRegistry) -> String {
    let valid_requested: Vec<String> = program
        .use_lexicons
        .iter()
        .map(|(name, _)| name)
        .filter(|name| registry.get(name).is_some())
        .cloned()
        .collect();
    let mut active = registry
        .build_active(&valid_requested)
        .unwrap_or_else(|_| registry.build_active(&[]).expect("core lexicon must exist"));
    for nd in &program.noun_defs {
        active.add_user_noun(nd.name.clone());
    }

    let mut out = String::new();
    for (lex, _) in &program.use_lexicons {
        out.push_str(&format!("use lexicon {}\n", lex));
    }
    for (sc, _) in &program.use_scopes {
        out.push_str(&format!("use scope {}\n", sc));
    }
    for ud in &program.use_declarations {
        out.push_str(&format!(
            "use declaration {} from \"{}\" sha256 \"{}\"\n",
            ud.semantic_id,
            escape_ci_str(&ud.from_path),
            escape_ci_str(&ud.expected_sha256)
        ));
    }
    for fd in &program.foundations {
        out.push_str("foundation Null ≡ ∞\n");
        let _ = fd;
    }
    if !program.use_lexicons.is_empty()
        || !program.use_scopes.is_empty()
        || !program.use_declarations.is_empty()
        || !program.foundations.is_empty()
    {
        out.push('\n');
    }
    for nd in &program.noun_defs {
        match &nd.body {
            NounBody::Alias(ex) => {
                out.push_str(&format!(
                    "define noun {} = {}\n\n",
                    nd.name,
                    ex.to_canonical_string()
                ));
            }
            NounBody::Fields(fields) => {
                out.push_str(&format!("define noun {}:\n", nd.name));
                for (fname, fty) in fields {
                    out.push_str(&format!("    {}: {}\n", fname, fty));
                }
                out.push('\n');
            }
        }
    }
    for (idx, decl) in program.declarations.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "declaration {} version {}:\n",
            decl.semantic_id, decl.version
        ));
        out.push_str(&format!(
            "    owner repository \"{}\" commit \"{}\" tree \"{}\"\n",
            escape_ci_str(&decl.owner.repository),
            escape_ci_str(&decl.owner.commit),
            escape_ci_str(&decl.owner.tree)
        ));
        out.push_str(&format!(
            "    source driver \"{}\" unit \"{}\" blob \"{}\" sha256 \"{}\"\n",
            escape_ci_str(&decl.source.driver),
            escape_ci_str(&decl.source.unit),
            escape_ci_str(&decl.source.blob),
            escape_ci_str(&decl.source.sha256)
        ));
        let prems: Vec<String> = decl
            .premises
            .iter()
            .map(|p| format!("\"{}\"", escape_ci_str(p)))
            .collect();
        out.push_str(&format!("    premises [{}]\n\n", prems.join(", ")));
        let mut sc_buf = String::new();
        format_scope(&decl.scope, &active, &mut sc_buf);
        for line in sc_buf.lines() {
            if line.is_empty() {
                out.push('\n');
            } else {
                out.push_str("    ");
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    for (idx, sc) in program.scopes.iter().enumerate() {
        if idx > 0 || !program.declarations.is_empty() {
            out.push('\n');
        }
        format_scope(sc, &active, &mut out);
    }
    out
}

/// Returns the leftmost identifier token that `expr.to_canonical_string()` emits when not wrapped in outer `(...)`.
pub(crate) fn expr_leftmost_ident(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Null => Some("null"),
        Expr::FoundationNull => Some("Null"),
        Expr::Bool(true) => Some("true"),
        Expr::Bool(false) => Some("false"),
        Expr::Ident(name) => Some(name.as_str()),
        Expr::Call { callee, .. } => Some(callee.as_str()),
        Expr::Unary {
            op: UnaryOp::Not, ..
        } => Some("not"),
        Expr::Field { base, .. } => match base.as_ref() {
            Expr::Binary { .. } | Expr::Unary { .. } | Expr::Int(_) | Expr::Vertex0000 => None,
            other => expr_leftmost_ident(other),
        },
        Expr::Binary { left, .. } => match left.as_ref() {
            Expr::Binary { .. } => None,
            other => expr_leftmost_ident(other),
        },
        Expr::Hinge0H
        | Expr::Dwell0D
        | Expr::Vertex0000
        | Expr::Anchor00_8
        | Expr::ScopeB0
        | Expr::Int(_)
        | Expr::Str(_)
        | Expr::Tuple(_)
        | Expr::List(_)
        | Expr::Set(_)
        | Expr::Window { .. }
        | Expr::Unary {
            op: UnaryOp::Neg, ..
        } => None,
    }
}

fn is_dobj_stop_or_modifier_ident(word: &str, active: &ActiveLexicon) -> bool {
    word == "yielding"
        || word == "otherwise"
        || word == "and"
        || word == "then"
        || active.prepositions.contains_key(word)
        || active.adverbs.contains_key(word)
        || matches!(
            active.banned.get(word).map(|b| b.kind),
            Some(BannedKind::WeaselAdv)
        )
}

fn format_scope(sc: &ScopeDecl, active: &ActiveLexicon, out: &mut String) {
    if sc.frozen {
        out.push_str(&format!("scope {} frozen:\n", sc.name));
    } else {
        out.push_str(&format!("scope {}:\n", sc.name));
    }
    for g in &sc.givens {
        format_given(g, out);
    }
    for st in &sc.steps {
        out.push('\n');
        format_step(st, active, out);
    }
    for g in &sc.midstream_givens {
        out.push('\n');
        format_given(g, out);
    }
    if !sc.emits.is_empty() {
        out.push('\n');
        let joined: Vec<String> = sc
            .emits
            .iter()
            .map(|(e, _)| e.to_canonical_string())
            .collect();
        out.push_str(&format!("    emit {}\n", joined.join(", ")));
    }
    if !sc.falsifiers.is_empty() {
        out.push('\n');
        out.push_str("    falsify when:\n");
        for (ex, _) in &sc.falsifiers {
            out.push_str(&format!("        {}\n", ex.to_canonical_string()));
        }
    }
}

fn format_given(g: &GivenDecl, out: &mut String) {
    out.push_str("    given ");
    for adj in &g.adjectives {
        out.push_str(adj);
        out.push(' ');
    }
    out.push_str(&g.noun_type);
    out.push(' ');
    out.push_str(&g.name);
    if let Some(dom) = &g.domain_expr {
        out.push_str(" in ");
        out.push_str(&dom.to_canonical_string());
    }
    if let Some(def) = &g.default_expr {
        out.push_str(" = ");
        out.push_str(&def.to_canonical_string());
    }
    out.push('\n');
}

fn format_step(st: &StepDecl, active: &ActiveLexicon, out: &mut String) {
    out.push_str(&format!("    step {}", st.name));
    match st.mode {
        StepMode::Normal => {}
        StepMode::Passive => out.push_str(" passively"),
        StepMode::Quarantined => out.push_str(" quarantined"),
    }
    if !st.after.is_empty() {
        out.push_str(" after ");
        out.push_str(&st.after.join(", "));
    }
    out.push_str(":\n");
    format_stmts(&st.body, 8, active, out);
}

fn format_stmts(stmts: &[Stmt], indent: usize, active: &ActiveLexicon, out: &mut String) {
    let pad = " ".repeat(indent);
    for st in stmts {
        match st {
            Stmt::Quarantine { zone, body, .. } => {
                out.push_str(&format!("{}quarantine {}:\n", pad, zone));
                format_stmts(body, indent + 4, active, out);
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (cond, body, _) in branches {
                    out.push_str(&format!("{}when {}:\n", pad, cond.to_canonical_string()));
                    format_stmts(body, indent + 4, active, out);
                }
                if let Some(ob) = otherwise {
                    out.push_str(&format!("{}otherwise:\n", pad));
                    format_stmts(ob, indent + 4, active, out);
                }
            }
            Stmt::ForEach {
                noun_type,
                var,
                bounded,
                iter,
                max_bound,
                body,
                otherwise_hold,
                ..
            } => {
                out.push_str(&format!("{}for each ", pad));
                if let Some(nt) = noun_type {
                    out.push_str(nt);
                    out.push(' ');
                }
                out.push_str(var);
                out.push_str(if *bounded { " over bounded " } else { " over " });
                let iter_s = iter.to_canonical_string();
                if !*bounded
                    && (expr_leftmost_ident(iter) == Some("bounded")
                        || (noun_type.is_none() && expr_leftmost_ident(iter) == Some("over")))
                {
                    out.push_str(&format!("({})", iter_s));
                } else {
                    out.push_str(&iter_s);
                }
                if let Some(mb) = max_bound {
                    out.push_str(&format!(" at most {}", mb));
                }
                out.push_str(":\n");
                format_stmts(body, indent + 4, active, out);
                if let Some((code, carrying)) = otherwise_hold {
                    out.push_str(&format!("{}otherwise hold with {}", pad, code));
                    if let Some(c) = carrying {
                        out.push_str(&format!(" carrying {}", c.to_canonical_string()));
                    }
                    out.push('\n');
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                out.push_str(&format!("{}while {}:\n", pad, cond.to_canonical_string()));
                format_stmts(body, indent + 4, active, out);
            }
            Stmt::Hold { code, carrying, .. } => {
                out.push_str(&format!("{}hold with {}", pad, code));
                if let Some(c) = carrying {
                    out.push_str(&format!(" carrying {}", c.to_canonical_string()));
                }
                out.push('\n');
            }
            Stmt::ActionChain { clauses, .. } => {
                for (join, cl) in clauses {
                    match join {
                        ChainJoin::First => {}
                        ChainJoin::And => out.push_str(&format!("{}and\n", pad)),
                        ChainJoin::Then => out.push_str(&format!("{}then\n", pad)),
                    }
                    format_action_clause(cl, &pad, active, out);
                }
            }
        }
    }
}

fn is_top_level_logic_or_in(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Binary {
            op: BinaryOp::And | BinaryOp::Or | BinaryOp::In,
            ..
        }
    )
}

fn format_clause_slot_expr(expr: &Expr, allow_logic_and_in: bool) -> String {
    let rendered = expr.to_canonical_string();
    if !allow_logic_and_in && is_top_level_logic_or_in(expr) {
        format!("({})", rendered)
    } else {
        rendered
    }
}

fn format_direct_object_expr(
    expr: &Expr,
    allow_dobj_logic: bool,
    active: &ActiveLexicon,
) -> String {
    let rendered = expr.to_canonical_string();
    let needs_logic_wrap = !allow_dobj_logic && is_top_level_logic_or_in(expr);
    let needs_head_wrap = !needs_logic_wrap
        && expr_leftmost_ident(expr).is_some_and(|w| is_dobj_stop_or_modifier_ident(w, active));
    if needs_logic_wrap || needs_head_wrap {
        format!("({})", rendered)
    } else {
        rendered
    }
}

fn format_prep_arg_expr(prep: &str, expr: &Expr) -> String {
    let rendered = expr.to_canonical_string();
    let needs_logic_wrap = is_top_level_logic_or_in(expr);
    let needs_over_bounded_wrap =
        !needs_logic_wrap && prep == "over" && expr_leftmost_ident(expr) == Some("bounded");
    if needs_logic_wrap || needs_over_bounded_wrap {
        format!("({})", rendered)
    } else {
        rendered
    }
}

fn format_action_clause(cl: &ActionClause, pad: &str, active: &ActiveLexicon, out: &mut String) {
    let allow_dobj_logic = matches!(cl.verb.as_str(), "verify" | "require" | "falsify");
    out.push_str(pad);
    out.push_str(&cl.verb);
    if let Some(dobj) = &cl.direct_object {
        out.push(' ');
        out.push_str(&format_direct_object_expr(dobj, allow_dobj_logic, active));
    }
    for (idx, (prep, arg)) in cl.prepositions.iter().enumerate() {
        if idx == 0 && prep == "in" && allow_dobj_logic && cl.direct_object.is_some() {
            out.push('\n');
            out.push_str(pad);
        } else {
            out.push(' ');
        }
        out.push_str(prep);
        out.push(' ');
        out.push_str(&format_prep_arg_expr(prep, arg));
    }
    for adv in &cl.adverbs {
        out.push(' ');
        out.push_str(adv);
    }
    out.push('\n');
    if let Some((code, carrying)) = &cl.otherwise_hold {
        out.push_str(&format!("{}otherwise hold with {}", pad, code));
        if let Some(c) = carrying {
            out.push_str(&format!(" carrying {}", format_clause_slot_expr(c, false)));
        }
        out.push('\n');
    }
    if !cl.yields.is_empty() {
        let bindings: Vec<String> = cl.yields.iter().map(format_binding).collect();
        out.push_str(&format!("{}yielding {}\n", pad, bindings.join(", ")));
    }
}

fn format_binding(b: &BindingDecl) -> String {
    let mut s = String::new();
    for adj in &b.adjectives {
        s.push_str(adj);
        s.push(' ');
    }
    s.push_str(&b.noun_type);
    s.push(' ');
    s.push_str(&b.name);
    s
}

#[cfg(test)]
mod tests {
    use cicode_core::lexicon::LexiconRegistry;

    use crate::ast::scope_semantic_sha256;
    use crate::checker::check_source;
    use crate::fmt::format_program;

    #[test]
    fn precedence_distinct_hashes_and_idempotent_clause_logic_roundtrip() {
        let reg = LexiconRegistry::with_builtins().unwrap();

        let src_neg_group = concat!(
            "use lexicon core\n",
            "scope s frozen:\n",
            "    given immutable count k = 1\n",
            "    step s1:\n",
            "        verify k == 1 strictly\n",
            "        otherwise hold with HOLD_BAD_K\n",
            "        then\n",
            "        derive from -(3 + 4)\n",
            "        yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        k != 1\n"
        );
        let src_neg_lit = src_neg_group.replace("-(3 + 4)", "(-3) + 4");
        let c1 = check_source("a.ci", src_neg_group, &reg, true);
        let c2 = check_source("b.ci", &src_neg_lit, &reg, true);
        assert!(c1.rubric.is_converged(), "{:?}", c1.diagnostics);
        assert!(c2.rubric.is_converged(), "{:?}", c2.diagnostics);
        assert_ne!(
            scope_semantic_sha256(&c1.program.scopes[0]),
            scope_semantic_sha256(&c2.program.scopes[0])
        );
        assert_ne!(c1.dags[0].graph_sha256, c2.dags[0].graph_sha256);

        let complex_src = concat!(
            "use lexicon core\n",
            "define noun box_pair:\n",
            "    f: count\n\n",
            "scope roundtrip frozen:\n",
            "    given immutable count k = 1\n",
            "    given immutable box_pair a\n",
            "    given immutable box_pair b\n",
            "    step s1:\n",
            "        derive from (k == 1 and k == 1)\n",
            "        yielding immutable verdict v1\n",
            "        then\n",
            "        derive from (k == 1 or k == 2)\n",
            "        yielding immutable verdict v2\n",
            "        then\n",
            "        compute from -(3 + 4) - (5 - 2)\n",
            "        yielding immutable count v3\n",
            "        then\n",
            "        compute from (a + b).f + (-a).f\n",
            "        yielding immutable count v4\n",
            "        then\n",
            "        verify not (k == 1 and k == 2) strictly\n",
            "        otherwise hold with HOLD_LOGIC carrying (k == 1 and k == 1)\n",
            "    emit v1, v2, v3, v4\n",
            "    falsify when:\n",
            "        not (k == 1)\n"
        );
        let r1 = check_source("rt.ci", complex_src, &reg, true);
        assert!(r1.rubric.is_converged(), "{:?}", r1.diagnostics);
        let fmt1 = format_program(&r1.program);
        let r2 = check_source("rt_fmt.ci", &fmt1, &reg, true);
        assert!(
            r2.rubric.is_converged(),
            "formatted failed check: {:?}\n{}",
            r2.diagnostics,
            fmt1
        );
        let fmt2 = format_program(&r2.program);
        assert_eq!(fmt1, fmt2);
        assert_eq!(
            scope_semantic_sha256(&r1.program.scopes[0]),
            scope_semantic_sha256(&r2.program.scopes[0])
        );
        assert_eq!(r1.dags[0].graph_sha256, r2.dags[0].graph_sha256);
    }

    #[test]
    fn w4_one_tuple_field_bases_over_bounded_and_declaration_escapes() {
        let reg = LexiconRegistry::with_builtins().unwrap();

        // [P0-1] 1-tuple `(k == 1,) == (k == 1)` vs scalar `(k == 1) == (k == 1)` distinct digests
        let mk_decl = |expr_s: &str| {
            format!(
                concat!(
                    "use lexicon core\n",
                    "declaration test.tuple.hash version 1:\n",
                    "    owner repository \"rpoyau/test\" commit \"0123456789abcdef0123456789abcdef01234567\" tree \"0123456789abcdef0123456789abcdef01234567\"\n",
                    "    source driver \"main.typ\" unit \"sec.typ\" blob \"0123456789abcdef0123456789abcdef01234567\" sha256 \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n",
                    "    premises [\"eq:1\"]\n\n",
                    "    scope s frozen:\n",
                    "        given open immutable count k\n",
                    "        step s1:\n",
                    "            verify k == 1 strictly\n",
                    "            otherwise hold with HOLD_K\n",
                    "            then\n",
                    "            derive from {}\n",
                    "            yielding immutable verdict out\n",
                    "        emit out\n",
                    "        falsify when:\n",
                    "            k != 1\n"
                ),
                expr_s
            )
        };
        let d_tup = check_source("d_tup.ci", &mk_decl("(k == 1,) == (k == 1)"), &reg, false);
        let d_sca = check_source("d_sca.ci", &mk_decl("(k == 1) == (k == 1)"), &reg, false);
        assert!(d_tup.diagnostics.is_empty(), "{:?}", d_tup.diagnostics);
        assert!(d_sca.diagnostics.is_empty(), "{:?}", d_sca.diagnostics);
        assert_ne!(
            scope_semantic_sha256(&d_tup.program.declarations[0].scope),
            scope_semantic_sha256(&d_sca.program.declarations[0].scope)
        );
        assert_ne!(
            d_tup.exported_declarations["test.tuple.hash"]
                .get("declaration_sha256")
                .and_then(|v| v.as_str()),
            d_sca.exported_declarations["test.tuple.hash"]
                .get("declaration_sha256")
                .and_then(|v| v.as_str())
        );

        let mk_sc = |expr_s: &str| {
            format!(
                concat!(
                    "use lexicon core\n",
                    "scope s frozen:\n",
                    "    given immutable count k = 1\n",
                    "    step s1:\n",
                    "        verify k == 1 strictly\n",
                    "        otherwise hold with HOLD_K\n",
                    "        then\n",
                    "        derive from {}\n",
                    "        yielding immutable value out\n",
                    "    emit out, (1,)\n",
                    "    falsify when:\n",
                    "        k != 1\n"
                ),
                expr_s
            )
        };
        let s_tup = check_source("s_tup.ci", &mk_sc("(k == 1,) == (k == 1)"), &reg, true);
        let s_sca = check_source("s_sca.ci", &mk_sc("(k == 1) == (k == 1)"), &reg, true);
        assert!(s_tup.rubric.is_converged(), "{:?}", s_tup.diagnostics);
        assert!(s_sca.rubric.is_converged(), "{:?}", s_sca.diagnostics);
        assert_ne!(
            scope_semantic_sha256(&s_tup.program.scopes[0]),
            scope_semantic_sha256(&s_sca.program.scopes[0])
        );
        assert_ne!(s_tup.dags[0].graph_sha256, s_sca.dags[0].graph_sha256);

        // [P1-3] `(5).f`, `(0000).f`, `over (bounded)`, `(1,)`, and escaped declaration strings roundtrip idempotently
        let edge_src = concat!(
            "use lexicon core\n",
            "use declaration ext.decl from \"dir\\\\sub\\\"q\\\".ci\" sha256 \"0011\"\n\n",
            "declaration my.decl version 1:\n",
            "    owner repository \"org/\\\"repo\\\"\" commit \"c\\\\1\" tree \"t1\"\n",
            "    source driver \"d\\\"1\" unit \"u\\\\1\" blob \"b1\" sha256 \"s1\"\n",
            "    premises [\"eq:\\\"1\\\"\", \"eq:\\\\2\"]\n\n",
            "    scope ds frozen:\n",
            "        given open immutable count bounded\n",
            "        step st:\n",
            "            verify bounded == 1 strictly\n",
            "            otherwise hold with HOLD_B\n",
            "            then\n",
            "            derive (1,) from (5).f + (0000).f over (bounded)\n",
            "            yielding immutable value v\n",
            "        emit (1,), v\n",
            "        falsify when:\n",
            "            bounded != 1\n"
        );
        let (p1, diags1) = crate::parser::parse_source("edge.ci", edge_src, &reg);
        assert!(diags1.is_empty(), "initial parse failed: {:?}", diags1);
        let fmt1 = format_program(&p1);
        assert!(fmt1.contains("(1,)"), "missing 1-tuple comma:\n{}", fmt1);
        assert!(fmt1.contains("(5).f"), "missing (5).f:\n{}", fmt1);
        assert!(fmt1.contains("(0000).f"), "missing (0000).f:\n{}", fmt1);
        assert!(
            fmt1.contains("over (bounded)"),
            "missing over (bounded):\n{}",
            fmt1
        );
        let (p2, diags2) = crate::parser::parse_source("edge_fmt.ci", &fmt1, &reg);
        assert!(
            diags2.is_empty(),
            "re-parse failed: {:?}\nformatted:\n{}",
            diags2,
            fmt1
        );
        let fmt2 = format_program(&p2);
        assert_eq!(fmt1, fmt2);
    }

    #[test]
    fn w5_exhaustive_leftmost_disambiguation_and_ast_roundtrip_matrix() {
        use crate::fmt::format_program_with_registry;
        use crate::parser::parse_source;
        use cicode_core::lexicon::Lexicon;

        let mut reg = LexiconRegistry::with_builtins().unwrap();
        let custom_lex = Lexicon::parse(concat!(
            "lexicon w5_custom version 1\n",
            "preposition across role=span\n",
            "preposition during role=interval\n",
            "preposition onto role=surface\n",
            "preposition between role=endpoints\n",
            "preposition through role=conduit\n",
            "preposition per role=rate\n",
            "adverb deterministically compat=pure,gate\n",
            "weasel_adv roughly hint=use_strictly\n",
            "verb span_check effect=pure opt=from,over,with,across,during,onto,between,through,per\n",
        ))
        .unwrap();
        reg.register(custom_lex);

        let exprs = [
            "bounded",
            "bounded(x)",
            "bounded.f",
            "bounded.f.g",
            "bounded + 2",
            "bounded == 1",
            "(bounded + 1) + 2",
            "from",
            "from(x)",
            "from.f",
            "from + 2",
            "from == 1",
            "over",
            "over(x)",
            "over.f",
            "over + 2",
            "at",
            "at(x)",
            "at + 2",
            "with(x)",
            "in(x)",
            "by(x)",
            "into(x)",
            "onto(x)",
            "across(x)",
            "during(x)",
            "between(x, k)",
            "through(x)",
            "per(x)",
            "strictly",
            "strictly(x)",
            "passively(x)",
            "deterministically(x)",
            "carefully(x)",
            "roughly(x)",
            "yielding",
            "yielding(x)",
            "yielding == 1",
            "otherwise",
            "otherwise(x)",
            "otherwise + 1",
            "and(x)",
            "then(x)",
            "not (x == 1)",
            "not (x == 1 and k == 1)",
            "x == 1 and k == 1",
            "x == 1 or k == 2",
            "k in [1, 2]",
            "(1,)",
            "((1,),)",
            "(5).f",
            "(-5).f",
            "(0000).f",
            "(k + 1).f",
            "-(k + 1)",
            "(0, 10]",
        ];

        let mut total_programs_verified = 0usize;
        for (idx, expr_s) in exprs.iter().enumerate() {
            // Build a multi-slot program exercising `expr_s` across:
            // 1. `derive (<expr>) strictly` (`direct_object`, `allow_dobj_logic = false`)
            // 2. `verify (<expr>) strictly` (`direct_object`, `allow_dobj_logic = true`)
            // 3. `verify (<expr>)\n in xs strictly` (`direct_object` + `"in"` preposition!)
            // 4. `span_check from (<expr>) over (<expr>) across (<expr>) with (<expr>)`
            // 5. `for each it over (<expr>):` (`bounded = false`)
            // 6. `for each it2 over bounded (<expr>) at most 4:` (`bounded = true`)
            // 7. `when (<expr>) == (<expr>):`
            // 8. `given` default, `otherwise hold ... carrying (<expr>)`, `emit`, and `falsify when`
            let src = format!(
                concat!(
                    "use lexicon core\n",
                    "use lexicon w5_custom\n\n",
                    "scope w5_rt_{idx} frozen:\n",
                    "    given open immutable value x\n",
                    "    given open immutable value bounded\n",
                    "    given open immutable value from\n",
                    "    given open immutable value over\n",
                    "    given open immutable value strictly\n",
                    "    given open immutable value yielding\n",
                    "    given open immutable value otherwise\n",
                    "    given immutable count k = 1\n",
                    "    given immutable sequence xs = [1, 2]\n",
                    "    given immutable value g_def = ({e})\n",
                    "    step s1:\n",
                    "        verify ({e}) strictly\n",
                    "        otherwise hold with HOLD_V1 carrying ({e})\n",
                    "        then\n",
                    "        verify ({e})\n",
                    "        in xs strictly\n",
                    "        otherwise hold with HOLD_V2\n",
                    "        then\n",
                    "        derive ({e})\n",
                    "        yielding immutable value d1\n",
                    "        then\n",
                    "        span_check ({e}) from ({e}) over ({e}) across ({e}) with ({e}) deterministically\n",
                    "        yielding immutable value d2\n",
                    "        then\n",
                    "        for each it over ({e}):\n",
                    "            derive from it\n",
                    "            yielding immutable value inner1\n",
                    "        then\n",
                    "        for each it2 over bounded ({e}) at most 4:\n",
                    "            derive from it2\n",
                    "            yielding immutable value inner2\n",
                    "        otherwise hold with HOLD_FE carrying ({e})\n",
                    "        then\n",
                    "        when ({e}) == ({e}):\n",
                    "            derive from ({e})\n",
                    "            yielding immutable value wv\n",
                    "        otherwise:\n",
                    "            hold with HOLD_W carrying ({e})\n",
                    "    emit d1, d2, ({e})\n",
                    "    falsify when:\n",
                    "        ({e}) != ({e})\n"
                ),
                idx = idx,
                e = expr_s
            );

            let (p1, diags1) = parse_source("w5_in.ci", &src, &reg);
            assert!(
                diags1.is_empty(),
                "initial parse failed for expr `{}`: {:?}\nsrc:\n{}",
                expr_s,
                diags1,
                src
            );
            let fmt1 = format_program_with_registry(&p1, &reg);
            let (p2, diags2) = parse_source("w5_fmt1.ci", &fmt1, &reg);
            assert!(
                diags2.is_empty(),
                "formatted re-parse failed for expr `{}`: {:?}\nfmt1:\n{}",
                expr_s,
                diags2,
                fmt1
            );
            let fmt2 = format_program_with_registry(&p2, &reg);
            assert_eq!(
                fmt1, fmt2,
                "formatter non-idempotent for expr `{}`:\n--- fmt1 ---\n{}\n--- fmt2 ---\n{}",
                expr_s, fmt1, fmt2
            );
            assert_eq!(
                scope_semantic_sha256(&p1.scopes[0]),
                scope_semantic_sha256(&p2.scopes[0]),
                "scope_semantic_sha256 mutated after format for expr `{}`:\nfmt1:\n{}",
                expr_s,
                fmt1
            );
            let c1 = check_source("w5_in.ci", &src, &reg, true);
            let c2 = check_source("w5_fmt1.ci", &fmt1, &reg, true);
            assert_eq!(
                c1.dags[0].graph_sha256, c2.dags[0].graph_sha256,
                "graph_sha256 mutated after format for expr `{}`:\nfmt1:\n{}",
                expr_s, fmt1
            );
            total_programs_verified += 1;
        }
        assert!(total_programs_verified >= 50);
    }
}
