use cicode_core::dag::StepMode;

use crate::ast::{
    ActionClause, BinaryOp, BindingDecl, ChainJoin, Expr, GivenDecl, NounBody, Program, ScopeDecl,
    StepDecl, Stmt,
};

/// Canonical idempotent `.ci` formatter (`format_program(parse(format_program(p))) == format_program(p)`).
pub fn format_program(program: &Program) -> String {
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
            ud.semantic_id, ud.from_path, ud.expected_sha256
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
            decl.owner.repository, decl.owner.commit, decl.owner.tree
        ));
        out.push_str(&format!(
            "    source driver \"{}\" unit \"{}\" blob \"{}\" sha256 \"{}\"\n",
            decl.source.driver, decl.source.unit, decl.source.blob, decl.source.sha256
        ));
        let prems: Vec<String> = decl.premises.iter().map(|p| format!("\"{}\"", p)).collect();
        out.push_str(&format!("    premises [{}]\n\n", prems.join(", ")));
        let mut sc_buf = String::new();
        format_scope(&decl.scope, &mut sc_buf);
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
        format_scope(sc, &mut out);
    }
    out
}

fn format_scope(sc: &ScopeDecl, out: &mut String) {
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
        format_step(st, out);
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

fn format_step(st: &StepDecl, out: &mut String) {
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
    format_stmts(&st.body, 8, out);
}

fn format_stmts(stmts: &[Stmt], indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for st in stmts {
        match st {
            Stmt::Quarantine { zone, body, .. } => {
                out.push_str(&format!("{}quarantine {}:\n", pad, zone));
                format_stmts(body, indent + 4, out);
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (cond, body, _) in branches {
                    out.push_str(&format!("{}when {}:\n", pad, cond.to_canonical_string()));
                    format_stmts(body, indent + 4, out);
                }
                if let Some(ob) = otherwise {
                    out.push_str(&format!("{}otherwise:\n", pad));
                    format_stmts(ob, indent + 4, out);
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
                out.push_str(&iter.to_canonical_string());
                if let Some(mb) = max_bound {
                    out.push_str(&format!(" at most {}", mb));
                }
                out.push_str(":\n");
                format_stmts(body, indent + 4, out);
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
                format_stmts(body, indent + 4, out);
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
                    format_action_clause(cl, &pad, out);
                }
            }
        }
    }
}

fn format_clause_slot_expr(expr: &Expr, allow_logic_and_in: bool) -> String {
    let rendered = expr.to_canonical_string();
    if !allow_logic_and_in
        && matches!(
            expr,
            Expr::Binary {
                op: BinaryOp::And | BinaryOp::Or | BinaryOp::In,
                ..
            }
        )
    {
        format!("({})", rendered)
    } else {
        rendered
    }
}

fn format_action_clause(cl: &ActionClause, pad: &str, out: &mut String) {
    let allow_dobj_logic = matches!(cl.verb.as_str(), "verify" | "require" | "falsify");
    out.push_str(pad);
    out.push_str(&cl.verb);
    if let Some(dobj) = &cl.direct_object {
        out.push(' ');
        out.push_str(&format_clause_slot_expr(dobj, allow_dobj_logic));
    }
    for (prep, arg) in &cl.prepositions {
        out.push(' ');
        out.push_str(prep);
        out.push(' ');
        out.push_str(&format_clause_slot_expr(arg, false));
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
}
