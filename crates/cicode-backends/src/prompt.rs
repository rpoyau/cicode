use cicode_core::dag::{CiDag, StepMode};

/// Compiles a converged `CiDag` into a strict, zero-ambiguity structured CI directive
/// replacing wishy-washy prompt engineering.
pub fn emit_prompt(dag: &CiDag) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# COMPILED CI EXECUTION DIRECTIVE: `{}`\n\n",
        dag.scope
    ));
    out.push_str(&format!(
        "- **Schema:** `cicode.dag.v1`\n- **Graph SHA-256:** `{}`\n- **Convergence Rubric:** `[{}]` (`0xFF` CONVERGED)\n- **Frozen Scope:** `{}`\n\n",
        dag.graph_sha256,
        dag.rubric.to_bitstring(),
        dag.frozen
    ));

    out.push_str("## 1. Pinned Lexicons & Hard Constraints\n");
    for (name, sha) in &dag.lexicon_pins {
        out.push_str(&format!(
            "- Lexicon `{}` pinned at `{}`\n",
            name,
            &sha[..16]
        ));
    }
    out.push_str("- **Zero Undeclared State:** Only reference inputs declared in Section 2 or outputs explicitly yielded by upstream steps.\n");
    out.push_str("- **Passive Isolation:** Steps marked `[PASSIVE]` MUST NOT mutate state, files, or external systems.\n");
    out.push_str("- **Quarantine Gate:** Outputs produced inside `[QUARANTINED]` steps MUST NOT enter transitions or final outputs without passing an explicit `[GATE]` step.\n");
    out.push_str("- **Fail-Closed Halting:** On any unmet verification condition, stop immediately and emit the exact `HOLD_*` code.\n\n");

    out.push_str("## 2. Fixed Upfront Premises (`GIVEN`)\n");
    for p in &dag.premises {
        let adjs = if p.adjectives.is_empty() {
            String::new()
        } else {
            format!("{} ", p.adjectives.join(" "))
        };
        out.push_str(&format!("- `{}`: {}{}", p.name, adjs, p.noun_type));
        if let Some(d) = &p.domain_expr {
            out.push_str(&format!(" (in `{}`)", d));
        }
        if let Some(v) = &p.default_expr {
            out.push_str(&format!(" = `{}`", v));
        }
        out.push('\n');
    }
    out.push('\n');

    out.push_str("## 3. Canonical Topological Execution DAG\n");
    for (idx, n) in dag.nodes.iter().enumerate() {
        let badge = match n.mode {
            StepMode::Normal => "DETERMINISTIC",
            StepMode::Passive => "PASSIVE — ZERO MUTATION",
            StepMode::Quarantined => "QUARANTINED — RECEIPT REQUIRED",
        };
        out.push_str(&format!(
            "### Step {}: `{}` [rank={}, {}]\n",
            idx + 1,
            n.id,
            n.rank,
            badge
        ));
        let mut deps = Vec::new();
        for d in &n.depends_on_data {
            deps.push(format!("`{}` (data)", d));
        }
        for d in &n.depends_on_order {
            if !n.depends_on_data.contains(d) {
                deps.push(format!("`{}` (after)", d));
            }
        }
        if !deps.is_empty() {
            out.push_str(&format!("- **Depends on:** {}\n", deps.join(", ")));
        }
        for act in &n.actions {
            out.push_str(&format!(
                "- **Action:** `{}` (`effect={}`)",
                act.verb,
                act.effect.as_str()
            ));
            if let Some(dobj) = &act.direct_object {
                out.push_str(&format!(" object=`{}`", dobj));
            }
            for (prep, arg) in &act.prepositions {
                out.push_str(&format!(" {} `{}`", prep, arg));
            }
            if !act.adverbs.is_empty() {
                out.push_str(&format!(" [{}]", act.adverbs.join(", ")));
            }
            if let Some(z) = &act.in_quarantine {
                out.push_str(&format!(" (inside quarantine `{}`)", z));
            }
            if let Some(h) = &act.hold_code {
                out.push_str(&format!(" -> fail-closed `{}`", h));
            }
            out.push('\n');
        }
        if !n.outputs.is_empty() {
            let outs: Vec<String> = n
                .outputs
                .iter()
                .map(|o| {
                    let taint = if o.tainted {
                        " [TAINTED->GATE_REQUIRED]"
                    } else {
                        ""
                    };
                    format!("`{}: {}`{}", o.name, o.noun_type, taint)
                })
                .collect();
            out.push_str(&format!("- **Yields:** {}\n", outs.join(", ")));
        }
        out.push('\n');
    }

    out.push_str("## 4. Falsification Disqualifiers (`FALSIFY WHEN`)\n");
    if dag.falsifiers.is_empty() {
        out.push_str("- *(none declared)*\n");
    } else {
        for f in &dag.falsifiers {
            out.push_str(&format!(
                "- Halt with `HOLD_FALSIFIER_TRIGGERED` if `{}` holds.\n",
                f
            ));
        }
    }
    out.push('\n');

    out.push_str("## 5. Required Output Contract (`EMIT`)\n");
    for e in &dag.emits {
        out.push_str(&format!("- `{}`\n", e));
    }
    out
}
