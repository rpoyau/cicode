use std::collections::BTreeSet;

use cicode_core::dag::{CiDag, StepMode};

/// Renders a canonical `CiDag` as a Mermaid flowchart (quoted node labels for syntax safety).
pub fn to_mermaid(dag: &CiDag) -> String {
    let mut out = String::new();
    out.push_str("flowchart TD\n");
    out.push_str(&format!(
        "    SCOPE[\"scope: {} (rubric={})\"]\n",
        dag.scope,
        dag.rubric.to_bitstring()
    ));

    for p in &dag.premises {
        let pid = format!("P_{}", p.name);
        let label = format!("given {} {}", p.noun_type, p.name);
        out.push_str(&format!("    {}[\"{}\"]\n", pid, label));
        out.push_str(&format!("    SCOPE --> {}\n", pid));
    }

    for n in &dag.nodes {
        let nid = format!("S_{}", n.id);
        let mode_tag = match n.mode {
            StepMode::Normal => "normal",
            StepMode::Passive => "passive",
            StepMode::Quarantined => "quarantined",
        };
        let label = format!("{} [r{}, {}]", n.id, n.rank, mode_tag);
        out.push_str(&format!("    {}[\"{}\"]\n", nid, label));

        let mut seen = BTreeSet::new();
        for dep in &n.depends_on_data {
            if seen.insert((dep.clone(), "data")) {
                out.push_str(&format!("    S_{} -->|data| {}\n", dep, nid));
            }
        }
        for dep in &n.depends_on_order {
            if seen.insert((dep.clone(), "order")) && !n.depends_on_data.contains(dep) {
                out.push_str(&format!("    S_{} -.->|after| {}\n", dep, nid));
            }
        }
        if n.depends_on_data.is_empty() && n.depends_on_order.is_empty() {
            out.push_str(&format!("    SCOPE --> {}\n", nid));
        }
    }

    if !dag.emits.is_empty() {
        let emit_label = format!("emit: {}", dag.emits.join(", "));
        out.push_str(&format!("    EMIT[\"{}\"]\n", emit_label.replace('"', "'")));
        if let Some(last) = dag.nodes.last() {
            out.push_str(&format!("    S_{} --> EMIT\n", last.id));
        }
    }

    out
}

/// Renders a canonical `CiDag` as Graphviz DOT.
pub fn to_dot(dag: &CiDag) -> String {
    let mut out = String::new();
    out.push_str(&format!("digraph {} {{\n", dag.scope));
    out.push_str("  rankdir=TB;\n");
    for n in &dag.nodes {
        let shape = match n.mode {
            StepMode::Normal => "box",
            StepMode::Passive => "ellipse",
            StepMode::Quarantined => "octagon",
        };
        out.push_str(&format!(
            "  \"{}\" [shape={}, label=\"{}\\n[rank={}, {}]\"];\n",
            n.id,
            shape,
            n.id,
            n.rank,
            n.mode.as_str()
        ));
        for dep in &n.depends_on_data {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"data\"];\n",
                dep, n.id
            ));
        }
        for dep in &n.depends_on_order {
            if !n.depends_on_data.contains(dep) {
                out.push_str(&format!(
                    "  \"{}\" -> \"{}\" [style=dashed, label=\"after\"];\n",
                    dep, n.id
                ));
            }
        }
    }
    out.push_str("}\n");
    out
}
