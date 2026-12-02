use cicode_core::dag::{CiDag, StepMode};

use crate::eval::RunTrace;

/// Renders a committed `RunTrace` back into strict, provenance-bound controlled English.
/// Zero ungrounded claims: every sentence cites witnessed step IDs, digests, or HOLD_* codes.
pub fn explain_trace(dag: &CiDag, trace: &RunTrace) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Audit Readout for scope `{}` (graph_sha256={}, rubric={}).\n",
        dag.scope,
        &dag.graph_sha256[..16],
        dag.rubric.to_bitstring()
    ));
    out.push_str(&format!(
        "Execution status: {} (trace_sha256={}, passive_invariance_verified={}).\n",
        trace.status,
        &trace.trace_sha256[..16],
        trace.passive_invariance_verified
    ));
    for ev in &trace.events {
        let mode_label = match ev.mode {
            StepMode::Normal => "executed deterministically",
            StepMode::Passive => "observed passively with verified zero back-reaction",
            StepMode::Quarantined => "executed inside quarantine boundary",
        };
        let outs: Vec<String> = ev
            .outputs
            .keys()
            .cloned()
            .collect();
        out.push_str(&format!(
            "- Step {} [rank={}]: {} ({}); yielded [{}]",
            ev.step_id,
            ev.rank,
            mode_label,
            ev.actions_executed.join(", "),
            outs.join(", ")
        ));
        if let Some(h) = &ev.hold_triggered {
            out.push_str(&format!(" -> HALTED with {}", h));
        }
        out.push_str(".\n");
    }
    if let Some(code) = &trace.hold_code {
        out.push_str(&format!("Terminal gate: HELD with `{}`", code));
        if let Some(p) = &trace.hold_payload {
            out.push_str(&format!(" carrying {}", p));
        }
        out.push_str(".\n");
    } else if !trace.emits.is_empty() {
        out.push_str("Certified emitted artifacts:\n");
        for (k, v) in &trace.emits {
            out.push_str(&format!("  * {} = {}\n", k, v));
        }
    }
    out
}
