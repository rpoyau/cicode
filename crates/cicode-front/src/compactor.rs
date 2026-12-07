use std::collections::BTreeMap;

use cicode_core::diagnostics::{InquiryRung, InquiryTicket, RuleAnchor};
use cicode_core::json::JsonValue;
use cicode_core::lexicon::LexiconRegistry;
use cicode_core::rubric::CiRubric;

use crate::checker::check_source;
use crate::decompiler::decompile_prompt;

pub const COMPACT_SCHEMA_VERSION: &str = "cicode.compact.v1";

#[derive(Clone, Debug, Default)]
pub struct CompactOptions {
    pub domain: Option<String>,
    pub remarks: Vec<String>,
    pub answers: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct CompactResult {
    pub status: String,
    pub domain: String,
    pub folded_remarks: Vec<String>,
    pub resolved_answers: BTreeMap<String, String>,
    pub remaining_inquiries: Vec<InquiryTicket>,
    pub rubric: CiRubric,
    pub cicode_source: Option<String>,
    pub graph_sha256: Option<String>,
}

impl CompactResult {
    pub fn is_converged(&self) -> bool {
        self.status == "CONVERGED" && self.rubric.is_converged()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut ans_obj = JsonValue::obj();
        for (k, v) in &self.resolved_answers {
            ans_obj.insert(k.clone(), JsonValue::Str(v.clone()));
        }
        JsonValue::from_entries(vec![
            (
                "cicode_source",
                match &self.cicode_source {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("domain", JsonValue::Str(self.domain.clone())),
            (
                "folded_remarks",
                JsonValue::Array(
                    self.folded_remarks
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "graph_sha256",
                match &self.graph_sha256 {
                    Some(h) => JsonValue::Str(h.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "remaining_inquiries",
                JsonValue::Array(
                    self.remaining_inquiries
                        .iter()
                        .map(InquiryTicket::to_json)
                        .collect(),
                ),
            ),
            ("resolved_answers", JsonValue::Object(ans_obj)),
            ("rubric", self.rubric.to_json()),
            ("schema", JsonValue::Str(COMPACT_SCHEMA_VERSION.to_string())),
            ("status", JsonValue::Str(self.status.clone())),
        ])
    }
}

/// M5 Quarantined NL-to-`cicode` Role-0 Compactor.
/// Idempotently folds raw prompt + incremental remarks, collects structured answers for missing
/// premises, synthesizes strict controlled-English `.ci`, and gates output strictly on `rubric == 0xFF`.
pub fn compact_remarks(
    file: &str,
    base_prose: &str,
    opts: &CompactOptions,
    registry: &LexiconRegistry,
) -> CompactResult {
    // 1. Idempotent remark folding (trim & deduplicate identical remarks preserving order).
    let mut folded_remarks = Vec::new();
    for line in base_prose.lines() {
        let t = line.trim();
        if !t.is_empty() && !folded_remarks.iter().any(|r| r == t) {
            folded_remarks.push(t.to_string());
        }
    }
    for rem in &opts.remarks {
        let t = rem.trim();
        if !t.is_empty() && !folded_remarks.iter().any(|r| r == t) {
            folded_remarks.push(t.to_string());
        }
    }
    let combined = folded_remarks.join("\n");

    // 2. Determine domain pack (explicit or inferred deterministically from folded remarks).
    let domain = opts
        .domain
        .clone()
        .unwrap_or_else(|| infer_domain(&combined));

    // 3. Run Two-Pass Decompiler on raw folded text for full hoisting audit.
    let decomp = decompile_prompt(file, &combined, registry);

    // 4. Check domain-specific required slots against structured answers.
    let required_slots = domain_required_slots(&domain);
    let mut remaining_inquiries = Vec::new();
    let mut ticket_no = 1usize;

    for (key, rung, rule, question, required_form) in &required_slots {
        let missing = opts
            .answers
            .get(*key)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true);
        if missing {
            remaining_inquiries.push(InquiryTicket {
                id: format!("CMP-{:03}", ticket_no),
                rung: *rung,
                rule: *rule,
                line: 1,
                trigger: (*key).to_string(),
                question: (*question).to_string(),
                required_form: (*required_form).to_string(),
            });
            ticket_no += 1;
        }
    }

    // Also validate integer-typed answers fail-closed (no floats!).
    for int_key in [
        "start_tick",
        "duration_ticks",
        "horizon_end",
        "recurrence_count",
        "interval_ticks",
        "horizon",
    ] {
        if let Some(val) = opts.answers.get(int_key) {
            if val.trim().parse::<i128>().is_err() {
                remaining_inquiries.push(InquiryTicket {
                    id: format!("CMP-{:03}", ticket_no),
                    rung: InquiryRung::BoundGate,
                    rule: RuleAnchor::Ci3ChoicesBounded,
                    line: 1,
                    trigger: int_key.to_string(),
                    question: format!(
                        "Answer '{}' = '{}' is not an exact integer (floats/vague units forbidden).",
                        int_key, val
                    ),
                    required_form: format!("\"{}\": \"<exact_positive_integer>\"", int_key),
                });
                ticket_no += 1;
            }
        }
    }

    // Refuse past-history tampering attempts in schedule_map domain.
    if domain == "schedule_map" {
        if let Some(allow_past) = opts.answers.get("allow_past_mutation") {
            if allow_past.eq_ignore_ascii_case("true") {
                remaining_inquiries.push(InquiryTicket {
                    id: format!("CMP-{:03}", ticket_no),
                    rung: InquiryRung::ScopeFence,
                    rule: RuleAnchor::Ci6FalsificationTied,
                    line: 1,
                    trigger: "allow_past_mutation".to_string(),
                    question: "Committed past events are immutable; confirm future-only amendment or record a new corrective future event.".to_string(),
                    required_form: "\"allow_past_mutation\": \"false\"".to_string(),
                });
            }
        }
    }

    if !remaining_inquiries.is_empty() {
        return CompactResult {
            status: "HOLD_INQUIRY_REQUIRED".to_string(),
            domain,
            folded_remarks,
            resolved_answers: opts.answers.clone(),
            remaining_inquiries,
            rubric: decomp.rubric,
            cicode_source: None,
            graph_sha256: None,
        };
    }

    // 5. Synthesize strict controlled-English `.ci` source and enforce hard `0xFF` compiler gate.
    let candidate_src = synthesize_cicode(&domain, &opts.answers);
    let checked = check_source("compacted.ci", &candidate_src, registry, true);

    if checked.rubric.is_converged() {
        let graph_sha256 = checked.dags.first().map(|d| d.graph_sha256.clone());
        CompactResult {
            status: "CONVERGED".to_string(),
            domain,
            folded_remarks,
            resolved_answers: opts.answers.clone(),
            remaining_inquiries: Vec::new(),
            rubric: checked.rubric,
            cicode_source: Some(candidate_src),
            graph_sha256,
        }
    } else {
        // Fail closed: convert any residual compiler diagnostic into a stratified inquiry ticket.
        let residual: Vec<InquiryTicket> = checked
            .diagnostics
            .iter()
            .enumerate()
            .map(|(idx, d)| InquiryTicket {
                id: format!("CMP-ERR-{:03}", idx + 1),
                rung: InquiryRung::BoundGate,
                rule: d.rule,
                line: d.line,
                trigger: d.code.clone(),
                question: d.message.clone(),
                required_form: d
                    .suggested_fix
                    .clone()
                    .unwrap_or_else(|| "Supply a valid identifier/integer value.".to_string()),
            })
            .collect();
        CompactResult {
            status: "HOLD_INQUIRY_REQUIRED".to_string(),
            domain,
            folded_remarks,
            resolved_answers: opts.answers.clone(),
            remaining_inquiries: residual,
            rubric: checked.rubric,
            cicode_source: None,
            graph_sha256: None,
        }
    }
}

fn infer_domain(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("schedule")
        || lower.contains("calendar")
        || lower.contains("timeline")
        || lower.contains("meeting")
        || lower.contains("sync")
        || lower.contains("every week")
        || lower.contains("map")
    {
        "schedule_map".to_string()
    } else if lower.contains("q4")
        || lower.contains("hinge")
        || lower.contains("sadar")
        || lower.contains("aod")
    {
        "aod".to_string()
    } else if lower.contains("counterfactual")
        || lower.contains("operativity")
        || lower.contains("inquiry")
    {
        "ci_causal".to_string()
    } else {
        "ci_agent".to_string()
    }
}

fn domain_required_slots(
    domain: &str,
) -> Vec<(
    &'static str,
    InquiryRung,
    RuleAnchor,
    &'static str,
    &'static str,
)> {
    match domain {
        "schedule_map" => vec![
            (
                "scope_name",
                InquiryRung::ScopeFence,
                RuleAnchor::Ci1PremisesFixed,
                "Provide a canonical identifier for the schedule workflow scope.",
                "\"scope_name\": \"weekly_field_sync\"",
            ),
            (
                "place",
                InquiryRung::NounDistinction,
                RuleAnchor::Ci2LexiconClean,
                "Specify the exact map place identifier (replaces vague 'somewhere'/'nearby').",
                "\"place\": \"lab\"",
            ),
            (
                "start_tick",
                InquiryRung::BoundGate,
                RuleAnchor::Ci3ChoicesBounded,
                "Specify the exact integer start tick (> now_tick, replacing vague 'soon').",
                "\"start_tick\": \"64\"",
            ),
            (
                "duration_ticks",
                InquiryRung::AdjectiveQualifier,
                RuleAnchor::Ci2LexiconClean,
                "Specify the exact integer event duration in ticks (replaces 'quick').",
                "\"duration_ticks\": \"4\"",
            ),
            (
                "horizon_end",
                InquiryRung::BoundGate,
                RuleAnchor::Ci3ChoicesBounded,
                "Specify the finite schedule horizon end tick (replaces 'forever').",
                "\"horizon_end\": \"120\"",
            ),
            (
                "recurrence_count",
                InquiryRung::BoundGate,
                RuleAnchor::Ci3ChoicesBounded,
                "Specify the finite maximum recurrence count (replaces 'forever').",
                "\"recurrence_count\": \"4\"",
            ),
            (
                "interval_ticks",
                InquiryRung::BoundGate,
                RuleAnchor::Ci3ChoicesBounded,
                "Specify the exact recurrence interval in ticks.",
                "\"interval_ticks\": \"24\"",
            ),
        ],
        _ => vec![
            (
                "scope_name",
                InquiryRung::ScopeFence,
                RuleAnchor::Ci1PremisesFixed,
                "Provide a canonical identifier for the CI workflow scope.",
                "\"scope_name\": \"verified_repo_patch\"",
            ),
            (
                "allowed_paths",
                InquiryRung::ScopeFence,
                RuleAnchor::Ci4QuarantineGated,
                "Specify the exact write-fence path set bounding all edits.",
                "\"allowed_paths\": \"src/parser.rs\"",
            ),
            (
                "check_suite",
                InquiryRung::BoundGate,
                RuleAnchor::Ci6FalsificationTied,
                "Specify the deterministic offline verification command suite.",
                "\"check_suite\": \"cargo test --workspace --offline\"",
            ),
            (
                "hold_code",
                InquiryRung::BoundGate,
                RuleAnchor::Ci6FalsificationTied,
                "Specify the canonical HOLD_* halt code on verification failure.",
                "\"hold_code\": \"HOLD_VERIFICATION_FAILED\"",
            ),
        ],
    }
}

fn sanitize_ident(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.chars().next().unwrap().is_ascii_digit() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn synthesize_cicode(domain: &str, answers: &BTreeMap<String, String>) -> String {
    let scope = sanitize_ident(
        answers
            .get("scope_name")
            .map(String::as_str)
            .unwrap_or("compacted_workflow"),
        "compacted_workflow",
    );

    match domain {
        "schedule_map" => {
            let horizon_end: i128 = answers
                .get("horizon_end")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(120)
                .max(1);
            let rec_count: i128 = answers
                .get("recurrence_count")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(4)
                .max(1);
            let start_tick: i128 = answers
                .get("start_tick")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(64);
            let now_tick = (start_tick - 1).max(0);
            let duration: i128 = answers
                .get("duration_ticks")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(4)
                .max(1);
            let interval: i128 = answers
                .get("interval_ticks")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(24)
                .max(0);
            let place = answers
                .get("place")
                .map(|s| s.trim().replace('"', ""))
                .unwrap_or_else(|| "lab".to_string());

            let lines = [
                format!("# COMPACTED BY `cicode compact` (domain=schedule_map, place={place}, duration={duration}, interval={interval})"),
                "use lexicon core".to_string(),
                "use lexicon schedule_map".to_string(),
                String::new(),
                format!("scope {scope}:"),
                "    given committed past_log past_events".to_string(),
                "    given planned future_plan future_events".to_string(),
                "    given immutable actor_directory actors".to_string(),
                "    given immutable map_graph places".to_string(),
                format!("    given exact window horizon = (0, {horizon_end}]"),
                format!("    given exact count now_tick = {now_tick}"),
                format!("    given exact count max_occurrences = {rec_count}"),
                "    given immutable planner_slot scheduler_slot".to_string(),
                String::new(),
                "    step project_baseline passively:".to_string(),
                "        project_timeline from past_events with future_events over horizon passively without-back-reaction".to_string(),
                "        yielding immutable calendar_view baseline_calendar".to_string(),
                "        and".to_string(),
                "        project_map from future_events on places with past_events over horizon passively without-back-reaction".to_string(),
                "        yielding immutable map_view baseline_map".to_string(),
                String::new(),
                "    step draft_schedule_proposal quarantined after project_baseline:".to_string(),
                "        quarantine external_planner:".to_string(),
                "            propose schedule_patch from baseline_calendar under places within horizon via scheduler_slot".to_string(),
                "            yielding proposed schedule_patch candidate_patch, receipt planner_receipt".to_string(),
                String::new(),
                "    step guard_past_and_expand after draft_schedule_proposal:".to_string(),
                "        verify candidate_patch.targets_past == false and candidate_patch.start_tick > now_tick strictly".to_string(),
                "        otherwise hold with HOLD_PAST_EVENT_IMMUTABLE carrying candidate_patch".to_string(),
                "        yielding verified schedule_patch future_only_patch".to_string(),
                "        then".to_string(),
                "        expand_recurrence from future_only_patch over bounded horizon with max_occurrences deterministically".to_string(),
                "        yielding planned expanded_events candidate_instances".to_string(),
                String::new(),
                "    step check_schedule_invariants after guard_past_and_expand:".to_string(),
                "        check_conflicts on candidate_instances against future_events with actors deterministically".to_string(),
                "        yielding immutable conflict_report conflicts".to_string(),
                "        and".to_string(),
                "        check_travel on candidate_instances over places with future_events deterministically".to_string(),
                "        yielding immutable travel_report travel".to_string(),
                String::new(),
                "    step verify_and_admit after check_schedule_invariants:".to_string(),
                "        when conflicts.invalid_role_count > 0:".to_string(),
                "            hold with HOLD_INVALID_ROLE carrying conflicts".to_string(),
                "        when conflicts.overlap_count > 0:".to_string(),
                "            hold with HOLD_ACTOR_CONFLICT carrying conflicts".to_string(),
                "        when travel.infeasible_leg_count > 0:".to_string(),
                "            hold with HOLD_TRAVEL_INFEASIBLE carrying travel".to_string(),
                "        otherwise:".to_string(),
                "            admit candidate_instances with (conflicts, travel, planner_receipt) strictly".to_string(),
                "            yielding admitted expanded_events admitted_instances".to_string(),
                String::new(),
                "    step commit_future_timeline after verify_and_admit:".to_string(),
                "        schedule admitted_instances into future_events with past_events over horizon atomically".to_string(),
                "        yielding updated timeline next_timeline".to_string(),
                String::new(),
                "    step project_updated_views passively after commit_future_timeline:".to_string(),
                "        project_timeline from past_events with next_timeline over horizon passively without-back-reaction".to_string(),
                "        yielding immutable calendar_view final_calendar".to_string(),
                "        and".to_string(),
                "        project_map from next_timeline on places with past_events over horizon passively without-back-reaction".to_string(),
                "        yielding immutable map_view final_map".to_string(),
                String::new(),
                "    emit final_calendar, final_map, conflicts, travel, planner_receipt".to_string(),
                String::new(),
                "    falsify when:".to_string(),
                "        final_calendar.past_digest != baseline_calendar.past_digest".to_string(),
                "        conflicts.overlap_count > 0".to_string(),
                "        travel.infeasible_leg_count > 0".to_string(),
            ];
            format!("{}\n", lines.join("\n"))
        }
        _ => {
            let hold_raw = answers
                .get("hold_code")
                .map(String::as_str)
                .unwrap_or("HOLD_VERIFICATION_FAILED");
            let hold_code = if hold_raw.starts_with("HOLD_") {
                sanitize_ident(hold_raw, "HOLD_VERIFICATION_FAILED")
            } else {
                format!(
                    "HOLD_{}",
                    sanitize_ident(hold_raw, "VERIFICATION_FAILED").to_uppercase()
                )
            };
            let fence_comment = answers
                .get("allowed_paths")
                .map(String::as_str)
                .unwrap_or("allowed_paths");
            let suite_comment = answers
                .get("check_suite")
                .map(String::as_str)
                .unwrap_or("check_suite");

            let lines = [
                format!("# COMPACTED BY `cicode compact` (domain=ci_agent, fence={fence_comment}, suite={suite_comment})"),
                "use lexicon core".to_string(),
                "use lexicon ci_agent".to_string(),
                String::new(),
                format!("scope {scope}:"),
                "    given pinned repository repo".to_string(),
                "    given immutable path_set allowed_paths".to_string(),
                "    given immutable spec task_spec".to_string(),
                "    given immutable command_set check_suite".to_string(),
                "    given immutable agent_slot model_slot".to_string(),
                String::new(),
                "    step inspect_repo passively:".to_string(),
                "        read files from repo within allowed_paths passively".to_string(),
                "        yielding immutable snapshot base_snap".to_string(),
                String::new(),
                "    step draft_change quarantined after inspect_repo:".to_string(),
                "        quarantine external_ci:".to_string(),
                "            propose patch from base_snap under task_spec within allowed_paths via model_slot".to_string(),
                "            yielding proposed patch candidate_patch, receipt model_receipt".to_string(),
                String::new(),
                "    step check_fence after draft_change:".to_string(),
                "        verify candidate_patch within allowed_paths strictly".to_string(),
                "        otherwise hold with HOLD_WRITE_FENCE_VIOLATION".to_string(),
                "        yielding fenced patch fenced_patch".to_string(),
                String::new(),
                "    step test_candidate after check_fence:".to_string(),
                "        execute check_suite on repo with fenced_patch offline deterministically".to_string(),
                "        yielding immutable report test_report".to_string(),
                String::new(),
                "    step certify after test_candidate:".to_string(),
                "        when test_report.exit_code == 0 and test_report.failed == 0:".to_string(),
                "            admit fenced_patch with (test_report, model_receipt) strictly".to_string(),
                "            yielding verified patch accepted_patch".to_string(),
                "        otherwise:".to_string(),
                format!("            hold with {hold_code} carrying test_report"),
                String::new(),
                "    emit accepted_patch, test_report, model_receipt".to_string(),
                String::new(),
                "    falsify when:".to_string(),
                "        test_report.exit_code != 0".to_string(),
                "        fenced_patch.outside_fence_count > 0".to_string(),
            ];
            format!("{}\n", lines.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CompactOptions, compact_remarks};
    use cicode_core::lexicon::LexiconRegistry;
    use std::collections::BTreeMap;

    #[test]
    fn compactor_holds_until_all_inquiries_answered_then_converges_to_0xff() {
        let reg = LexiconRegistry::with_builtins().unwrap();
        let messy = "Schedule a quick sync with Bob somewhere nearby every week forever.";

        // Without answers -> fail-closed HOLD_INQUIRY_REQUIRED with typed tickets.
        let held = compact_remarks("messy.txt", messy, &CompactOptions::default(), &reg);
        assert_eq!(held.status, "HOLD_INQUIRY_REQUIRED");
        assert_eq!(held.domain, "schedule_map");
        assert!(!held.remaining_inquiries.is_empty());
        assert!(held.cicode_source.is_none());

        // With structured answers -> CONVERGED at rubric 11111111 (0xFF).
        let mut answers = BTreeMap::new();
        answers.insert("scope_name".into(), "weekly_field_sync".into());
        answers.insert("place".into(), "lab".into());
        answers.insert("start_tick".into(), "64".into());
        answers.insert("duration_ticks".into(), "4".into());
        answers.insert("horizon_end".into(), "120".into());
        answers.insert("recurrence_count".into(), "3".into());
        answers.insert("interval_ticks".into(), "24".into());
        let ok = compact_remarks(
            "messy.txt",
            messy,
            &CompactOptions {
                domain: None,
                remarks: vec!["Do not touch past committed events.".into()],
                answers,
            },
            &reg,
        );
        assert!(ok.is_converged(), "inquiries: {:?}", ok.remaining_inquiries);
        assert!(ok.cicode_source.is_some());
        assert!(ok.graph_sha256.is_some());
    }
}
