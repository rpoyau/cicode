use std::collections::BTreeSet;

use cicode_core::diagnostics::{
    Diagnostic, InquiryRung, InquiryTicket, LiabilityKind, LiabilityRecord, RuleAnchor, Severity,
};
use cicode_core::json::JsonValue;
use cicode_core::lexicon::{BannedKind, LexiconRegistry};
use cicode_core::rubric::CiRubric;

/// Two-Pass Prompt Decompiler report directly evolving `aod-lint`'s Universal Diagnostic Decompiler
/// and Stratified Axiomatic Inquiry Gate onto arbitrary natural-English CI prompts.
#[derive(Clone, Debug)]
pub struct DecompileReport {
    pub source_file: String,
    pub rubric: CiRubric,
    pub diagnostics: Vec<Diagnostic>,
    pub hoisted_pronouns: Vec<String>,
    pub hoisted_weasel_terms: Vec<String>,
    pub hoisted_implicit_targets: Vec<String>,
    pub hoisted_unbounded_phrases: Vec<String>,
    pub hoisted_floats: Vec<String>,
    pub liabilities: Vec<LiabilityRecord>,
    pub inquiries: Vec<InquiryTicket>,
    pub suggested_cicode_skeleton: String,
}

impl DecompileReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            (
                "bom",
                JsonValue::from_entries(vec![
                    (
                        "hoisted_floats",
                        JsonValue::Array(
                            self.hoisted_floats
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "hoisted_implicit_targets",
                        JsonValue::Array(
                            self.hoisted_implicit_targets
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "hoisted_pronouns",
                        JsonValue::Array(
                            self.hoisted_pronouns
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "hoisted_unbounded_phrases",
                        JsonValue::Array(
                            self.hoisted_unbounded_phrases
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "hoisted_weasel_terms",
                        JsonValue::Array(
                            self.hoisted_weasel_terms
                                .iter()
                                .cloned()
                                .map(JsonValue::Str)
                                .collect(),
                        ),
                    ),
                ]),
            ),
            (
                "diagnostics",
                JsonValue::Array(self.diagnostics.iter().map(Diagnostic::to_json).collect()),
            ),
            (
                "inquiries",
                JsonValue::Array(self.inquiries.iter().map(InquiryTicket::to_json).collect()),
            ),
            (
                "liabilities",
                JsonValue::Array(
                    self.liabilities
                        .iter()
                        .map(LiabilityRecord::to_json)
                        .collect(),
                ),
            ),
            ("rubric", self.rubric.to_json()),
            ("schema", JsonValue::Str("cicode.decompile.v1".to_string())),
            ("source_file", JsonValue::Str(self.source_file.clone())),
            (
                "suggested_cicode_skeleton",
                JsonValue::Str(self.suggested_cicode_skeleton.clone()),
            ),
        ])
    }
}

const UNBOUNDED_PHRASES: &[&str] = &[
    "keep trying",
    "until it works",
    "until it passes",
    "as needed",
    "as necessary",
    "repeatedly",
    "keep iterating",
    "loop until",
];

const IMPLICIT_TARGETS: &[&str] = &[
    "the repo",
    "the codebase",
    "the bug",
    "the code",
    "the file",
    "the files",
    "the project",
    "the data",
    "the model",
    "the tests",
];

const MUTATING_CONFLATIONS: &[&str] = &[
    "fix",
    "rewrite",
    "refactor",
    "update",
    "modify",
    "change",
    "edit",
    "implement",
];

/// Runs Two-Pass Prompt Hoisting + CI Liability Audit + Stratified Inquiry Generation on raw English prose.
pub fn decompile_prompt(file: &str, prose: &str, registry: &LexiconRegistry) -> DecompileReport {
    let active = registry
        .build_active(&["core".to_string(), "ci_agent".to_string()])
        .expect("core lexicon");

    let mut diagnostics = Vec::new();
    let mut hoisted_pronouns = BTreeSet::new();
    let mut hoisted_weasel_terms = BTreeSet::new();
    let mut hoisted_implicit_targets = BTreeSet::new();
    let mut hoisted_unbounded_phrases = BTreeSet::new();
    let mut hoisted_floats = BTreeSet::new();
    let mut liabilities = Vec::new();
    let mut inquiries = Vec::new();
    let mut next_ticket = 1usize;

    let mut has_explicit_verify = false;
    let mut has_explicit_hold = false;
    let mut has_explicit_fence = false;
    let mut saw_mutating_conflation = false;

    for (idx, line) in prose.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if lower.contains("verify") || lower.contains("pytest") || lower.contains("cargo test") {
            has_explicit_verify = true;
        }
        if line.contains("HOLD_") {
            has_explicit_hold = true;
        }
        if lower.contains("within ")
            || lower.contains("write_set")
            || lower.contains("allowed_paths")
        {
            has_explicit_fence = true;
        }

        // 1. Scan unbounded loop phrases.
        for phrase in UNBOUNDED_PHRASES {
            if let Some(pos) = lower.find(phrase) {
                hoisted_unbounded_phrases.insert((*phrase).to_string());
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "HoistedUnboundedPhrase".to_string(),
                    rule: RuleAnchor::Ci3ChoicesBounded,
                    file: file.to_string(),
                    line: line_no,
                    column: pos + 1,
                    message: format!("Unbounded retry/iteration phrase '{}' detected.", phrase),
                    suggested_fix: Some("Replace with 'for each <item> over bounded <domain> at most <N>:' and 'otherwise hold with HOLD_BOUND_EXHAUSTED'.".to_string()),
                    hoisted: true,
                });
                liabilities.push(LiabilityRecord {
                    kind: LiabilityKind::UnboundedLoop,
                    line: line_no,
                    term: (*phrase).to_string(),
                    mitigation:
                        "Bind a finite integer bound `at most N` and an explicit HOLD_* exit."
                            .to_string(),
                });
                inquiries.push(InquiryTicket {
                    id: format!("INQ-{:03}", next_ticket),
                    rung: InquiryRung::BoundGate,
                    rule: RuleAnchor::Ci3ChoicesBounded,
                    line: line_no,
                    trigger: (*phrase).to_string(),
                    question: format!("What exact finite iteration bound N and HOLD_* code replace '{}'?", phrase),
                    required_form: "for each <var> over bounded <domain> at most <N>: ... otherwise hold with HOLD_<CODE>".to_string(),
                });
                next_ticket += 1;
            }
        }

        // 2. Scan unanchored generic targets.
        for target in IMPLICIT_TARGETS {
            if let Some(pos) = lower.find(target) {
                hoisted_implicit_targets.insert((*target).to_string());
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "HoistedImplicitTarget".to_string(),
                    rule: RuleAnchor::Ci1PremisesFixed,
                    file: file.to_string(),
                    line: line_no,
                    column: pos + 1,
                    message: format!(
                        "Unanchored target '{}' lacks an upfront pinned 'given' premise.",
                        target
                    ),
                    suggested_fix: Some(format!(
                        "Declare '{}' explicitly as a pinned 'given' noun at the top of the scope.",
                        target
                    )),
                    hoisted: true,
                });
                liabilities.push(LiabilityRecord {
                    kind: LiabilityKind::ImplicitState,
                    line: line_no,
                    term: (*target).to_string(),
                    mitigation: "Hoist into an explicit `given pinned <noun_type> <name>` premise."
                        .to_string(),
                });
                inquiries.push(InquiryTicket {
                    id: format!("INQ-{:03}", next_ticket),
                    rung: InquiryRung::ScopeFence,
                    rule: RuleAnchor::Ci1PremisesFixed,
                    line: line_no,
                    trigger: (*target).to_string(),
                    question: format!(
                        "Which exact pinned artifact and write-fence bind '{}'?",
                        target
                    ),
                    required_form: "given pinned <noun_type> <ident> / within <allowed_paths>"
                        .to_string(),
                });
                next_ticket += 1;
            }
        }

        // 3. Scan word-level pronouns, wishy-washy terms, mutating conflations, and float literals.
        for (col_idx, raw_word) in tokenize_prose_words(line) {
            let w = raw_word.to_ascii_lowercase();

            // Check floating-point token (digits.digits).
            if looks_like_float(&w) {
                hoisted_floats.insert(w.clone());
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "FloatLiteralForbidden".to_string(),
                    rule: RuleAnchor::Ci3ChoicesBounded,
                    file: file.to_string(),
                    line: line_no,
                    column: col_idx,
                    message: format!("Floating-point literal '{}' hoisted from prompt.", w),
                    suggested_fix: Some("Convert to an exact rational p / q or quarantine as external display measurement.".to_string()),
                    hoisted: true,
                });
                liabilities.push(LiabilityRecord {
                    kind: LiabilityKind::FloatingApproximation,
                    line: line_no,
                    term: w,
                    mitigation: "Replace with exact integer/rational `p / q` or explicit external quarantine.".to_string(),
                });
                continue;
            }

            if let Some(b) = active.banned.get(&w) {
                match b.kind {
                    BannedKind::Pronoun => {
                        hoisted_pronouns.insert(w.clone());
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "DanglingPronounForbidden".to_string(),
                            rule: RuleAnchor::Ci2LexiconClean,
                            file: file.to_string(),
                            line: line_no,
                            column: col_idx,
                            message: format!(
                                "Dangling pronoun '{}' is ambiguous in CI instructions.",
                                w
                            ),
                            suggested_fix: Some(b.hint.clone()),
                            hoisted: true,
                        });
                        inquiries.push(InquiryTicket {
                            id: format!("INQ-{:03}", next_ticket),
                            rung: InquiryRung::NounDistinction,
                            rule: RuleAnchor::Ci2LexiconClean,
                            line: line_no,
                            trigger: w.clone(),
                            question: format!(
                                "Which exact bound noun handle does pronoun '{}' refer to?",
                                w
                            ),
                            required_form: "<explicit_noun_identifier>".to_string(),
                        });
                        next_ticket += 1;
                    }
                    BannedKind::WeaselAdj | BannedKind::WeaselAdv | BannedKind::WeaselVerb => {
                        hoisted_weasel_terms.insert(w.clone());
                        let rung = match b.kind {
                            BannedKind::WeaselAdj | BannedKind::WeaselAdv => {
                                InquiryRung::AdjectiveQualifier
                            }
                            _ => InquiryRung::VerbEffect,
                        };
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "WishyWashyTermForbidden".to_string(),
                            rule: RuleAnchor::Ci2LexiconClean,
                            file: file.to_string(),
                            line: line_no,
                            column: col_idx,
                            message: format!(
                                "Wishy-washy {} '{}' cannot compile deterministically.",
                                b.kind.as_str(),
                                w
                            ),
                            suggested_fix: Some(b.hint.clone()),
                            hoisted: true,
                        });
                        liabilities.push(LiabilityRecord {
                            kind: LiabilityKind::SubjectiveCriterion,
                            line: line_no,
                            term: w.clone(),
                            mitigation: b.hint.clone(),
                        });
                        inquiries.push(InquiryTicket {
                            id: format!("INQ-{:03}", next_ticket),
                            rung,
                            rule: RuleAnchor::Ci2LexiconClean,
                            line: line_no,
                            trigger: w.clone(),
                            question: format!(
                                "What exact formal predicate, modifier, or verb replaces '{}'?",
                                w
                            ),
                            required_form: b.hint.clone(),
                        });
                        next_ticket += 1;
                    }
                }
            }

            if MUTATING_CONFLATIONS.contains(&w.as_str()) {
                saw_mutating_conflation = true;
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "UnquarantinedExternalCall".to_string(),
                    rule: RuleAnchor::Ci4QuarantineGated,
                    file: file.to_string(),
                    line: line_no,
                    column: col_idx,
                    message: format!(
                        "Prompt verb '{}' conflates nondeterministic CI proposal with deterministic state commitment.",
                        w
                    ),
                    suggested_fix: Some("Split into 'quarantine external_ci: propose ...' -> 'verify ...' -> 'admit ...'.".to_string()),
                    hoisted: true,
                });
                liabilities.push(LiabilityRecord {
                    kind: LiabilityKind::NondeterministicProposal,
                    line: line_no,
                    term: w,
                    mitigation: "Isolate AI proposal inside `quarantine external_ci:` and require a deterministic Gate before admission.".to_string(),
                });
            }
        }
    }

    if saw_mutating_conflation && !has_explicit_fence {
        liabilities.push(LiabilityRecord {
            kind: LiabilityKind::BroadWriteScope,
            line: 1,
            term: "<missing write_set>".to_string(),
            mitigation: "Declare `given immutable path_set allowed_paths` and gate every candidate patch with `verify ... within allowed_paths strictly`.".to_string(),
        });
        inquiries.push(InquiryTicket {
            id: format!("INQ-{:03}", next_ticket),
            rung: InquiryRung::ScopeFence,
            rule: RuleAnchor::Ci4QuarantineGated,
            line: 1,
            trigger: "missing write-fence".to_string(),
            question: "What exact path_set write-fence bounds the proposed edits?".to_string(),
            required_form: "given immutable path_set allowed_paths".to_string(),
        });
        next_ticket += 1;
    }

    if !has_explicit_verify || !has_explicit_hold {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: "MissingFalsificationHook".to_string(),
            rule: RuleAnchor::Ci6FalsificationTied,
            file: file.to_string(),
            line: 1,
            column: 1,
            message: "Prompt lacks an explicit deterministic verification command and typed HOLD_* failure gate.".to_string(),
            suggested_fix: Some("Add a deterministic 'verify'/'execute' step and explicit 'otherwise hold with HOLD_<CODE>' path.".to_string()),
            hoisted: true,
        });
        liabilities.push(LiabilityRecord {
            kind: LiabilityKind::MissingFalsifier,
            line: 1,
            term: "<missing verify/HOLD_*>".to_string(),
            mitigation:
                "Attach concrete `verify` + `falsify when:` hooks and typed `HOLD_*` codes."
                    .to_string(),
        });
        inquiries.push(InquiryTicket {
            id: format!("INQ-{:03}", next_ticket),
            rung: InquiryRung::BoundGate,
            rule: RuleAnchor::Ci6FalsificationTied,
            line: 1,
            trigger: "missing falsifier".to_string(),
            question: "Which deterministic offline check suite certifies success, and what HOLD_* code halts on failure?".to_string(),
            required_form: "execute check_suite ... offline deterministically / otherwise hold with HOLD_VERIFICATION_FAILED".to_string(),
        });
    }

    let mut rubric = CiRubric::new();
    rubric.apply_diagnostics(&diagnostics);

    let suggested_cicode_skeleton = build_skeleton(file, saw_mutating_conflation);

    DecompileReport {
        source_file: file.to_string(),
        rubric,
        diagnostics,
        hoisted_pronouns: hoisted_pronouns.into_iter().collect(),
        hoisted_weasel_terms: hoisted_weasel_terms.into_iter().collect(),
        hoisted_implicit_targets: hoisted_implicit_targets.into_iter().collect(),
        hoisted_unbounded_phrases: hoisted_unbounded_phrases.into_iter().collect(),
        hoisted_floats: hoisted_floats.into_iter().collect(),
        liabilities,
        inquiries,
        suggested_cicode_skeleton,
    }
}

fn build_skeleton(file: &str, needs_quarantine: bool) -> String {
    let scope_name: String = file
        .rsplit('/')
        .next()
        .unwrap_or("decompiled_workflow")
        .split('.')
        .next()
        .unwrap_or("decompiled_workflow")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let scope_name = if scope_name.is_empty() || scope_name.chars().next().unwrap().is_ascii_digit()
    {
        format!("workflow_{}", scope_name)
    } else {
        scope_name
    };

    if needs_quarantine {
        format!(
            "use lexicon core\nuse lexicon ci_agent\n\nscope {scope}:\n    given pinned repository repo\n    given immutable path_set allowed_paths\n    given immutable spec task_spec\n    given immutable command_set check_suite\n    given immutable agent_slot model_slot\n\n    step inspect_state passively:\n        read files from repo within allowed_paths passively\n        yielding immutable snapshot base_snap\n\n    step propose_change quarantined after inspect_state:\n        quarantine external_ci:\n            propose patch from base_snap under task_spec within allowed_paths via model_slot\n            yielding proposed patch candidate_patch, receipt model_receipt\n\n    step check_fence after propose_change:\n        verify candidate_patch within allowed_paths strictly\n        otherwise hold with HOLD_WRITE_FENCE_VIOLATION\n        yielding fenced patch fenced_patch\n\n    step run_checks after check_fence:\n        execute check_suite on repo with fenced_patch offline deterministically\n        yielding immutable report test_report\n\n    step certify after run_checks:\n        when test_report.exit_code == 0:\n            admit fenced_patch with (test_report, model_receipt) strictly\n            yielding verified patch accepted_patch\n        otherwise:\n            hold with HOLD_VERIFICATION_FAILED carrying test_report\n\n    emit accepted_patch, test_report, model_receipt\n\n    falsify when:\n        test_report.exit_code != 0\n",
            scope = scope_name
        )
    } else {
        format!(
            "use lexicon core\n\nscope {scope}:\n    given immutable state input_state\n    given immutable oracle check_oracle\n\n    step observe_input passively:\n        observe input_state on check_oracle passively without-back-reaction\n        yielding immutable report obs_report\n\n    step certify after observe_input:\n        verify obs_report against check_oracle strictly\n        otherwise hold with HOLD_VERIFICATION_FAILED\n        yielding verified verdict final_verdict\n\n    emit obs_report, final_verdict\n\n    falsify when:\n        obs_report.back_reaction != 0\n",
            scope = scope_name
        )
    }
}

fn tokenize_prose_words(line: &str) -> Vec<(usize, String)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || (bytes[i] == b'-'
                        && i > start
                        && bytes.get(i + 1).is_some_and(|n| n.is_ascii_alphabetic()))
                    || (bytes[i] == b'.'
                        && bytes[start].is_ascii_digit()
                        && bytes.get(i + 1).is_some_and(|n| n.is_ascii_digit())))
            {
                i += 1;
            }
            out.push((start + 1, line[start..i].to_string()));
        } else {
            i += 1;
        }
    }
    out
}

fn looks_like_float(token: &str) -> bool {
    if let Some((a, b)) = token.split_once('.') {
        !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::decompile_prompt;
    use cicode_core::lexicon::LexiconRegistry;

    #[test]
    fn decompiler_hoists_wishy_washy_prompt_and_emits_typed_inquiries() {
        let reg = LexiconRegistry::with_builtins().unwrap();
        let rep = decompile_prompt(
            "bad_prompt.txt",
            "Carefully look at the repo and fix the bug cleanly, keep trying until it works well with 0.95 confidence.",
            &reg,
        );
        assert!(!rep.rubric.is_converged());
        assert!(rep.hoisted_pronouns.contains(&"it".to_string()));
        assert!(rep.hoisted_weasel_terms.contains(&"carefully".to_string()));
        assert!(rep.hoisted_weasel_terms.contains(&"cleanly".to_string()));
        assert!(
            rep.hoisted_unbounded_phrases
                .contains(&"keep trying".to_string())
        );
        assert!(rep.hoisted_floats.contains(&"0.95".to_string()));
        assert!(!rep.liabilities.is_empty());
        assert!(!rep.inquiries.is_empty());
        // The generated skeleton itself must pass strict cicode check!
        let check =
            crate::checker::check_source("skeleton.ci", &rep.suggested_cicode_skeleton, &reg, true);
        assert!(
            check.rubric.is_converged(),
            "skeleton diagnostics: {:?}",
            check.diagnostics
        );
    }
}
