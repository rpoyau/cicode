#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use cicode_backends::{Target, compile_scope};
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_engine::eval::{RunOptions, run_checked};
use cicode_engine::explain::explain_trace;
use cicode_engine::value::RuntimeValue;
use cicode_front::checker::check_source;
use cicode_front::compactor::{CompactOptions, compact_remarks};
use cicode_front::decompiler::decompile_prompt;
use cicode_front::fmt::format_program;
use cicode_front::parser::parse_source;
use cicode_graph::digest::{CicodeManifest, build_manifest, verify_frozen_baseline};
use cicode_graph::slice::slice_from_files;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_runtime_map(path: &Path) -> BTreeMap<String, RuntimeValue> {
    let text = fs::read_to_string(path).unwrap();
    let parsed = parse_json(&text).unwrap();
    let mut map = BTreeMap::new();
    for (k, v) in parsed.as_object().unwrap() {
        map.insert(k.clone(), RuntimeValue::from_json(v));
    }
    map
}

#[test]
fn all_five_examples_converge_format_idempotently_and_compile_to_all_targets() {
    let root = repo_root();
    let reg = LexiconRegistry::with_builtins().unwrap();
    let examples = [
        "examples/01_repo_patch_workflow.ci",
        "examples/02_q4_hinge_walk_audit.ci",
        "examples/03_channel_operativity.ci",
        "examples/04_active_inquiry_round.ci",
        "examples/app_schedule_timeline/timeline_app.ci",
    ];

    for rel in examples {
        let path = root.join(rel);
        let src = fs::read_to_string(&path).unwrap();
        let res = check_source(rel, &src, &reg, true);
        assert!(
            res.rubric.is_converged(),
            "{} failed rubric [{}]: {:?}",
            rel,
            res.rubric.to_bitstring(),
            res.diagnostics
        );
        assert_eq!(res.dags.len(), 1);
        let dag = &res.dags[0];
        for n in &dag.nodes {
            assert!(
                !n.depends_on_data.contains(&n.id),
                "{} node '{}' has spurious self-edge in depends_on_data",
                rel,
                n.id
            );
        }
        let scope_ast = res.program.scopes.first();

        // Formatting is idempotent AND preserves exact graph_sha256!
        let fmt1 = format_program(&res.program);
        let (prog2, diags2) = parse_source(rel, &fmt1, &reg);
        assert!(
            diags2.is_empty(),
            "{} fmt re-parse errors: {:?}",
            rel,
            diags2
        );
        let fmt2 = format_program(&prog2);
        assert_eq!(fmt1, fmt2, "{} formatter not idempotent", rel);

        let res2 = check_source(rel, &fmt1, &reg, true);
        assert_eq!(
            dag.graph_sha256, res2.dags[0].graph_sha256,
            "{} graph_sha256 drifted after formatting",
            rel
        );

        // Compile to every pluggable backend deterministically.
        for target in [
            Target::Prompt,
            Target::Uow,
            Target::AodDec,
            Target::Mermaid,
            Target::Dot,
            Target::DagJson,
        ] {
            let out1 = compile_scope(dag, scope_ast, target).unwrap();
            let out2 = compile_scope(dag, scope_ast, target).unwrap();
            assert_eq!(out1, out2);
            assert!(!out1.is_empty());

            // Verify Pure-Wave invariants on lowered aod-dec output!
            if target == Target::AodDec {
                for line in out1.lines() {
                    let code = line.split('#').next().unwrap_or("");
                    assert!(
                        !code.contains('{') && !code.contains('}'),
                        "braces forbidden in Pure-Wave .dec: {}",
                        line
                    );
                    assert!(
                        !code.contains(" if ")
                            && !code.contains(" for ")
                            && !code.contains(" while "),
                        "imperative control flow forbidden in Pure-Wave .dec: {}",
                        line
                    );
                    assert!(
                        !code.contains("mut "),
                        "mut forbidden in Pure-Wave .dec: {}",
                        line
                    );
                }
            }

            // Verify exact rpoyau/uow 00_bundle.toml required keys and sections!
            if target == Target::Uow {
                for required in [
                    "bundle_id = \"BND-",
                    "milestone_id = ",
                    "phase_id = ",
                    "parent_bundle = ",
                    "[objective]",
                    "summary = ",
                    "[scope]",
                    "read_only = [",
                    "write_set = [",
                    "[invariants]",
                    "inherited = true",
                    "[validation]",
                    "commands = [",
                    "[cicode]",
                ] {
                    assert!(
                        out1.contains(required),
                        "uow output missing '{}' for {}",
                        required,
                        rel
                    );
                }
            }
        }

        // Offline reference execution with explicit mock receipts where quarantined.
        let trace = run_checked(
            &res,
            &reg,
            &RunOptions {
                allow_mock_receipts: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            trace.status, "COMPLETED",
            "{} trace held: {:?}",
            rel, trace.hold_code
        );
        assert!(trace.passive_invariance_verified);

        let trace2 = run_checked(
            &res,
            &reg,
            &RunOptions {
                allow_mock_receipts: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(trace.trace_sha256, trace2.trace_sha256);

        let explained = explain_trace(dag, &trace);
        assert!(explained.contains(&dag.scope));
        assert!(explained.contains("COMPLETED"));
    }
}

#[test]
fn schedule_timeline_map_app_executes_valid_and_rejects_travel_and_past_tamper() {
    let root = repo_root();
    let app_dir = root.join("examples/app_schedule_timeline");
    let reg = LexiconRegistry::with_builtins().unwrap();
    let src = fs::read_to_string(app_dir.join("timeline_app.ci")).unwrap();
    let checked = check_source(
        "examples/app_schedule_timeline/timeline_app.ci",
        &src,
        &reg,
        true,
    );
    assert!(checked.rubric.is_converged());

    let inputs = load_runtime_map(&app_dir.join("inputs.json"));

    // 1. Valid recurring event: expands 3 instances, checks feasible travel, preserves past digest.
    let valid_rec = load_runtime_map(&app_dir.join("receipt_valid_recurring.json"));
    let t_valid = run_checked(
        &checked,
        &reg,
        &RunOptions {
            inputs: inputs.clone(),
            receipts: valid_rec,
            allow_mock_receipts: false,
        },
    )
    .unwrap();
    assert_eq!(t_valid.status, "COMPLETED");
    assert!(t_valid.passive_invariance_verified);
    let cal = t_valid.emits.get("final_calendar").unwrap();
    if let RuntimeValue::Record(m) = cal {
        assert_eq!(m.get("past_count"), Some(&RuntimeValue::Int(3)));
        assert_eq!(m.get("future_count"), Some(&RuntimeValue::Int(6)));
        assert_eq!(m.get("total_events"), Some(&RuntimeValue::Int(9)));
    } else {
        panic!("expected final_calendar record");
    }
    let map = t_valid.emits.get("final_map").unwrap();
    if let RuntimeValue::Record(m) = map {
        assert_eq!(m.get("place_count"), Some(&RuntimeValue::Int(5)));
    } else {
        panic!("expected final_map record");
    }

    // 2. Travel conflict (alice clinic(2,8)->dock(12,5): Manhattan 13 > gap 5) -> HOLD_TRAVEL_INFEASIBLE.
    let conflict_rec = load_runtime_map(&app_dir.join("receipt_travel_conflict.json"));
    let t_conflict = run_checked(
        &checked,
        &reg,
        &RunOptions {
            inputs: inputs.clone(),
            receipts: conflict_rec,
            allow_mock_receipts: false,
        },
    )
    .unwrap();
    assert_eq!(t_conflict.status, "HELD");
    assert_eq!(
        t_conflict.hold_code.as_deref(),
        Some("HOLD_TRAVEL_INFEASIBLE")
    );
    assert!(t_conflict.passive_invariance_verified);

    // 3. Past event tamper (EV-001) -> HOLD_PAST_EVENT_IMMUTABLE.
    let tamper_rec = load_runtime_map(&app_dir.join("receipt_past_tamper.json"));
    let t_tamper = run_checked(
        &checked,
        &reg,
        &RunOptions {
            inputs,
            receipts: tamper_rec,
            allow_mock_receipts: false,
        },
    )
    .unwrap();
    assert_eq!(t_tamper.status, "HELD");
    assert_eq!(
        t_tamper.hold_code.as_deref(),
        Some("HOLD_PAST_EVENT_IMMUTABLE")
    );
    assert!(t_tamper.passive_invariance_verified);
}

#[test]
fn m5_compactor_folds_messy_schedule_request_into_0xff_cicode() {
    let root = repo_root();
    let app_dir = root.join("examples/app_schedule_timeline");
    let reg = LexiconRegistry::with_builtins().unwrap();
    let messy = fs::read_to_string(app_dir.join("messy_request.txt")).unwrap();

    // Without answers -> fail-closed HOLD_INQUIRY_REQUIRED.
    let held = compact_remarks(
        "messy_request.txt",
        &messy,
        &CompactOptions::default(),
        &reg,
    );
    assert_eq!(held.status, "HOLD_INQUIRY_REQUIRED");
    assert_eq!(held.domain, "schedule_map");
    assert!(held.remaining_inquiries.len() >= 5);

    // Load structured answers -> CONVERGED [0xFF] and executes end-to-end!
    let ans_json =
        parse_json(&fs::read_to_string(app_dir.join("compact_answers.json")).unwrap()).unwrap();
    let mut answers = BTreeMap::new();
    for (k, v) in ans_json.as_object().unwrap() {
        let s = match v {
            JsonValue::Str(x) => x.clone(),
            JsonValue::Int(n) => n.to_string(),
            JsonValue::Bool(b) => b.to_string(),
            o => o.to_canonical_string(),
        };
        answers.insert(k.clone(), s);
    }

    let ok = compact_remarks(
        "messy_request.txt",
        &messy,
        &CompactOptions {
            domain: None,
            remarks: vec!["Preserve past history immutably.".to_string()],
            answers,
        },
        &reg,
    );
    assert!(
        ok.is_converged(),
        "compactor failed: {:?}",
        ok.remaining_inquiries
    );
    let generated_src = ok.cicode_source.as_ref().unwrap();
    let rechecked = check_source("compacted.ci", generated_src, &reg, true);
    assert!(rechecked.rubric.is_converged());

    // Execute the compacted schedule program on the exact same inputs & valid recurring receipt!
    let inputs = load_runtime_map(&app_dir.join("inputs.json"));
    let valid_rec = load_runtime_map(&app_dir.join("receipt_valid_recurring.json"));
    let trace = run_checked(
        &rechecked,
        &reg,
        &RunOptions {
            inputs,
            receipts: valid_rec,
            allow_mock_receipts: false,
        },
    )
    .unwrap();
    assert_eq!(trace.status, "COMPLETED");
    assert!(trace.passive_invariance_verified);
}

#[test]
fn quarantine_fails_closed_without_recorded_receipt_and_succeeds_with_receipt() {
    let root = repo_root();
    let reg = LexiconRegistry::with_builtins().unwrap();
    let src = fs::read_to_string(root.join("examples/01_repo_patch_workflow.ci")).unwrap();
    let res = check_source("examples/01_repo_patch_workflow.ci", &src, &reg, true);
    assert!(res.rubric.is_converged());

    let held = run_checked(&res, &reg, &RunOptions::default()).unwrap();
    assert_eq!(held.status, "HELD");
    assert_eq!(
        held.hold_code.as_deref(),
        Some("HOLD_MISSING_QUARANTINE_RECEIPT")
    );

    let mut receipts = BTreeMap::new();
    let mut rec = BTreeMap::new();
    let mut patch_obj = BTreeMap::new();
    patch_obj.insert("outside_fence_count".to_string(), RuntimeValue::Int(0));
    rec.insert(
        "candidate_patch".to_string(),
        RuntimeValue::Record(patch_obj),
    );
    receipts.insert(
        "draft_change::propose".to_string(),
        RuntimeValue::Record(rec),
    );
    let ok = run_checked(
        &res,
        &reg,
        &RunOptions {
            receipts,
            ..RunOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ok.status, "COMPLETED");
    assert!(ok.passive_invariance_verified);
}

#[test]
fn all_fifteen_negative_controls_fail_closed_with_expected_code() {
    let root = repo_root();
    let reg = LexiconRegistry::with_builtins().unwrap();
    let nc_dir = root.join("tests/negative_controls");
    let mut entries: Vec<PathBuf> = fs::read_dir(&nc_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("ci"))
        .collect();
    entries.sort();
    assert_eq!(
        entries.len(),
        15,
        "expected all 15 negative controls nc01..nc15"
    );

    for path in entries {
        let src = fs::read_to_string(&path).unwrap();
        let expected = fs::read_to_string(path.with_extension("expect_error"))
            .unwrap()
            .trim()
            .to_string();
        let res = check_source(&path.to_string_lossy(), &src, &reg, true);
        assert!(
            !res.rubric.is_converged(),
            "negative control {} unexpectedly converged to 0xFF",
            path.display()
        );
        assert!(
            res.diagnostics.iter().any(|d| d.code == expected),
            "negative control {} expected diagnostic '{}', got {:?}",
            path.display(),
            expected,
            res.diagnostics.iter().map(|d| &d.code).collect::<Vec<_>>()
        );
    }
}

#[test]
fn decompiler_and_stratified_inquiry_gate_on_wishy_washy_fixture() {
    let root = repo_root();
    let reg = LexiconRegistry::with_builtins().unwrap();
    let prose = fs::read_to_string(root.join("tests/decompile/wishy_washy_prompt.txt")).unwrap();
    let rep = decompile_prompt("tests/decompile/wishy_washy_prompt.txt", &prose, &reg);

    assert!(!rep.rubric.is_converged());
    assert!(rep.hoisted_pronouns.contains(&"it".to_string()));
    assert!(rep.hoisted_pronouns.contains(&"everything".to_string()));
    assert!(rep.hoisted_weasel_terms.contains(&"carefully".to_string()));
    assert!(rep.hoisted_weasel_terms.contains(&"cleanly".to_string()));
    assert!(rep.hoisted_weasel_terms.contains(&"good".to_string()));
    assert!(
        rep.hoisted_unbounded_phrases
            .contains(&"keep trying".to_string())
    );
    assert!(rep.hoisted_floats.contains(&"0.95".to_string()));
    assert!(rep.inquiries.len() >= 5);

    let skel = check_source("skeleton.ci", &rep.suggested_cicode_skeleton, &reg, true);
    assert!(
        skel.rubric.is_converged(),
        "skeleton failed: {:?}",
        skel.diagnostics
    );
}

#[test]
fn digest_frozen_baseline_guard_and_blast_radius_slice() {
    let root = repo_root();
    let reg = LexiconRegistry::with_builtins().unwrap();
    let examples_dir = root.join("examples");
    let manifest = build_manifest(&examples_dir, &reg, true).unwrap();
    assert!(manifest.firewall_violations.is_empty());
    assert_eq!(manifest.files.len(), 5);

    let json_text = manifest.to_json().to_pretty_string();
    let parsed = CicodeManifest::from_json_str(&json_text).unwrap();
    assert!(verify_frozen_baseline(&parsed, &manifest).is_empty());

    let mut tampered = manifest.clone();
    for f in &mut tampered.files {
        if f.path.contains("02_q4_hinge_walk_audit.ci") {
            assert!(f.frozen);
            f.sha256 = "0".repeat(64);
        }
    }
    let violations = verify_frozen_baseline(&manifest, &tampered);
    assert_eq!(violations.len(), 1);
    assert!(violations[0].contains("02_q4_hinge_walk_audit.ci"));

    let bundle = slice_from_files(&manifest, &["02_q4_hinge_walk_audit.ci".to_string()], 2);
    assert_eq!(bundle.frozen_violations.len(), 1);
    assert_eq!(bundle.impacted_files.len(), 1);
}

#[test]
fn repository_policy_guard_zero_unsafe_zero_floats_zero_external_crates() {
    let root = repo_root();
    let crates_dir = root.join("crates");
    let mut rs_files = Vec::new();
    collect_rs(&crates_dir, &mut rs_files);
    assert!(rs_files.len() >= 17);

    for path in rs_files {
        let text = fs::read_to_string(&path).unwrap();
        if path.ends_with("integration_suite.rs") {
            continue;
        }
        assert!(
            !text.contains("unsafe {"),
            "forbidden unsafe block in {}",
            path.display()
        );
        assert!(
            !text.contains("f32") && !text.contains("f64"),
            "forbidden IEEE-754 float type in {}",
            path.display()
        );
    }

    let mut cargo_files = vec![root.join("Cargo.toml")];
    for entry in fs::read_dir(&crates_dir).unwrap() {
        let p = entry.unwrap().path().join("Cargo.toml");
        if p.exists() {
            cargo_files.push(p);
        }
    }
    for cf in cargo_files {
        let text = fs::read_to_string(&cf).unwrap();
        let mut in_deps = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_deps = t == "[dependencies]"
                    || t == "[dev-dependencies]"
                    || t == "[build-dependencies]";
                continue;
            }
            if in_deps && !t.is_empty() && !t.starts_with('#') {
                assert!(
                    t.contains("path = "),
                    "external crate dependency forbidden in {}: {}",
                    cf.display(),
                    t
                );
            }
        }
    }
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}
