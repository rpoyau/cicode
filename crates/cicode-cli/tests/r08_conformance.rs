use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use cicode_backends::jit::{JitAdmitRequest, JitConfig, JitSession};
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_core::sha256::sha256_hex;
use cicode_front::checker::check_source;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cicode-r08-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cicode_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cicode"))
}

fn find_jit_dec_bin() -> Option<PathBuf> {
    if let Ok(env_p) = std::env::var("AOD_DEC_BIN") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Some(p);
        }
    }
    let default_r08 =
        PathBuf::from("/home/antigravity/rpoyau/r08_swarm_delivery/aod_compiler/dec_r08");
    if default_r08.is_file() {
        return Some(default_r08);
    }
    let default_integrated =
        PathBuf::from("/home/antigravity/rpoyau/r04_swarm_delivery/toolchain/dec_integrated");
    if default_integrated.is_file() {
        return Some(default_integrated);
    }
    None
}

fn find_r08_request_root() -> Option<PathBuf> {
    let p = PathBuf::from(
        "/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/4d9716c0-ddc7-4283-8d2a-05194b4bbd24/scratch/r08_request",
    );
    if p.is_dir() { Some(p) } else { None }
}

fn find_delivery_root() -> Option<PathBuf> {
    let p = PathBuf::from("/home/antigravity/rpoyau/r08_swarm_delivery/cicode");
    if p.join("relational_cadence.ci").is_file() {
        Some(p)
    } else {
        None
    }
}

#[test]
fn compact_manual_byte_identical_expansion_lowering_source_map_and_custom_catalog() {
    let tmp = TempDirGuard::new("compact-manual");
    let m1_src = concat!(
        "use manual one.\n",
        "show exposed perimeter of adjacent squares before and after fold.\n",
        "show occupied area of adjacent squares before and after fold.\n"
    );
    let m2_src = concat!(
        "use manual two.\n",
        "show signed contact current of prepared neutral hydrogen isotopes over the first coupled round.\n",
        "show absolute contact burden of prepared neutral hydrogen isotopes over the first coupled round.\n"
    );

    // 1. Exact byte-identical expanded.ci, example.dec, and cicode.manual.source-map.v1 hashes!
    for (tag, src_txt, exp_ci_sha, exp_dec_sha, fn1, fn2) in [
        (
            "m1",
            m1_src,
            "0eb2074c0f28fc4168fedcf8d04173ed8ec4e7267c6262965d7e478fc7e607cd",
            "f8ab127fa996c5ca637f0dd4b69e3afb7cd343eb894faa916d436b48c0a96272",
            "show_exposed_perimeter",
            "show_occupied_area",
        ),
        (
            "m2",
            m2_src,
            "25f3cf9985ee1efca045ebd27272b98c93192f7dc7377452a87595134a43787f",
            "7f75bd9bd194b55601d9b99057e3b46cf1f1c08c2a35f3e28c63391aa913224b",
            "show_signed_contact_current",
            "show_absolute_contact_burden",
        ),
    ] {
        let in_ci = tmp.path().join(format!("{}_in.ci", tag));
        let out_dec = tmp.path().join(format!("{}_out.dec", tag));
        let out_exp = tmp.path().join(format!("{}_expanded.ci", tag));
        let out_map = tmp.path().join(format!("{}_map.json", tag));
        let out_dag = tmp.path().join(format!("{}_dag.json", tag));
        fs::write(&in_ci, src_txt).unwrap();

        let out = Command::new(cicode_bin())
            .args(["compile"])
            .arg(&in_ci)
            .args(["--target", "dec-native-manual", "-o"])
            .arg(&out_dec)
            .arg("--expanded-out")
            .arg(&out_exp)
            .arg("--source-map")
            .arg(&out_map)
            .arg("--emit-dag")
            .arg(&out_dag)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "compact compile failed for {}: {}",
            tag,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(sha256_hex(&fs::read(&out_exp).unwrap()), exp_ci_sha);
        assert_eq!(sha256_hex(&fs::read(&out_dec).unwrap()), exp_dec_sha);

        let map_json = parse_json(&fs::read_to_string(&out_map).unwrap()).unwrap();
        assert_eq!(
            map_json.get("schema").and_then(JsonValue::as_str),
            Some("cicode.manual.source-map.v1")
        );
        assert_eq!(
            map_json.get("expanded_ci_sha256").and_then(JsonValue::as_str),
            Some(exp_ci_sha)
        );
        assert_eq!(
            map_json.get("dec_sha256").and_then(JsonValue::as_str),
            Some(exp_dec_sha)
        );
        let dec_lines: Vec<String> = fs::read_to_string(&out_dec)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        let obs = map_json.get("observations").unwrap().as_array().unwrap();
        assert_eq!(obs.len(), 2);
        for (o, expected_fn) in obs.iter().zip([fn1, fn2]) {
            let gen_line = o.get("generated_line").unwrap().as_int().unwrap() as usize;
            assert!(dec_lines[gen_line - 1].ends_with(&format!("{}()", expected_fn)));
        }

        // Case/tab/CRLF normalization emits byte-identical D.E.C. while preserving distinct source_sha256!
        let respelled = src_txt
            .replace(' ', "\t")
            .to_uppercase()
            .replace('\n', "\r\n");
        let resp_ci = tmp.path().join(format!("{}_respelled.ci", tag));
        let resp_dec = tmp.path().join(format!("{}_respelled.dec", tag));
        let resp_map = tmp.path().join(format!("{}_respelled_map.json", tag));
        fs::write(&resp_ci, respelled).unwrap();
        let out_r = Command::new(cicode_bin())
            .args(["compile"])
            .arg(&resp_ci)
            .arg("-o")
            .arg(&resp_dec)
            .arg("--source-map")
            .arg(&resp_map)
            .output()
            .unwrap();
        assert!(out_r.status.success());
        assert_eq!(fs::read(&resp_dec).unwrap(), fs::read(&out_dec).unwrap());
        let rmap = parse_json(&fs::read_to_string(&resp_map).unwrap()).unwrap();
        assert_ne!(
            rmap.get("source_sha256"),
            map_json.get("source_sha256")
        );
    }

    // 2. Compositional custom catalog binding without adding any new sentence recognizer!
    let custom_cat = tmp.path().join("custom_catalog.json");
    fs::write(
        &custom_cat,
        r#"{
  "schema": "cicode.compact.catalog.v1",
  "domains": [
    {
      "name": "three",
      "scope_name": "manual_three",
      "setups": [
        {
          "subject": "hexagonal lattice cells",
          "interval": "across the second hinge sweep",
          "module": "manual_three_view",
          "binding": "aod.manual3.hex-lattice.sweep2"
        }
      ]
    }
  ],
  "measures": [
    {
      "phrase": "net boundary flux",
      "metric_id": "net_boundary_flux",
      "owner": "three",
      "operation": "show_net_boundary_flux",
      "unit": "signed flux unit"
    },
    {
      "phrase": "retained vertex count",
      "metric_id": "retained_vertex_count",
      "owner": "three",
      "operation": "show_retained_vertex_count",
      "unit": "vertex count"
    }
  ]
}
"#,
    )
    .unwrap();

    let custom_ci = tmp.path().join("custom.ci");
    let custom_dec = tmp.path().join("custom.dec");
    let custom_exp = tmp.path().join("custom_expanded.ci");
    fs::write(
        &custom_ci,
        "use manual three.\nshow retained vertex count of hexagonal lattice cells across the second hinge sweep.\nshow net boundary flux of hexagonal lattice cells across the second hinge sweep.\n",
    )
    .unwrap();

    let c_out = Command::new(cicode_bin())
        .args(["compile"])
        .arg(&custom_ci)
        .arg("--catalog")
        .arg(&custom_cat)
        .arg("-o")
        .arg(&custom_dec)
        .arg("--expanded-out")
        .arg(&custom_exp)
        .output()
        .unwrap();
    assert!(
        c_out.status.success(),
        "{}",
        String::from_utf8_lossy(&c_out.stderr)
    );
    let c_dec_txt = fs::read_to_string(&custom_dec).unwrap();
    assert!(c_dec_txt.contains("use local::manual_three_view:\n    show_retained_vertex_count, show_net_boundary_flux"));
    assert!(c_dec_txt.contains("let _observation_1 = show_retained_vertex_count()"));
    assert!(c_dec_txt.contains("let _observation_2 = show_net_boundary_flux()"));

    // 3. Atomic non-clobbering & separate-paths collision checks via CLI!
    let bad_ci = tmp.path().join("bad.ci");
    let guarded_dec = tmp.path().join("guarded.dec");
    let guarded_map = tmp.path().join("guarded_map.json");
    fs::write(&bad_ci, "use manual two.\nshow current.").unwrap();
    fs::write(&guarded_dec, "sentinel dec bytes").unwrap();
    fs::write(&guarded_map, "sentinel map bytes").unwrap();

    let fail_out = Command::new(cicode_bin())
        .args(["compile"])
        .arg(&bad_ci)
        .arg("-o")
        .arg(&guarded_dec)
        .arg("--source-map")
        .arg(&guarded_map)
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fail_out.stderr).contains(":2:6: syntax"));
    assert_eq!(fs::read_to_string(&guarded_dec).unwrap(), "sentinel dec bytes");
    assert_eq!(fs::read_to_string(&guarded_map).unwrap(), "sentinel map bytes");

    let col_out = Command::new(cicode_bin())
        .args(["compile"])
        .arg(&bad_ci)
        .arg("-o")
        .arg(&bad_ci)
        .output()
        .unwrap();
    assert_eq!(col_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&col_out.stderr).contains("separate paths"));
}

#[test]
fn foundational_null_infinity_typing_and_distinct_zero_categories() {
    let reg = LexiconRegistry::with_builtins().unwrap();

    // 1. All foundation spellings resolve to the same canonical semantic identity!
    let mut resolved_ids = Vec::new();
    for spelling in ["Null ≡ ∞", "𝒩 ≡ ∞ ≡ χ", "null_infinity"] {
        let src = format!(
            "use lexicon core\nfoundation {}\nscope s_ok frozen:\n    given immutable count net_current = 0\n    step check_zero:\n        verify net_current == 0 strictly\n        otherwise hold with HOLD_NONZERO\n    emit net_current\n    falsify when:\n        net_current != 0\n",
            spelling
        );
        let res = check_source("f.ci", &src, &reg, true);
        assert!(
            res.rubric.is_converged(),
            "spelling '{}' failed: {:?}",
            spelling,
            res.diagnostics
        );
        assert_eq!(res.program.foundations.len(), 1);
        resolved_ids.push((
            res.program.foundations[0].semantic_id.clone(),
            res.program.foundations[0].aod_id.clone(),
        ));
    }
    assert_eq!(resolved_ids[0].0, "afc.ax.null_infinity");
    assert_eq!(resolved_ids[0].1, "aod.main.null_presentation");
    assert_eq!(resolved_ids[0], resolved_ids[1]);
    assert_eq!(resolved_ids[1], resolved_ids[2]);

    // 2. Distinct zero/origin/scope tokens (`0`, `0_D`, `0_H`, `0000`, `00_8`, `B_0`) are accepted in their own categories
    //    and rejected on cross-category conflation!
    let distinct_ok = concat!(
        "use lexicon core\n",
        "use lexicon aod\n",
        "foundation 𝒩 ≡ ∞ ≡ χ\n",
        "scope distinct_zeros frozen:\n",
        "    given immutable count num_zero = 0\n",
        "    given immutable value fibre_dwell = 0_D\n",
        "    given immutable value hinge_zero = 0_H\n",
        "    given immutable q4 origin_v = 0000\n",
        "    given immutable addr8 first_anchor = 00_8\n",
        "    given immutable boundary base_scope = B_0\n",
        "    step check_self:\n",
        "        verify num_zero == 0 strictly\n",
        "        otherwise hold with HOLD_Z\n",
        "    emit num_zero, fibre_dwell, hinge_zero, origin_v, first_anchor, base_scope\n",
        "    falsify when:\n",
        "        num_zero != 0\n"
    );
    let ok_res = check_source("distinct.ci", distinct_ok, &reg, true);
    assert!(ok_res.rubric.is_converged(), "{:?}", ok_res.diagnostics);

    for bad_cmp in ["0 == 0_H", "0 == 0_D", "0000 == 00_8", "0_H == B_0"] {
        let bad_src = format!(
            "use lexicon core\nscope bad_cat frozen:\n    given immutable count z = 0\n    step s1:\n        verify {} strictly\n        otherwise hold with HOLD_CAT\n    emit z\n    falsify when:\n        z != 0\n",
            bad_cmp
        );
        let bres = check_source("bad_cat.ci", &bad_src, &reg, true);
        assert!(!bres.rubric.is_converged(), "accepted {}", bad_cmp);
        assert!(
            bres.diagnostics
                .iter()
                .any(|d| d.code == "OntologicalCategoryMismatch"),
            "missing OntologicalCategoryMismatch for {}: {:?}",
            bad_cmp,
            bres.diagnostics
        );
    }

    // 3. Reject every attempt to coerce `Null` / `∞` to `num`, `0`, array length, state ID, probability/ratio, or `inf`!
    let coercion_cases = [
        "given immutable count x = ∞",
        "given immutable ratio p = Null",
        "given immutable count len_n = ∞",
        "given immutable state s_id = Null",
        "given immutable window w = (0, ∞]",
        "given immutable value v = inf(1)",
    ];
    for premise_line in coercion_cases {
        let src = format!(
            "use lexicon core\nfoundation Null ≡ ∞\nscope bad_null frozen:\n    {}\n    given immutable count ok_z = 0\n    step s1:\n        verify ok_z == 0 strictly\n        otherwise hold with HOLD_Z\n    emit ok_z\n    falsify when:\n        ok_z != 0\n",
            premise_line
        );
        let bres = check_source("bad_null.ci", &src, &reg, true);
        assert!(!bres.rubric.is_converged(), "accepted '{}'", premise_line);
        assert!(
            bres.diagnostics
                .iter()
                .any(|d| d.code == "IllicitNullInfinityCoercion"),
            "expected IllicitNullInfinityCoercion for '{}', got {:?}",
            premise_line,
            bres.diagnostics
        );
    }
}

#[test]
fn compact_timeline_bip_recurrence_conformance_and_rebinding() {
    let tmp = TempDirGuard::new("timeline-bip");

    // 1. Canonical conformance case (`event 901`, `every 14 bips`, initial due `100`, observations `[100, 100, 114]`)
    let tl_1 = tmp.path().join("timeline_901.ci");
    fs::write(
        &tl_1,
        concat!(
            "use timeline primary_schedule.\n",
            "bind reference ref_clock.\n",
            "bind event 901 at due 100 on ref_clock.\n",
            "repeat event 901 every 14 bips.\n",
            "observe ref_clock at 100, 100, 114.\n"
        ),
    )
    .unwrap();

    let run1 = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&tl_1)
        .output()
        .unwrap();
    assert!(
        run1.status.success(),
        "{}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let trace1 = parse_json(&String::from_utf8(run1.stdout).unwrap()).unwrap();
    assert_eq!(trace1.get("status").and_then(JsonValue::as_str), Some("COMPLETED"));
    let transitions = trace1
        .get("emits")
        .unwrap()
        .get("schedule_out")
        .unwrap()
        .get("events")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(transitions.len(), 3);
    let expected_1 = [("emitted", 114), ("idle", 114), ("emitted", 128)];
    for (row, (exp_st, exp_due)) in transitions.iter().zip(expected_1) {
        assert_eq!(row.get("status").and_then(JsonValue::as_str), Some(exp_st));
        assert_eq!(
            row.get("successor_due").and_then(JsonValue::as_int),
            Some(exp_due)
        );
    }

    // 2. Rebinding event ID & stride in a second context (`event 404`, `due 25`, `every 7 bips`, `[24, 25, 31, 32]`)
    let tl_2 = tmp.path().join("timeline_404.ci");
    fs::write(
        &tl_2,
        concat!(
            "use timeline secondary_schedule.\n",
            "bind reference aux_clock.\n",
            "bind event 404 at due 25 on aux_clock.\n",
            "repeat event 404 every 7 bips.\n",
            "observe aux_clock at 24, 25, 31, 32.\n"
        ),
    )
    .unwrap();
    let run2 = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&tl_2)
        .output()
        .unwrap();
    assert!(run2.status.success());
    let trace2 = parse_json(&String::from_utf8(run2.stdout).unwrap()).unwrap();
    let trans2 = trace2
        .get("emits")
        .unwrap()
        .get("schedule_out")
        .unwrap()
        .get("events")
        .unwrap()
        .as_array()
        .unwrap();
    let expected_2 = [
        ("idle", 25),
        ("emitted", 32),
        ("idle", 32),
        ("emitted", 39),
    ];
    for (row, (exp_st, exp_due)) in trans2.iter().zip(expected_2) {
        assert_eq!(row.get("status").and_then(JsonValue::as_str), Some(exp_st));
        assert_eq!(
            row.get("successor_due").and_then(JsonValue::as_int),
            Some(exp_due)
        );
    }

    // 3. Negative controls: unresolved reference & fractional recurrence interval!
    let bad_ref = tmp.path().join("bad_ref.ci");
    fs::write(
        &bad_ref,
        "use timeline bad_ctx.\nbind event 901 at due 100 on missing_clock.\nrepeat event 901 every 14 bips.\n",
    )
    .unwrap();
    let out_bref = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&bad_ref)
        .output()
        .unwrap();
    assert!(!out_bref.status.success());
    assert!(String::from_utf8_lossy(&out_bref.stdout).contains("UnresolvedReference"));

    let bad_frac = tmp.path().join("bad_frac.ci");
    fs::write(
        &bad_frac,
        "use timeline bad_frac.\nbind reference ref_clock.\nbind event 901 at due 100 on ref_clock.\nrepeat event 901 every 14/3 bips.\n",
    )
    .unwrap();
    let out_bfrac = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&bad_frac)
        .output()
        .unwrap();
    assert!(!out_bfrac.status.success());
    assert!(String::from_utf8_lossy(&out_bfrac.stdout).contains("FractionalRecurrenceForbidden"));
}

#[test]
fn markov_lexicon_and_parameterized_full_state_q4_lowering() {
    let tmp = TempDirGuard::new("markov-lowering");

    // Exact target-language conformance program from `spec/CICODE.md:35-50`!
    let spec_prog = concat!(
        "use lexicon core\n",
        "use lexicon markov\n\n",
        "scope q4_four_moves frozen:\n",
        "    given immutable finite_model model\n",
        "    given immutable window cuts = (0, 4]\n\n",
        "    step propagate_window:\n",
        "        propagate model over cuts\n",
        "        yielding immutable distribution endpoint\n\n",
        "    emit endpoint\n\n",
        "    falsify when:\n",
        "        endpoint.total != 1\n"
    );
    let ci_base = tmp.path().join("q4_four_moves.ci");
    let dec_base = tmp.path().join("q4_four_moves.dec");
    fs::write(&ci_base, spec_prog).unwrap();

    let comp_base = Command::new(cicode_bin())
        .args(["compile"])
        .arg(&ci_base)
        .args(["--target", "dec-markov", "-o"])
        .arg(&dec_base)
        .output()
        .unwrap();
    assert!(
        comp_base.status.success(),
        "{}",
        String::from_utf8_lossy(&comp_base.stderr)
    );
    let dec_txt = fs::read_to_string(&dec_base).unwrap();
    assert!(dec_txt.contains("propagate_q4_full_state"));
    assert!(dec_txt.contains("let cut_hi = 4"));

    // Changing horizon (`(0, 4]` -> `(0, 5]`), `origin_vertex` (`0` -> `15`), or legal move law changes lowered D.E.C. & runtime state distribution!
    let ci_step5 = tmp.path().join("q4_five_moves.ci");
    fs::write(&ci_step5, spec_prog.replace("(0, 4]", "(0, 5]")).unwrap();
    let comp_5 = Command::new(cicode_bin())
        .args(["compile"])
        .arg(&ci_step5)
        .args(["--target", "dec-markov"])
        .output()
        .unwrap();
    assert!(comp_5.status.success());
    assert_ne!(comp_5.stdout, dec_txt.as_bytes());

    let run_base = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&ci_base)
        .output()
        .unwrap();
    assert!(run_base.status.success());
    let run_5 = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&ci_step5)
        .output()
        .unwrap();
    assert!(run_5.status.success());
    assert_ne!(run_base.stdout, run_5.stdout);

    if let (Some(dec_bin), Some(req_root)) = (find_jit_dec_bin(), find_r08_request_root()) {
        let aod_root = req_root.join("cicode/toolchain/aod");
        let aot_4 = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&ci_base)
            .output()
            .unwrap();
        assert!(aot_4.status.success(), "{}", String::from_utf8_lossy(&aot_4.stderr));
        let stdout_4 = String::from_utf8(aot_4.stdout).unwrap();
        assert!(stdout_4.contains("shell 0 1/9\n"));
        assert!(stdout_4.contains("shell 2 2/3\n"));
        assert!(stdout_4.contains("shell 4 2/9\n"));

        // Origin 15 flips shell 0 and shell 4 (`[2/9, 0, 2/3, 0, 1/9]`)!
        let ci_o15 = tmp.path().join("q4_origin15.ci");
        fs::write(
            &ci_o15,
            spec_prog.replace(
                "given immutable finite_model model",
                "given immutable finite_model model = \"incoming_axis_memory:origin=15\"",
            ),
        )
        .unwrap();
        let aot_o15 = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&ci_o15)
            .output()
            .unwrap();
        assert!(aot_o15.status.success());
        let stdout_o15 = String::from_utf8(aot_o15.stdout).unwrap();
        assert!(stdout_o15.contains("shell 0 2/9\n"));
        assert!(stdout_o15.contains("shell 4 1/9\n"));
        assert_ne!(stdout_o15, stdout_4);
    }
}

#[test]
fn main_declaration_export_import_and_mutation_invalidation() {
    let tmp = TempDirGuard::new("main-decl");
    let decl_path = tmp.path().join("relational_cadence.ci");
    let decl_src = concat!(
        "use lexicon core\n",
        "use lexicon aod\n\n",
        "declaration aod.main.cadence_ratio version 1:\n",
        "    owner repository \"rpoyau/aod\" commit \"ca1ba4bbe93942d7d0e4718abd57681b6146b2cb\" tree \"bf90eff00d97337445cdd827359b3681f1f7a1fc\"\n",
        "    source driver \"typst/main.typ\" unit \"typst/sections/06_wave_state_relational_time.typ\" blob \"d0a09a27f8d0bd1c830f5f0ffda174768f59d0e6\" sha256 \"03038a82f779d5ad0cff248e178163b973f17d4fb66108a8db7ce3c745227007\"\n",
        "    premises [\"eq:coupling-trace\", \"eq:wavelet-overlap-dedup\", \"eq:cadence-ratio\", \"eq:wavelet-reference-timing\"]\n",
        "    scope relational_cadence frozen:\n",
        "        given open immutable lineage compared_lineage\n",
        "        given open immutable lineage reference_lineage\n",
        "        given open immutable boundary boundary\n",
        "        given open immutable window window\n",
        "        given open immutable contact_history bound_contacts\n",
        "        given open immutable return_history compared_returns\n",
        "        given open immutable return_history reference_returns\n",
        "        given open immutable cadence_profile profile\n",
        "        step verify_distinct_lineages:\n",
        "            verify compared_lineage != reference_lineage strictly\n",
        "            otherwise hold with HOLD_ALIASED_LINEAGE\n",
        "        step verify_half_open_window after verify_distinct_lineages:\n",
        "            verify window.start < window.end strictly\n",
        "            otherwise hold with HOLD_INVALID_WINDOW\n",
        "        step compute_cadence after verify_half_open_window:\n",
        "            evaluate_cadence compared_lineage relative_to reference_lineage at boundary over window with bound_contacts under profile\n",
        "            yielding immutable cadence_outcome cadence_result\n",
        "        emit cadence_result\n",
        "        falsify when:\n",
        "            compared_lineage == reference_lineage\n",
        "            window.start >= window.end\n"
    );
    fs::write(&decl_path, decl_src).unwrap();

    let exp_out = Command::new(cicode_bin())
        .args(["declare-export"])
        .arg(&decl_path)
        .output()
        .unwrap();
    assert!(exp_out.status.success(), "{}", String::from_utf8_lossy(&exp_out.stderr));
    let desc = parse_json(&String::from_utf8(exp_out.stdout).unwrap()).unwrap();
    let decl_sha = desc
        .get("declaration_sha256")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    assert_eq!(decl_sha.len(), 64);

    // Valid consumer instantiating all 8 open roles converges!
    let consumer_src = format!(
        concat!(
            "use lexicon core\n",
            "use lexicon aod\n",
            "use declaration aod.main.cadence_ratio from \"relational_cadence.ci\" sha256 \"{}\"\n",
            "scope consumer_ok frozen:\n",
            "    given immutable lineage compared_lineage = 1\n",
            "    given immutable lineage reference_lineage = 2\n",
            "    given immutable boundary boundary = \"B_12\"\n",
            "    given immutable window window = (0, 100]\n",
            "    given immutable contact_history bound_contacts = [1, 2]\n",
            "    given immutable return_history compared_returns = [14, 30, 50]\n",
            "    given immutable return_history reference_returns = [10, 20]\n",
            "    given immutable cadence_profile profile = \"coupled_wavelet_reference\"\n",
            "    step verify_lin:\n",
            "        verify compared_lineage != reference_lineage strictly\n",
            "        otherwise hold with HOLD_ALIASED_LINEAGE\n",
            "    step s1 after verify_lin:\n",
            "        evaluate_cadence compared_lineage relative_to reference_lineage at boundary over window with bound_contacts under profile\n",
            "        yielding immutable cadence_outcome out\n",
            "    emit out\n",
            "    falsify when:\n",
            "        compared_lineage == reference_lineage\n"
        ),
        decl_sha
    );
    let cons_path = tmp.path().join("consumer.ci");
    fs::write(&cons_path, &consumer_src).unwrap();
    let chk_ok = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&cons_path)
        .output()
        .unwrap();
    assert!(chk_ok.status.success(), "{}", String::from_utf8_lossy(&chk_ok.stdout));

    // Omitting an open role (`profile`) fails with `MissingDeclarationRole`!
    let missing_role = tmp.path().join("missing_role.ci");
    fs::write(
        &missing_role,
        consumer_src.replace(
            "    given immutable cadence_profile profile = \"coupled_wavelet_reference\"\n",
            "",
        ),
    )
    .unwrap();
    let chk_miss = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&missing_role)
        .output()
        .unwrap();
    assert!(!chk_miss.status.success());
    assert!(String::from_utf8_lossy(&chk_miss.stdout).contains("MissingDeclarationRole"));

    // Mutating a condition (`window.start < window.end` -> `window.start <= window.end`) behind UNCHANGED labels invalidates `declaration_sha256` and rejects consumer import!
    fs::write(
        &decl_path,
        decl_src.replace("window.start < window.end", "window.start <= window.end"),
    )
    .unwrap();
    let chk_mut = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&cons_path)
        .output()
        .unwrap();
    assert!(!chk_mut.status.success());
    assert!(String::from_utf8_lossy(&chk_mut.stdout).contains("DeclarationDigestMismatch"));

    // Also verify the authored delivery consumers if present!
    if let (Some(deliv), Some(dec_bin), Some(req_root)) = (
        find_delivery_root(),
        find_jit_dec_bin(),
        find_r08_request_root(),
    ) {
        let aod_root = req_root.join("cicode/toolchain/aod");
        for sub in ["manual_i", "manual_ii"] {
            let ci = deliv.join("manual_imports").join(sub).join("cadence_import.ci");
            let r = Command::new(cicode_bin())
                .args(["run", "--backend", "dec-aot", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg(&ci)
                .output()
                .unwrap();
            assert!(r.status.success(), "{} failed: {}", sub, String::from_utf8_lossy(&r.stderr));
        }
    }
}

#[test]
fn jit_session_library_api_and_cli_conformance() {
    let tmp = TempDirGuard::new("jit-conformance");
    let cache_dir = tmp.path().join("jit_cache");

    // 1. Unavailable backend rejection (missing binary AND AOT-only binary) — NEVER falls back to AOT!
    let missing_ev = tmp.path().join("missing_backend.jsonl");
    let err_missing = JitSession::open(JitConfig {
        dec_bin: Some(tmp.path().join("nonexistent_dec")),
        cache_dir: cache_dir.clone(),
        evidence_path: Some(missing_ev.clone()),
        ..JitConfig::default()
    })
    .err()
    .expect("missing backend must fail");
    assert_eq!(err_missing.phase, "dispatch");
    assert_eq!(err_missing.code, "dispatch_unavailable");
    assert_eq!(err_missing.exit_code, 70);

    // Unwritable evidence destination rejection (`evidence / evidence_io`, exit 73)!
    let err_ev = JitSession::open(JitConfig {
        dec_bin: Some(tmp.path().join("nonexistent_dec")),
        cache_dir: cache_dir.clone(),
        evidence_path: Some(tmp.path().join("no_such_dir").join("ev.jsonl")),
        ..JitConfig::default()
    })
    .err()
    .expect("unwritable evidence path must fail");
    assert_eq!(err_ev.phase, "evidence");
    assert_eq!(err_ev.code, "evidence_io");
    assert_eq!(err_ev.exit_code, 73);

    if let Some(req_root) = find_r08_request_root() {
        let aot_only_bin = req_root.join("cicode/toolchain/dec-linux-x86_64");
        if aot_only_bin.is_file() {
            let err_aot_only = JitSession::open(JitConfig {
                dec_bin: Some(aot_only_bin),
                cache_dir: cache_dir.clone(),
                ..JitConfig::default()
            })
            .err()
            .expect("AOT-only dec binary must be rejected by JitSession");
            assert_eq!(err_aot_only.phase, "dispatch");
            assert_eq!(err_aot_only.code, "dispatch_unavailable");
            assert_eq!(err_aot_only.exit_code, 70);
        }
    }

    let (Some(dec_bin), Some(req_root)) = (find_jit_dec_bin(), find_r08_request_root()) else {
        return;
    };
    let aod_root = req_root.join("cicode/toolchain/aod");

    // Author a pure-num CICode unit with `when ... otherwise` guard, bounded `for each` loop, and local `.dec` adapter!
    let adapter_dec = tmp.path().join("scale_adapter.dec");
    fs::write(
        &adapter_dec,
        "dec apply_bonus(v: num) -> num:\n    v + 10\n",
    )
    .unwrap();

    let unit_ci = tmp.path().join("guarded_loop_unit.ci");
    let base_unit_src = concat!(
        "use lexicon core\n\n",
        "scope guarded_loop frozen:\n",
        "    given immutable value adapter_entry = \"local::scale_adapter::apply_bonus\"\n",
        "    given immutable count x = 3\n\n",
        "    step check_input:\n",
        "        verify x >= 0 strictly\n",
        "        otherwise hold with HOLD_NEG_INPUT\n\n",
        "    step branch_guard after check_input:\n",
        "        when x > 5:\n",
        "            compute x * 2 from x * 2\n",
        "            yielding immutable count branched\n",
        "        otherwise:\n",
        "            compute x + 1 from x + 1\n",
        "            yielding immutable count branched\n\n",
        "    step sum_loop after branch_guard:\n",
        "        for each count item over bounded [1, 2, 3] at most 3:\n",
        "            compute item from item\n",
        "            yielding immutable count loop_sum\n\n",
        "    step apply_ext after sum_loop:\n",
        "        compute apply_bonus(branched + loop_sum) from apply_bonus(branched + loop_sum)\n",
        "        yielding immutable count total_out\n\n",
        "    emit total_out\n\n",
        "    falsify when:\n",
        "        total_out < 0\n"
    );
    fs::write(&unit_ci, base_unit_src).unwrap();

    // 2. Session 1: Cold miss -> warm hit + 2nd distinct unit with different operand (`x=8`) in the SAME session!
    let sess1_ev = tmp.path().join("session1.jsonl");
    let mut sess1 = JitSession::open(JitConfig {
        dec_bin: Some(dec_bin.clone()),
        aod_root: Some(aod_root.clone()),
        cache_dir: cache_dir.clone(),
        evidence_path: Some(sess1_ev.clone()),
        ..JitConfig::default()
    })
    .unwrap();

    let h_a = sess1.admit(&unit_ci).unwrap();
    let mut req_b = JitAdmitRequest::new(&unit_ci);
    req_b.operands.insert("x".to_string(), "8".to_string());
    let h_b = sess1.admit_with_options(&req_b).unwrap();
    assert_ne!(h_a.unit_id(), h_b.unit_id(), "different specialization operands must produce distinct unit_id");

    // Cold call on h_a (default x=3 -> branched=4, loop_sum=6, apply_bonus=20)
    let r1 = sess1.invoke(&h_a, &[]).unwrap();
    assert_eq!(r1.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&r1.stdout).trim(), "20");
    assert_eq!(r1.entry_count, 1);

    // Warm call on h_a with runtime CLI arg `-- 7` (x=7 > 5 -> branched=14, loop_sum=6, apply_bonus=30 — proves native code is RE-ENTERED on warm hit, NOT cached stdout!)
    let r2 = sess1.invoke(&h_a, &["7".to_string()]).unwrap();
    assert_eq!(r2.cache_status, "hit");
    assert_eq!(String::from_utf8_lossy(&r2.stdout).trim(), "30");
    assert_eq!(r2.code_sha256, r1.code_sha256);
    assert_eq!(r2.entry_count, 2);

    // Call 2nd admitted unit h_b (specialized x=8 > 5 -> branched=16, loop_sum=6, apply_bonus=32)
    let r3 = sess1.invoke(&h_b, &[]).unwrap();
    assert_eq!(r3.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&r3.stdout).trim(), "32");
    assert_ne!(r3.code_sha256, r1.code_sha256);
    assert_eq!(r3.entry_count, 3);
    assert_eq!(r3.return_count, 3);

    sess1.close().unwrap();
    assert!(sess1.is_closed());

    // Closed-handle rejection!
    let closed_err = sess1.invoke(&h_a, &[]).unwrap_err();
    assert_eq!(closed_err.phase, "dispatch");
    assert_eq!(closed_err.code, "invalid_handle");
    assert_eq!(closed_err.exit_code, 66);

    // 3. Session 2: Cross-session foreign handle rejection + persistent warm hit + guard/loop/adapter mutation invalidation!
    let mut sess2 = JitSession::open(JitConfig {
        dec_bin: Some(dec_bin.clone()),
        aod_root: Some(aod_root.clone()),
        cache_dir: cache_dir.clone(),
        ..JitConfig::default()
    })
    .unwrap();
    let foreign_err = sess2.invoke(&h_a, &[]).unwrap_err();
    assert_eq!(foreign_err.phase, "dispatch");
    assert_eq!(foreign_err.code, "invalid_handle");
    assert_eq!(foreign_err.exit_code, 66);

    let mut sess3 = JitSession::open(JitConfig {
        dec_bin: Some(dec_bin.clone()),
        aod_root: Some(aod_root.clone()),
        cache_dir: cache_dir.clone(),
        ..JitConfig::default()
    })
    .unwrap();
    let h_warm = sess3.admit(&unit_ci).unwrap();
    assert_eq!(h_warm.unit_id(), h_a.unit_id());
    let rw = sess3.invoke(&h_warm, &[]).unwrap();
    assert_eq!(rw.cache_status, "hit");
    assert_eq!(String::from_utf8_lossy(&rw.stdout).trim(), "20");

    // Mutate guard (`when x > 5:` -> `when x > 1:`) -> MUST invalidate cache (`miss`) and change result (`3*2 + 6 + 10 = 22`)!
    fs::write(&unit_ci, base_unit_src.replace("when x > 5:", "when x > 1:")).unwrap();
    let h_guard = sess3.admit(&unit_ci).unwrap();
    assert_ne!(h_guard.unit_id(), h_a.unit_id(), "guard mutation must change unit_id");
    let rg = sess3.invoke(&h_guard, &[]).unwrap();
    assert_eq!(rg.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&rg.stdout).trim(), "22");

    // Mutate loop (`[1, 2, 3] at most 3` -> `[1, 2, 3, 4] at most 4`) -> MUST invalidate cache (`miss`) and change result (`22 + 4 = 26`)!
    fs::write(
        &unit_ci,
        base_unit_src
            .replace("when x > 5:", "when x > 1:")
            .replace("[1, 2, 3] at most 3", "[1, 2, 3, 4] at most 4"),
    )
    .unwrap();
    let h_loop = sess3.admit(&unit_ci).unwrap();
    assert_ne!(h_loop.unit_id(), h_guard.unit_id(), "loop mutation must change unit_id");
    let rl = sess3.invoke(&h_loop, &[]).unwrap();
    assert_eq!(rl.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&rl.stdout).trim(), "26");

    // Mutate `.dec` adapter (`v + 10` -> `v + 100`) -> MUST invalidate cache (`miss`) and change result (`6 + 10 + 100 = 116`)!
    fs::write(&adapter_dec, "dec apply_bonus(v: num) -> num:\n    v + 100\n").unwrap();
    let h_adap = sess3.admit(&unit_ci).unwrap();
    assert_ne!(h_adap.unit_id(), h_loop.unit_id(), "adapter mutation must change unit_id");
    let ra = sess3.invoke(&h_adap, &[]).unwrap();
    assert_eq!(ra.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&ra.stdout).trim(), "116");
    sess3.close().unwrap();

    // 4. Manual I & Manual II AOT vs JIT byte-identical stdout parity!
    for (name, dir_rel, extra_deps) in [
        ("manual_i", "cicode/manual_i", false),
        ("manual_ii", "cicode/manual_ii", true),
    ] {
        let ex_dir = req_root.join(dir_rel);
        let stage = tmp.path().join(format!("stage_{}", name));
        fs::create_dir_all(&stage).unwrap();
        let view_name = if extra_deps {
            "manual_two_view.dec"
        } else {
            "manual_one_view.dec"
        };
        fs::copy(ex_dir.join(view_name), stage.join(view_name)).unwrap();
        if extra_deps {
            for dep in ["calculus.dec", "roster_1_118.dec"] {
                fs::copy(
                    req_root
                        .join("cicode/toolchain/aod-manual-volume-2/manual2/dec")
                        .join(dep),
                    stage.join(dep),
                )
                .unwrap();
            }
        }
        let expected_stdout = fs::read(ex_dir.join("expected.stdout")).unwrap();
        let ci_file = ex_dir.join("example.ci");
        let jit_ev = tmp.path().join(format!("{}_jit.jsonl", name));

        let aot_run = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--stage-dir")
            .arg(&stage)
            .arg(&ci_file)
            .output()
            .unwrap();
        assert!(aot_run.status.success(), "{}", String::from_utf8_lossy(&aot_run.stderr));
        assert_eq!(aot_run.stdout, expected_stdout);

        let jit_run = Command::new(cicode_bin())
            .args(["jit", "--target", "dec-native-manual", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--stage-dir")
            .arg(&stage)
            .arg("--evidence")
            .arg(&jit_ev)
            .arg(&ci_file)
            .output()
            .unwrap();
        assert!(jit_run.status.success(), "{}", String::from_utf8_lossy(&jit_run.stderr));
        assert_eq!(jit_run.stdout, expected_stdout);
    }
}

#[test]
fn analyze_and_compare_full_state_before_shell_projection() {
    let tmp = TempDirGuard::new("analyze-compare");
    let setup_json = r#"{
  "r05_q4": {
    "model": "four-bit cube with single-axis flips",
    "axes": [0, 1, 2, 3],
    "origin_vertex": 0,
    "initial_incoming_axis": null,
    "window_steps": [0, 4],
    "cases": {
      "incoming_axis_memory": "exclude immediate reversal",
      "immediate_reversal_control": "allow immediate reversal"
    },
    "path_law": "uniform over admissible axes at every step",
    "observable": "Hamming weight of the final vertex",
    "shell_order": [0, 1, 2, 3, 4]
  },
  "r07_current": {
    "model": "conditional coupled-preparation first round",
    "support": "ordered cyclic ring",
    "rings": {
      "1H": ["p", "e"],
      "2H": ["p", "n", "e"],
      "3H": ["p", "n", "n", "e"]
    },
    "duration_by_carrier": {
      "p": 61,
      "n": 137,
      "e": 9
    },
    "initial_orientation_response": 0,
    "initial_reflection_memory": 0,
    "commit_offset": "r[i] * (r[i] + r[previous])",
    "orientation_law": "independent signs on the carriers",
    "sign_masses": {
      "-1": "1/2",
      "+1": "1/2"
    },
    "observable": "sum -sign[i] * r[i] where offset[i] < offset[next]",
    "boundary": "periodic ring index i + 1 mod K",
    "window": "round 0 only"
  }
}
"#;
    let setup_path = tmp.path().join("shared_setup.json");
    fs::write(&setup_path, setup_json).unwrap();

    // 1. `cicode analyze --contract aod.markov.fixture.v1`
    let fix_out = tmp.path().join("fixture_out.json");
    let fix_rec = tmp.path().join("fixture_receipt.json");
    let an_out = Command::new(cicode_bin())
        .args(["analyze", "--setup"])
        .arg(&setup_path)
        .args(["--contract", "aod.markov.fixture.v1", "--output"])
        .arg(&fix_out)
        .arg("--receipt")
        .arg(&fix_rec)
        .output()
        .unwrap();
    assert!(an_out.status.success(), "{}", String::from_utf8_lossy(&an_out.stderr));
    let fix_doc = parse_json(&fs::read_to_string(&fix_out).unwrap()).unwrap();
    let tv = fix_doc.get("q4_memory_adjacent_step_tv").unwrap().as_array().unwrap();
    assert_eq!(tv[0].get("value").and_then(JsonValue::as_str), Some("25/432"));
    assert_eq!(tv[1].get("value").and_then(JsonValue::as_str), Some("871/314928"));

    if let Some(req_root) = find_r08_request_root() {
        let pinned_fix = parse_json(
            &fs::read_to_string(req_root.join("fixtures/markov_example.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(fix_doc.get("cases"), pinned_fix.get("cases"));
        assert_eq!(
            fix_doc.get("q4_memory_adjacent_step_tv"),
            pinned_fix.get("q4_memory_adjacent_step_tv")
        );
    }

    // 2. Challenge setup: doubling carrier durations (`122, 274, 18`) quadruples variance (`[81, 3802, 22571]` -> `[324, 15208, 90284]`)!
    let setup_2x = tmp.path().join("setup_2x.json");
    let out_2x = tmp.path().join("out_2x.json");
    fs::write(
        &setup_2x,
        setup_json
            .replace("\"p\": 61", "\"p\": 122")
            .replace("\"n\": 137", "\"n\": 274")
            .replace("\"e\": 9", "\"e\": 18"),
    )
    .unwrap();
    let an_2x = Command::new(cicode_bin())
        .args(["analyze", "--setup"])
        .arg(&setup_2x)
        .args(["--contract", "aod.markov.fixture.v1", "--output"])
        .arg(&out_2x)
        .output()
        .unwrap();
    assert!(an_2x.status.success());
    let doc_2x = parse_json(&fs::read_to_string(&out_2x).unwrap()).unwrap();
    let cases_2x = doc_2x.get("cases").unwrap().as_array().unwrap();
    assert_eq!(cases_2x[2].get("variance").and_then(JsonValue::as_str), Some("324"));
    assert_eq!(cases_2x[3].get("variance").and_then(JsonValue::as_str), Some("15208"));
    assert_eq!(cases_2x[4].get("variance").and_then(JsonValue::as_str), Some("90284"));

    // 3. `aod.markov.empirical.v1`: delimiter collision safety + `"undefined"` unobserved conditioning row + leakage rejection!
    let emp_setup = tmp.path().join("emp_setup.json");
    let emp_out = tmp.path().join("emp_out.json");
    fs::write(
        &emp_setup,
        r#"{
  "support_type": "str",
  "support": ["a,b", "c", "a", "b,c"],
  "memory_depth": 2,
  "train_histories": [
    {"id": "tr1", "events": ["a,b", "c", "a"]},
    {"id": "tr2", "events": ["a", "b,c", "c"]}
  ],
  "held_out_histories": [
    {"id": "ho1", "events": ["a,b", "c", "a"]}
  ],
  "query_states": [
    ["c", "c"]
  ]
}
"#,
    )
    .unwrap();
    let an_emp = Command::new(cicode_bin())
        .args(["analyze", "--setup"])
        .arg(&emp_setup)
        .args(["--contract", "aod.markov.empirical.v1", "--output"])
        .arg(&emp_out)
        .output()
        .unwrap();
    assert!(an_emp.status.success(), "{}", String::from_utf8_lossy(&an_emp.stderr));
    let emp_doc = parse_json(&fs::read_to_string(&emp_out).unwrap()).unwrap();
    let rows = emp_doc.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows.len(), 3, "['a,b','c'], ['a','b,c'], and unobserved ['c','c'] must remain 3 distinct rows");
    assert!(rows.iter().any(|r| r.get("row_status").and_then(JsonValue::as_str) == Some("undefined")));

    // 4. `cicode compare`: Full-labelled-state comparison BEFORE shell projection!
    let full_left = tmp.path().join("full_left.json");
    let an_full = Command::new(cicode_bin())
        .args(["analyze", "--setup"])
        .arg(&setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "--output"])
        .arg(&full_left)
        .output()
        .unwrap();
    assert!(an_full.status.success());

    let ci_prog = tmp.path().join("q4_compare.ci");
    fs::write(
        &ci_prog,
        "use lexicon core\nuse lexicon markov\nscope q4_four_moves frozen:\n    given immutable finite_model model\n    given immutable window cuts = (0, 4]\n    step p:\n        propagate model over cuts\n        yielding immutable distribution endpoint\n    emit endpoint\n    falsify when:\n        endpoint.total != 1\n",
    )
    .unwrap();

    // Positive comparison: identical full-state laws pass!
    let cmp_ok = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&setup_path)
        .arg("--left")
        .arg(&full_left)
        .arg("--right")
        .arg(&full_left)
        .arg("--ci")
        .arg(&ci_prog)
        .output()
        .unwrap();
    assert!(cmp_ok.status.success(), "{}", String::from_utf8_lossy(&cmp_ok.stderr));

    // Negative control: swap mass between two weight-2 states `(3, 0)` and `(3, 2)` inside the SAME Hamming shell 2!
    // All 5 shell sums `[1/9, 0, 2/3, 0, 2/9]` stay 100% IDENTICAL, yet `cicode compare` MUST FAIL on `full_labelled_state`!
    let mut corrupted = parse_json(&fs::read_to_string(&full_left).unwrap()).unwrap();
    if let Some(JsonValue::Object(root_map)) = Some(&mut corrupted) {
        if let Some(JsonValue::Array(cases)) = root_map.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(states)) = c0.get_mut("states") {
                    // Find two weight-2 states (e.g. vertex 3 has Hamming weight 2: slots with incoming_axis 0 vs 2)
                    let idx_a = states
                        .iter()
                        .position(|s| {
                            s.get("vertex").and_then(JsonValue::as_int) == Some(3)
                                && s.get("incoming_axis").and_then(JsonValue::as_int) == Some(0)
                        })
                        .unwrap();
                    let idx_b = states
                        .iter()
                        .position(|s| {
                            s.get("vertex").and_then(JsonValue::as_int) == Some(3)
                                && s.get("incoming_axis").and_then(JsonValue::as_int) == Some(2)
                        })
                        .unwrap();
                    let ma = states[idx_a].get("mass").cloned().unwrap();
                    let mb = states[idx_b].get("mass").cloned().unwrap();
                    assert_ne!(ma, mb, "chosen same-shell states must have unequal mass");
                    if let JsonValue::Object(sa) = &mut states[idx_a] {
                        sa.insert("mass".to_string(), mb);
                    }
                    if let JsonValue::Object(sb) = &mut states[idx_b] {
                        sb.insert("mass".to_string(), ma);
                    }
                }
            }
        }
    }
    let swapped_right = tmp.path().join("full_swapped_same_shell.json");
    let cmp_rep_path = tmp.path().join("compare_report.json");
    fs::write(
        &swapped_right,
        format!("{}\n", corrupted.to_pretty_string()),
    )
    .unwrap();

    let cmp_fail = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&setup_path)
        .arg("--left")
        .arg(&full_left)
        .arg("--right")
        .arg(&swapped_right)
        .arg("--ci")
        .arg(&ci_prog)
        .arg("-o")
        .arg(&cmp_rep_path)
        .output()
        .unwrap();
    assert!(!cmp_fail.status.success(), "same-shell state swap must fail cicode compare");
    let rep_doc = parse_json(&fs::read_to_string(&cmp_rep_path).unwrap()).unwrap();
    assert_eq!(rep_doc.get("passed").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(rep_doc.get("shells_equal").and_then(JsonValue::as_bool), Some(true));
    let diff = rep_doc.get("first_difference").unwrap();
    assert_eq!(
        diff.get("comparison_stage").and_then(JsonValue::as_str),
        Some("full_labelled_state")
    );
    assert_eq!(diff.get("label").and_then(JsonValue::as_str), Some("(3,0)"));
    assert!(diff.get("source_span").unwrap().get("line").is_some());
}
