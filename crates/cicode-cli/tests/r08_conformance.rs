use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use cicode_backends::jit::{JIT_ABI_V1, JIT_EVENTS_SCHEMA, JitAdmitRequest, JitConfig, JitSession};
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

fn require_live_jit() -> bool {
    std::env::var("CICODE_REQUIRE_DEC_JIT").ok().as_deref() == Some("1")
}

fn require_manual2() -> bool {
    std::env::var("CICODE_REQUIRE_MANUAL2").ok().as_deref() == Some("1")
}

fn find_aod_root() -> Option<PathBuf> {
    for var in ["CICODE_AOD_ROOT", "AOD_ROOT"] {
        if let Ok(env_p) = std::env::var(var) {
            if !env_p.trim().is_empty() {
                let p = PathBuf::from(env_p);
                if p.join("dec/src/dec.dec").is_file() {
                    return Some(fs::canonicalize(&p).unwrap_or(p));
                }
                return None;
            }
        }
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../aod");
    if sibling.join("dec/src/dec.dec").is_file() {
        return Some(fs::canonicalize(&sibling).unwrap_or(sibling));
    }
    None
}

fn find_manual2_root() -> Option<PathBuf> {
    for var in ["CICODE_MANUAL2_ROOT", "AOD_MANUAL2_ROOT"] {
        if let Ok(env_p) = std::env::var(var) {
            if !env_p.trim().is_empty() {
                let p = PathBuf::from(env_p);
                if p.join("manual2/dec/calculus.dec").is_file() {
                    return Some(fs::canonicalize(&p).unwrap_or(p));
                }
                return None;
            }
        }
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../aod-manual-volume-2");
    if sibling.join("manual2/dec/calculus.dec").is_file() {
        return Some(fs::canonicalize(&sibling).unwrap_or(sibling));
    }
    None
}

fn find_jit_dec_bin() -> Option<PathBuf> {
    for var in ["CICODE_DEC_BIN", "AOD_DEC_BIN", "DEC_BIN"] {
        if let Ok(env_p) = std::env::var(var) {
            if env_p.trim().is_empty() {
                return None;
            }
            let p = PathBuf::from(env_p);
            if p.is_file() {
                return Some(fs::canonicalize(&p).unwrap_or(p));
            }
            return None;
        }
    }
    let fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../aod/_build/bin/dec");
    if fallback.is_file() {
        return Some(fs::canonicalize(&fallback).unwrap_or(fallback));
    }
    None
}

fn find_markov_bin(scratch_dir: &Path) -> Option<PathBuf> {
    for var in ["CICODE_MARKOV_BIN", "AOD_MARKOV_BIN"] {
        if let Ok(env_p) = std::env::var(var) {
            if !env_p.trim().is_empty() {
                let p = PathBuf::from(env_p);
                if p.is_file() {
                    return Some(fs::canonicalize(&p).unwrap_or(p));
                }
                return None;
            }
        }
    }
    let explicit_aod = std::env::var("CICODE_AOD_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("AOD_ROOT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })?;
    let manifest = PathBuf::from(explicit_aod).join("markov/Cargo.toml");
    if !manifest.is_file() {
        return None;
    }
    let target_dir = scratch_dir.join("markov_ref_target");
    let build = Command::new("cargo")
        .args(["build", "--offline", "--manifest-path"])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .ok()?;
    if !build.status.success() {
        if require_live_jit() {
            panic!(
                "failed to build markov_ref from {}: {}",
                manifest.display(),
                String::from_utf8_lossy(&build.stderr)
            );
        }
        return None;
    }
    let bin = target_dir.join("debug/markov_ref");
    bin.is_file().then_some(bin)
}

fn live_jit_env() -> Option<(PathBuf, PathBuf)> {
    let dec_bin = find_jit_dec_bin();
    let aod_root = find_aod_root();
    if require_live_jit() {
        if dec_bin.is_none() {
            panic!(
                "CICODE_REQUIRE_DEC_JIT=1 set, but no D.E.C. binary found via CICODE_DEC_BIN, AOD_DEC_BIN, or ../../../aod/_build/bin/dec"
            );
        }
        if aod_root.is_none() {
            panic!(
                "CICODE_REQUIRE_DEC_JIT=1 set, but no AOD root found via CICODE_AOD_ROOT, AOD_ROOT, or ../../../aod (missing dec/src/dec.dec)"
            );
        }
        if require_manual2() && find_manual2_root().is_none() {
            panic!(
                "CICODE_REQUIRE_MANUAL2=1 set, but no Manual II root found via CICODE_MANUAL2_ROOT, AOD_MANUAL2_ROOT, or ../../../aod-manual-volume-2"
            );
        }
    }
    dec_bin.zip(aod_root)
}

fn live_manual2_root() -> Option<PathBuf> {
    let m2 = find_manual2_root();
    if m2.is_none()
        && (require_manual2()
            || (require_live_jit()
                && (std::env::var_os("CICODE_MANUAL2_ROOT").is_some()
                    || std::env::var_os("AOD_MANUAL2_ROOT").is_some())))
    {
        panic!(
            "Manual II root required via CICODE_MANUAL2_ROOT / AOD_MANUAL2_ROOT / CICODE_REQUIRE_MANUAL2=1 (missing manual2/dec/calculus.dec)"
        );
    }
    m2
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn assert_valid_jit_witness(
    ev_path: &Path,
    expected_status: &str,
    expected_exit: i128,
) -> Vec<JsonValue> {
    assert!(
        ev_path.is_file(),
        "expected JIT evidence file to exist at {}",
        ev_path.display()
    );
    let raw = fs::read_to_string(ev_path).unwrap();
    let rows: Vec<JsonValue> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            parse_json(l)
                .unwrap_or_else(|e| panic!("invalid JSONL row in {}: {}", ev_path.display(), e))
        })
        .collect();
    assert!(
        rows.len() >= 2,
        "incomplete evidence stream in {} ({} rows)",
        ev_path.display(),
        rows.len()
    );

    let start = &rows[0];
    assert_eq!(
        start.get("event").and_then(JsonValue::as_str),
        Some("start")
    );
    let run_id = start
        .get("run_id")
        .and_then(JsonValue::as_str)
        .expect("missing start.run_id");
    assert!(!run_id.is_empty());
    assert_eq!(
        start.get("requested_backend").and_then(JsonValue::as_str),
        Some("jit")
    );
    assert_eq!(
        start.get("target_abi").and_then(JsonValue::as_str),
        Some(JIT_ABI_V1)
    );
    let start_pid = start
        .get("process_id")
        .and_then(JsonValue::as_int)
        .expect("missing start.process_id");
    assert!(start_pid >= 1);
    assert!(
        start
            .get("compiler_sha256")
            .and_then(JsonValue::as_str)
            .is_some_and(is_hex64)
    );
    assert!(
        start
            .get("runtime_sha256")
            .and_then(JsonValue::as_str)
            .is_some_and(is_hex64)
    );

    let mut units: BTreeMap<String, String> = BTreeMap::new();
    let mut ready: BTreeSet<String> = BTreeSet::new();
    let mut pending: BTreeMap<i128, String> = BTreeMap::new();
    let mut entries: i128 = 0;
    let mut returns: i128 = 0;
    let mut last_call: i128 = 0;
    let mut saw_failure = false;

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.get("schema").and_then(JsonValue::as_str),
            Some(JIT_EVENTS_SCHEMA)
        );
        assert_eq!(
            row.get("acceptance_id").and_then(JsonValue::as_str),
            Some("JIT")
        );
        assert_eq!(
            row.get("cicode_acceptance_id").and_then(JsonValue::as_str),
            Some("CICODE_JIT")
        );
        assert_eq!(row.get("run_id").and_then(JsonValue::as_str), Some(run_id));
        assert_eq!(
            row.get("seq").and_then(JsonValue::as_int),
            Some(idx as i128)
        );
        if idx == 0 {
            continue;
        }
        let ev = row
            .get("event")
            .and_then(JsonValue::as_str)
            .expect("missing event kind");
        if saw_failure {
            assert_eq!(ev, "end", "no event except `end` may follow `failure`");
        }
        match ev {
            "compiled" => {
                let uid = row.get("unit_id").and_then(JsonValue::as_str).unwrap();
                let csha = row.get("code_sha256").and_then(JsonValue::as_str).unwrap();
                assert!(is_hex64(uid), "bad compiled unit_id {}", uid);
                assert!(is_hex64(csha), "bad compiled code_sha256 {}", csha);
                if let Some(prev) = units.get(uid) {
                    assert_eq!(prev, csha, "recompiled unit code_sha256 mutated");
                }
                units.insert(uid.to_string(), csha.to_string());
            }
            "ready" => {
                let uid = row.get("unit_id").and_then(JsonValue::as_str).unwrap();
                let csha = row.get("code_sha256").and_then(JsonValue::as_str).unwrap();
                assert_eq!(units.get(uid).map(String::as_str), Some(csha));
                assert_eq!(
                    row.get("process_id").and_then(JsonValue::as_int),
                    Some(start_pid)
                );
                assert_eq!(
                    row.get("target_abi").and_then(JsonValue::as_str),
                    Some(JIT_ABI_V1)
                );
                ready.insert(uid.to_string());
            }
            "entered" => {
                let uid = row.get("unit_id").and_then(JsonValue::as_str).unwrap();
                let csha = row.get("code_sha256").and_then(JsonValue::as_str).unwrap();
                let cid = row.get("call_id").and_then(JsonValue::as_int).unwrap();
                assert!(ready.contains(uid), "entered before ready");
                assert_eq!(units.get(uid).map(String::as_str), Some(csha));
                assert_eq!(
                    row.get("actual_backend").and_then(JsonValue::as_str),
                    Some("jit")
                );
                assert_eq!(
                    row.get("process_id").and_then(JsonValue::as_int),
                    Some(start_pid)
                );
                assert!(cid > last_call, "non-monotonic call_id");
                entries += 1;
                assert_eq!(
                    row.get("entry_count").and_then(JsonValue::as_int),
                    Some(entries)
                );
                last_call = cid;
                pending.insert(cid, uid.to_string());
            }
            "returned" => {
                let uid = row.get("unit_id").and_then(JsonValue::as_str).unwrap();
                let cid = row.get("call_id").and_then(JsonValue::as_int).unwrap();
                assert_eq!(pending.remove(&cid).as_deref(), Some(uid));
                assert!(row.get("value").and_then(JsonValue::as_object).is_some());
                returns += 1;
            }
            "failure" => {
                let phase = row.get("phase").and_then(JsonValue::as_str).unwrap();
                let code = row.get("code").and_then(JsonValue::as_str).unwrap();
                assert!(!phase.is_empty() && !code.is_empty());
                if let Some(uid) = row.get("unit_id").and_then(JsonValue::as_str) {
                    assert!(is_hex64(uid));
                }
                if phase == "execute" {
                    let uid = row
                        .get("unit_id")
                        .and_then(JsonValue::as_str)
                        .expect("execute failure requires unit_id");
                    let cid = row
                        .get("call_id")
                        .and_then(JsonValue::as_int)
                        .expect("execute failure requires call_id");
                    assert_eq!(
                        pending.get(&cid).map(String::as_str),
                        Some(uid),
                        "execute failure lacks matching entered event"
                    );
                }
                saw_failure = true;
            }
            "end" => {
                assert_eq!(idx, rows.len() - 1, "early end event");
                assert_eq!(
                    row.get("entry_count").and_then(JsonValue::as_int),
                    Some(entries)
                );
                assert_eq!(
                    row.get("return_count").and_then(JsonValue::as_int),
                    Some(returns)
                );
                assert_eq!(
                    row.get("status").and_then(JsonValue::as_str),
                    Some(expected_status)
                );
                assert_eq!(
                    row.get("exit").and_then(JsonValue::as_int),
                    Some(expected_exit)
                );
                if expected_status == "ok" {
                    assert!(!saw_failure);
                    assert!(entries >= 1 && pending.is_empty());
                } else {
                    assert!(saw_failure);
                }
            }
            other => panic!("unexpected JIT event kind '{}'", other),
        }
    }
    assert_eq!(
        rows.last()
            .and_then(|r| r.get("event"))
            .and_then(JsonValue::as_str),
        Some("end")
    );
    rows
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
            map_json
                .get("expanded_ci_sha256")
                .and_then(JsonValue::as_str),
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
        assert_ne!(rmap.get("source_sha256"), map_json.get("source_sha256"));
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
    assert!(c_dec_txt.contains(
        "use local::manual_three_view:\n    show_retained_vertex_count, show_net_boundary_flux"
    ));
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
    assert_eq!(
        fs::read_to_string(&guarded_dec).unwrap(),
        "sentinel dec bytes"
    );
    assert_eq!(
        fs::read_to_string(&guarded_map).unwrap(),
        "sentinel map bytes"
    );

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
    assert_eq!(
        trace1.get("status").and_then(JsonValue::as_str),
        Some("COMPLETED")
    );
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
    let expected_2 = [("idle", 25), ("emitted", 32), ("idle", 32), ("emitted", 39)];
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
    assert!(dec_txt.contains("let __cicode_mk_cut_hi = 4"));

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

    if let Some((dec_bin, aod_root)) = live_jit_env() {
        let aot_4 = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&ci_base)
            .output()
            .unwrap();
        assert!(
            aot_4.status.success(),
            "{}",
            String::from_utf8_lossy(&aot_4.stderr)
        );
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
    assert!(
        exp_out.status.success(),
        "{}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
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
    assert!(
        chk_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&chk_ok.stdout)
    );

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

    // Verify authored Manual I & Manual II `cadence_import.ci` consumers via `dec-aot`!
    if let Some((dec_bin, aod_root)) = live_jit_env() {
        let m1_tree = tmp.path().join("m1_cadence_tree");
        fs::create_dir_all(m1_tree.join("cicode/main")).unwrap();
        fs::create_dir_all(m1_tree.join("manual/cicode/cadence")).unwrap();
        fs::copy(
            aod_root.join("cicode/main/relational_cadence.ci"),
            m1_tree.join("cicode/main/relational_cadence.ci"),
        )
        .unwrap();
        for f in ["cadence_import.ci", "manual_one_cadence_adapter.dec"] {
            fs::copy(
                aod_root.join("manual/cicode/cadence").join(f),
                m1_tree.join("manual/cicode/cadence").join(f),
            )
            .unwrap();
        }
        let m1_ci = m1_tree.join("manual/cicode/cadence/cadence_import.ci");
        let r_m1 = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&m1_ci)
            .output()
            .unwrap();
        assert!(
            r_m1.status.success(),
            "manual_i cadence_import failed: {}",
            String::from_utf8_lossy(&r_m1.stderr)
        );
        assert_eq!(
            r_m1.stdout,
            fs::read(aod_root.join("manual/cicode/cadence/expected.stdout")).unwrap()
        );

        if let Some(m2_root) = live_manual2_root() {
            let m2_tree = tmp.path().join("m2_cadence_tree");
            let m2_stage = tmp.path().join("m2_cadence_stage");
            fs::create_dir_all(m2_tree.join("cicode/main")).unwrap();
            fs::create_dir_all(m2_tree.join("manual2/cicode/cadence")).unwrap();
            fs::create_dir_all(&m2_stage).unwrap();
            fs::copy(
                m2_root.join("cicode/main/relational_cadence.ci"),
                m2_tree.join("cicode/main/relational_cadence.ci"),
            )
            .unwrap();
            fs::copy(
                m2_root.join("manual2/cicode/cadence/cadence_import.ci"),
                m2_tree.join("manual2/cicode/cadence/cadence_import.ci"),
            )
            .unwrap();
            fs::copy(
                m2_root.join("manual2/cicode/cadence/manual_two_cadence_adapter.dec"),
                m2_stage.join("manual_two_cadence_adapter.dec"),
            )
            .unwrap();
            for dep in ["calculus.dec", "roster_1_118.dec"] {
                fs::copy(m2_root.join("manual2/dec").join(dep), m2_stage.join(dep)).unwrap();
            }
            let m2_ci = m2_tree.join("manual2/cicode/cadence/cadence_import.ci");
            let r_m2 = Command::new(cicode_bin())
                .args(["run", "--backend", "dec-aot", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg("--stage-dir")
                .arg(&m2_stage)
                .arg(&m2_ci)
                .output()
                .unwrap();
            assert!(
                r_m2.status.success(),
                "manual_ii cadence_import failed: {}",
                String::from_utf8_lossy(&r_m2.stderr)
            );
            assert_eq!(
                r_m2.stdout,
                fs::read(m2_root.join("manual2/cicode/cadence/expected.stdout")).unwrap()
            );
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
    let missing_rows = assert_valid_jit_witness(&missing_ev, "error", 70);
    assert_eq!(missing_rows.len(), 3);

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

    // Unconditional AOT-only binary rejection (synthetic `fake_aot_only_dec.sh` exiting 2 on `jit`)!
    let fake_aot_only_bin = tmp.path().join("fake_aot_only_dec.sh");
    write_executable_script(
        &fake_aot_only_bin,
        "#!/bin/sh\nif [ \"${1:-}\" = \"jit\" ]; then\n  echo \"dec: unknown command jit\" >&2\n  exit 2\nfi\nexit 0\n",
    );
    let aot_only_ev = tmp.path().join("aot_only_rejected.jsonl");
    let err_aot_only = JitSession::open(JitConfig {
        dec_bin: Some(fake_aot_only_bin.clone()),
        cache_dir: cache_dir.clone(),
        evidence_path: Some(aot_only_ev.clone()),
        ..JitConfig::default()
    })
    .err()
    .expect("AOT-only dec binary must be rejected by JitSession");
    assert_eq!(err_aot_only.phase, "dispatch");
    assert_eq!(err_aot_only.code, "dispatch_unavailable");
    assert_eq!(err_aot_only.exit_code, 70);
    let aot_only_rows = assert_valid_jit_witness(&aot_only_ev, "error", 70);
    assert_eq!(aot_only_rows.len(), 3);
    assert_eq!(
        aot_only_rows[0]
            .get("compiler_sha256")
            .and_then(JsonValue::as_str),
        Some(sha256_hex(&fs::read(&fake_aot_only_bin).unwrap()).as_str())
    );

    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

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
    assert_ne!(
        h_a.unit_id(),
        h_b.unit_id(),
        "different specialization operands must produce distinct unit_id"
    );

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
    let sess1_rows = assert_valid_jit_witness(&sess1_ev, "ok", 0);
    assert_eq!(
        sess1_rows
            .last()
            .unwrap()
            .get("entry_count")
            .and_then(JsonValue::as_int),
        Some(3)
    );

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
    fs::write(
        &unit_ci,
        base_unit_src.replace("when x > 5:", "when x > 1:"),
    )
    .unwrap();
    let h_guard = sess3.admit(&unit_ci).unwrap();
    assert_ne!(
        h_guard.unit_id(),
        h_a.unit_id(),
        "guard mutation must change unit_id"
    );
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
    assert_ne!(
        h_loop.unit_id(),
        h_guard.unit_id(),
        "loop mutation must change unit_id"
    );
    let rl = sess3.invoke(&h_loop, &[]).unwrap();
    assert_eq!(rl.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&rl.stdout).trim(), "26");

    // Mutate `.dec` adapter (`v + 10` -> `v + 100`) -> MUST invalidate cache (`miss`) and change result (`6 + 10 + 100 = 116`)!
    fs::write(
        &adapter_dec,
        "dec apply_bonus(v: num) -> num:\n    v + 100\n",
    )
    .unwrap();
    let h_adap = sess3.admit(&unit_ci).unwrap();
    assert_ne!(
        h_adap.unit_id(),
        h_loop.unit_id(),
        "adapter mutation must change unit_id"
    );
    let ra = sess3.invoke(&h_adap, &[]).unwrap();
    assert_eq!(ra.cache_status, "miss");
    assert_eq!(String::from_utf8_lossy(&ra.stdout).trim(), "116");
    sess3.close().unwrap();

    // 4. Manual I & Manual II AOT vs JIT byte-identical stdout parity!
    let mut parity_cases: Vec<(String, PathBuf, PathBuf, Vec<u8>)> = Vec::new();
    {
        let m1_src_dir = aod_root.join("manual/cicode/rc035");
        let stage_m1 = tmp.path().join("stage_manual_i");
        fs::create_dir_all(&stage_m1).unwrap();
        fs::copy(
            m1_src_dir.join("manual_one_view.dec"),
            stage_m1.join("manual_one_view.dec"),
        )
        .unwrap();
        let m1_ci = stage_m1.join("example.ci");
        fs::copy(m1_src_dir.join("example.ci"), &m1_ci).unwrap();
        let expected_m1 = fs::read(m1_src_dir.join("expected.stdout")).unwrap();
        parity_cases.push(("manual_i".to_string(), stage_m1, m1_ci, expected_m1));
    }
    if let Some(m2_root) = live_manual2_root() {
        let m2_src_dir = m2_root.join("manual2/cicode/coupled");
        let stage_m2 = tmp.path().join("stage_manual_ii");
        fs::create_dir_all(&stage_m2).unwrap();
        fs::copy(
            m2_src_dir.join("manual_two_view.dec"),
            stage_m2.join("manual_two_view.dec"),
        )
        .unwrap();
        for dep in ["calculus.dec", "roster_1_118.dec"] {
            fs::copy(m2_root.join("manual2/dec").join(dep), stage_m2.join(dep)).unwrap();
        }
        let m2_ci = stage_m2.join("example.ci");
        fs::copy(m2_src_dir.join("example.ci"), &m2_ci).unwrap();
        let expected_m2 = fs::read(m2_src_dir.join("expected.stdout")).unwrap();
        parity_cases.push(("manual_ii".to_string(), stage_m2, m2_ci, expected_m2));
    }

    for (name, stage, ci_file, expected_stdout) in parity_cases {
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
        assert!(
            aot_run.status.success(),
            "{} dec-aot failed: {}",
            name,
            String::from_utf8_lossy(&aot_run.stderr)
        );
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
        assert!(
            jit_run.status.success(),
            "{} jit failed: {}",
            name,
            String::from_utf8_lossy(&jit_run.stderr)
        );
        assert_eq!(jit_run.stdout, expected_stdout);
        assert_valid_jit_witness(&jit_ev, "ok", 0);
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
      "1H": ["proton", "electron"],
      "2H": ["proton", "neutron", "electron"],
      "3H": ["proton", "neutron", "neutron", "electron"]
    },
    "duration_by_carrier": {
      "proton": 61,
      "neutron": 137,
      "electron": 9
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
    "boundary": "post-formation oriented contacts at the prepared outer closure",
    "window": "end of formation through the first outer commit"
  }
}
"#;
    let setup_path = tmp.path().join("shared_setup.json");
    fs::write(&setup_path, setup_json).unwrap();

    // 1. `cicode analyze --contract aod.markov.fixture.v1`
    let fix_out = tmp.path().join("fixture_out.json");
    let fix_rec = tmp.path().join("fixture_receipt.json");
    let an_out = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&setup_path)
        .args(["--contract", "aod.markov.fixture.v1", "--output"])
        .arg(&fix_out)
        .arg("--receipt")
        .arg(&fix_rec)
        .output()
        .unwrap();
    assert!(
        an_out.status.success(),
        "{}",
        String::from_utf8_lossy(&an_out.stderr)
    );
    let fix_doc = parse_json(&fs::read_to_string(&fix_out).unwrap()).unwrap();
    let tv = fix_doc
        .get("q4_memory_adjacent_step_tv")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        tv[0].get("value").and_then(JsonValue::as_str),
        Some("25/432")
    );
    assert_eq!(
        tv[1].get("value").and_then(JsonValue::as_str),
        Some("871/314928")
    );
    let base_cases = fix_doc.get("cases").unwrap().as_array().unwrap();
    assert_eq!(base_cases.len(), 5);
    assert_eq!(
        base_cases[2].get("variance").and_then(JsonValue::as_str),
        Some("81")
    );
    assert_eq!(
        base_cases[3].get("variance").and_then(JsonValue::as_str),
        Some("3802")
    );
    assert_eq!(
        base_cases[4].get("variance").and_then(JsonValue::as_str),
        Some("22571")
    );

    // 2. Challenge setup: doubling carrier durations (`122, 274, 18`) quadruples variance (`[81, 3802, 22571]` -> `[324, 15208, 90284]`)!
    let setup_2x = tmp.path().join("setup_2x.json");
    let out_2x = tmp.path().join("out_2x.json");
    fs::write(
        &setup_2x,
        setup_json
            .replace("\"proton\": 61", "\"proton\": 122")
            .replace("\"neutron\": 137", "\"neutron\": 274")
            .replace("\"electron\": 9", "\"electron\": 18"),
    )
    .unwrap();
    let an_2x = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&setup_2x)
        .args(["--contract", "aod.markov.fixture.v1", "--output"])
        .arg(&out_2x)
        .output()
        .unwrap();
    assert!(an_2x.status.success());
    let doc_2x = parse_json(&fs::read_to_string(&out_2x).unwrap()).unwrap();
    let cases_2x = doc_2x.get("cases").unwrap().as_array().unwrap();
    assert_eq!(
        cases_2x[2].get("variance").and_then(JsonValue::as_str),
        Some("324")
    );
    assert_eq!(
        cases_2x[3].get("variance").and_then(JsonValue::as_str),
        Some("15208")
    );
    assert_eq!(
        cases_2x[4].get("variance").and_then(JsonValue::as_str),
        Some("90284")
    );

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
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&emp_setup)
        .args(["--contract", "aod.markov.empirical.v1", "--output"])
        .arg(&emp_out)
        .output()
        .unwrap();
    assert!(
        an_emp.status.success(),
        "{}",
        String::from_utf8_lossy(&an_emp.stderr)
    );
    let emp_doc = parse_json(&fs::read_to_string(&emp_out).unwrap()).unwrap();
    let rows = emp_doc.get("rows").unwrap().as_array().unwrap();
    assert_eq!(
        rows.len(),
        3,
        "['a,b','c'], ['a','b,c'], and unobserved ['c','c'] must remain 3 distinct rows"
    );
    assert!(
        rows.iter()
            .any(|r| r.get("row_status").and_then(JsonValue::as_str) == Some("undefined"))
    );

    // 4. `cicode compare`: Full-labelled-state comparison BEFORE shell projection!
    let full_left = tmp.path().join("full_left.json");
    let an_full = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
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
    assert!(
        cmp_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&cmp_ok.stderr)
    );

    // Negative control: swap mass between two weight-2 states `(3, 0)` and `(3, 2)` inside the SAME Hamming shell 2!
    // All 5 shell sums `[1/9, 0, 2/3, 0, 2/9]` stay 100% IDENTICAL, yet `cicode compare` MUST FAIL on `full_labelled_state`!
    let mut corrupted = parse_json(&fs::read_to_string(&full_left).unwrap()).unwrap();
    if let Some(JsonValue::Object(root_map)) = Some(&mut corrupted) {
        if let Some(JsonValue::Array(cases)) = root_map.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(states)) = c0.get_mut("full_states") {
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
    assert!(
        !cmp_fail.status.success(),
        "same-shell state swap must fail cicode compare"
    );
    let rep_doc = parse_json(&fs::read_to_string(&cmp_rep_path).unwrap()).unwrap();
    assert_eq!(
        rep_doc.get("passed").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        rep_doc.get("shells_equal").and_then(JsonValue::as_bool),
        Some(true)
    );
    let diff = rep_doc.get("first_difference").unwrap();
    assert_eq!(
        diff.get("comparison_stage").and_then(JsonValue::as_str),
        Some("full_labelled_state")
    );
    assert_eq!(diff.get("label").and_then(JsonValue::as_str), Some("(3,0)"));
    assert!(diff.get("source_span").unwrap().get("line").is_some());
}

#[test]
fn jit_evidence_tracing_and_negative_controls() {
    let tmp = TempDirGuard::new("jit-neg-controls");
    let unit_ci = tmp.path().join("simple_unit.ci");
    fs::write(
        &unit_ci,
        concat!(
            "use lexicon core\n\n",
            "scope simple_unit frozen:\n",
            "    given immutable count x = 5\n",
            "    step s0:\n",
            "        verify x >= 0 strictly\n",
            "        otherwise hold with HOLD_NEG_X\n",
            "    step s1 after s0:\n",
            "        compute x + 2 from x + 2\n",
            "        yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 0\n"
        ),
    )
    .unwrap();

    // 1. `cicode jit --target bogus_target --evidence <ev> <unit.ci>` -> exit 66 + 3 valid JSONL rows!
    let bogus_target_ev = tmp.path().join("bogus_target.jsonl");
    let out_bogus = Command::new(cicode_bin())
        .args(["jit", "--target", "bogus_target", "--evidence"])
        .arg(&bogus_target_ev)
        .arg(&unit_ci)
        .output()
        .unwrap();
    assert_eq!(out_bogus.status.code(), Some(66));
    let bogus_rows = assert_valid_jit_witness(&bogus_target_ev, "error", 66);
    assert_eq!(bogus_rows.len(), 3);
    assert_eq!(
        bogus_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("admit")
    );
    assert_eq!(
        bogus_rows[1].get("code").and_then(JsonValue::as_str),
        Some("unsupported_target")
    );

    // Non-executable compile target (`mermaid`) in `cicode jit` -> exit 66 + 3 valid JSONL rows!
    let mermaid_target_ev = tmp.path().join("mermaid_target.jsonl");
    let out_mermaid = Command::new(cicode_bin())
        .args(["jit", "--target", "mermaid", "--evidence"])
        .arg(&mermaid_target_ev)
        .arg(&unit_ci)
        .output()
        .unwrap();
    assert_eq!(out_mermaid.status.code(), Some(66));
    let mermaid_rows = assert_valid_jit_witness(&mermaid_target_ev, "error", 66);
    assert_eq!(mermaid_rows.len(), 3);
    assert_eq!(
        mermaid_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("admit")
    );
    assert_eq!(
        mermaid_rows[1].get("code").and_then(JsonValue::as_str),
        Some("unsupported_target")
    );

    // 2. `cicode jit --evidence <ev>` (missing `<file.ci>`) & unknown flag before `--evidence` -> exit 64 + 3 valid rows,
    //    while unwritable `--evidence /nonexistent_dir/ev.jsonl` exits 73 (`evidence_io`)!
    let missing_file_ev = tmp.path().join("missing_file.jsonl");
    let out_missing_file = Command::new(cicode_bin())
        .args(["jit", "--evidence"])
        .arg(&missing_file_ev)
        .output()
        .unwrap();
    assert_eq!(out_missing_file.status.code(), Some(64));
    let mf_rows = assert_valid_jit_witness(&missing_file_ev, "error", 64);
    assert_eq!(mf_rows.len(), 3);
    assert_eq!(
        mf_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("usage")
    );
    assert_eq!(
        mf_rows[1].get("code").and_then(JsonValue::as_str),
        Some("invalid_arguments")
    );

    // Unknown flag BEFORE `--evidence <ev>` still pre-scans `<ev>` and emits 3 valid rows!
    let bad_flag_ev = tmp.path().join("bad_flag_prescan.jsonl");
    let out_bad_flag = Command::new(cicode_bin())
        .args(["jit", "--unknown-flag-before-ev", "--evidence"])
        .arg(&bad_flag_ev)
        .arg(&unit_ci)
        .output()
        .unwrap();
    assert_eq!(out_bad_flag.status.code(), Some(64));
    let bf_rows = assert_valid_jit_witness(&bad_flag_ev, "error", 64);
    assert_eq!(bf_rows.len(), 3);
    assert_eq!(
        bf_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("usage")
    );
    assert_eq!(
        bf_rows[1].get("code").and_then(JsonValue::as_str),
        Some("invalid_arguments")
    );

    // Invalid `--operand` and `--repeat 0` -> exit 64 + 3 valid rows!
    for (idx, extra) in [vec!["--operand", "missing_equals"], vec!["--repeat", "0"]]
        .into_iter()
        .enumerate()
    {
        let op_ev = tmp.path().join(format!("bad_opt_{}.jsonl", idx));
        let out_op = Command::new(cicode_bin())
            .arg("jit")
            .args(&extra)
            .arg("--evidence")
            .arg(&op_ev)
            .arg(&unit_ci)
            .output()
            .unwrap();
        assert_eq!(out_op.status.code(), Some(64));
        let op_rows = assert_valid_jit_witness(&op_ev, "error", 64);
        assert_eq!(op_rows.len(), 3);
        assert_eq!(
            op_rows[1].get("code").and_then(JsonValue::as_str),
            Some("invalid_arguments")
        );
    }

    // Unwritable `--evidence` on pre-session errors MUST return exit 73 (`evidence / evidence_io`)!
    let unwritable_ev = tmp.path().join("nonexistent_dir").join("ev.jsonl");
    let out_unw_target = Command::new(cicode_bin())
        .args(["jit", "--target", "bogus_target", "--evidence"])
        .arg(&unwritable_ev)
        .arg(&unit_ci)
        .output()
        .unwrap();
    assert_eq!(out_unw_target.status.code(), Some(73));
    assert!(String::from_utf8_lossy(&out_unw_target.stderr).contains("evidence_io"));

    let out_unw_flag = Command::new(cicode_bin())
        .args(["jit", "--unknown-flag", "--evidence"])
        .arg(&unwritable_ev)
        .output()
        .unwrap();
    assert_eq!(out_unw_flag.status.code(), Some(73));
    assert!(String::from_utf8_lossy(&out_unw_flag.stderr).contains("evidence_io"));

    // `cicode jit session` pre-session errors (missing `--plan` -> 64, bad target in plan -> 66, unwritable -> 73)!
    let sess_missing_plan_ev = tmp.path().join("sess_missing_plan.jsonl");
    let out_sess_mp = Command::new(cicode_bin())
        .args(["jit", "session", "--evidence"])
        .arg(&sess_missing_plan_ev)
        .output()
        .unwrap();
    assert_eq!(out_sess_mp.status.code(), Some(64));
    assert_eq!(
        assert_valid_jit_witness(&sess_missing_plan_ev, "error", 64).len(),
        3
    );

    let bad_target_plan = tmp.path().join("bad_target_plan.json");
    fs::write(
        &bad_target_plan,
        format!(
            r#"{{"units":[{{"id":"u1","file":"{}","target":"bogus_target"}}],"calls":[{{"unit":"u1"}}]}}"#,
            unit_ci.display()
        ),
    )
    .unwrap();
    let sess_bad_target_ev = tmp.path().join("sess_bad_target.jsonl");
    let out_sess_bt = Command::new(cicode_bin())
        .args(["jit", "session", "--plan"])
        .arg(&bad_target_plan)
        .arg("--evidence")
        .arg(&sess_bad_target_ev)
        .output()
        .unwrap();
    assert_eq!(out_sess_bt.status.code(), Some(66));
    let sbt_rows = assert_valid_jit_witness(&sess_bad_target_ev, "error", 66);
    assert_eq!(sbt_rows.len(), 3);
    assert_eq!(
        sbt_rows[1].get("code").and_then(JsonValue::as_str),
        Some("unsupported_target")
    );

    let out_sess_unw = Command::new(cicode_bin())
        .args(["jit", "session", "--bad-opt", "--evidence"])
        .arg(&unwritable_ev)
        .output()
        .unwrap();
    assert_eq!(out_sess_unw.status.code(), Some(73));

    // 3. Stateful fake `dec` binary exercising post-run witness validation branches AND Drop flushing WITHOUT `sess.close()`!
    let make_fake_dec = |name: &str, mode: &str| -> PathBuf {
        let state_file = tmp.path().join(format!("{}_count.txt", name));
        let script_path = tmp.path().join(format!("{}.sh", name));
        let script = format!(
            r#"#!/bin/sh
set -eu
if [ "$#" -eq 1 ] && [ "$1" = "jit" ]; then
    echo "usage: dec jit [--evidence <path>] <file.dec>" >&2
    exit 64
fi
SUB_EV=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--evidence" ]; then
        shift
        SUB_EV="$1"
    fi
    shift
done
CNT=0
if [ -f "{state}" ]; then
    CNT=$(cat "{state}")
fi
CNT=$((CNT + 1))
printf "%s" "$CNT" > "{state}"
SHA_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
SHA_C="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
MODE="{mode}"
if [ "$MODE" = "omit_returned" ] && [ "$CNT" -eq 1 ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$SHA_A","call_id":1,"entry_count":1,"actual_backend":"jit","process_id":4242}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":0}}
EOF
    exit 0
fi
if [ "$MODE" = "ok_then_omit_returned" ] && [ "$CNT" -eq 2 ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$SHA_A","call_id":1,"entry_count":1,"actual_backend":"jit","process_id":4242}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":0}}
EOF
    exit 0
fi
if [ "$MODE" = "omit_entered" ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"end","status":"ok","exit":0,"entry_count":0,"return_count":0}}
EOF
    exit 0
fi
if [ "$MODE" = "omit_compiled" ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"end","status":"ok","exit":0,"entry_count":0,"return_count":0}}
EOF
    exit 0
fi
if [ "$MODE" = "wrong_backend" ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$SHA_A","call_id":1,"entry_count":1,"actual_backend":"static-elf","process_id":4242}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"returned","unit_id":"$SHA_C","call_id":1,"value":{{"kind":"unit"}}}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":5,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":1}}
EOF
    exit 0
fi
if [ "$MODE" = "missing_code_sha" ]; then
    cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"end","status":"ok","exit":0,"entry_count":0,"return_count":0}}
EOF
    exit 0
fi
CODE_SHA="$SHA_A"
if [ "$MODE" = "mutate_warm_sha" ] && [ "$CNT" -ge 2 ]; then
    CODE_SHA="$SHA_B"
fi
cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$CODE_SHA","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$CODE_SHA","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$CODE_SHA","call_id":1,"entry_count":1,"actual_backend":"jit","process_id":4242}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"returned","unit_id":"$SHA_C","call_id":1,"value":{{"kind":"unit"}}}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":5,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":1}}
EOF
exit 0
"#,
            state = state_file.display(),
            mode = mode
        );
        write_executable_script(&script_path, &script);
        script_path
    };

    // 3a. Omitting `returned` (both immediate invoke #1 and stateful invoke #2 after invoke #1 succeeds) -> exit 74, WITHOUT calling `sess.close()`!
    {
        let fake_bin = make_fake_dec("fake_omit_ret_1", "omit_returned");
        let ev = tmp.path().join("omit_ret_1.jsonl");
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_bin),
            cache_dir: tmp.path().join("cache_or1"),
            evidence_path: Some(ev.clone()),
            ..JitConfig::default()
        })
        .unwrap();
        let h = sess.admit(&unit_ci).unwrap();
        let err = sess.invoke(&h, &[]).unwrap_err();
        assert_eq!(err.phase, "execute");
        assert_eq!(err.code, "runtime_trap");
        assert_eq!(err.exit_code, 74);
        assert!(err.message.contains("omitted returned event"));
        // Verify evidence is ALREADY flushed before `sess` is closed or dropped!
        assert_valid_jit_witness(&ev, "error", 74);
        drop(sess);
        assert_valid_jit_witness(&ev, "error", 74);
    }
    {
        let fake_bin = make_fake_dec("fake_omit_ret_2", "ok_then_omit_returned");
        let ev = tmp.path().join("omit_ret_2.jsonl");
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_bin),
            cache_dir: tmp.path().join("cache_or2"),
            evidence_path: Some(ev.clone()),
            ..JitConfig::default()
        })
        .unwrap();
        let h = sess.admit(&unit_ci).unwrap();
        assert!(sess.invoke(&h, &[]).is_ok());
        let err = sess.invoke(&h, &[]).unwrap_err();
        assert_eq!(err.exit_code, 74);
        drop(sess); // intentionally omit `sess.close()`
        let rows = assert_valid_jit_witness(&ev, "error", 74);
        assert_eq!(
            rows.last()
                .unwrap()
                .get("entry_count")
                .and_then(JsonValue::as_int),
            Some(2)
        );
        assert_eq!(
            rows.last()
                .unwrap()
                .get("return_count")
                .and_then(JsonValue::as_int),
            Some(1)
        );
    }

    // 3b. Omitting `entered`, omitting `compiled`, `actual_backend != "jit"`, and missing `code_sha256` -> all exit 70 WITHOUT `sess.close()`!
    for (tag, mode, exp_phase, exp_code) in [
        (
            "omit_entered",
            "omit_entered",
            "dispatch",
            "dispatch_unavailable",
        ),
        (
            "omit_compiled",
            "omit_compiled",
            "materialize",
            "materialization_failed",
        ),
        (
            "wrong_backend",
            "wrong_backend",
            "dispatch",
            "dispatch_unavailable",
        ),
        (
            "missing_code_sha",
            "missing_code_sha",
            "materialize",
            "materialization_failed",
        ),
    ] {
        let fake_bin = make_fake_dec(tag, mode);
        let ev = tmp.path().join(format!("{}.jsonl", tag));
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_bin),
            cache_dir: tmp.path().join(format!("cache_{}", tag)),
            evidence_path: Some(ev.clone()),
            ..JitConfig::default()
        })
        .unwrap();
        let h = sess.admit(&unit_ci).unwrap();
        let err = sess.invoke(&h, &[]).unwrap_err();
        assert_eq!(err.phase, exp_phase, "{}", tag);
        assert_eq!(err.code, exp_code, "{}", tag);
        assert_eq!(err.exit_code, 70, "{}", tag);
        assert_valid_jit_witness(&ev, "error", 70);
        drop(sess);
        assert_valid_jit_witness(&ev, "error", 70);
    }

    // 3c. Mutating `code_sha256` on warm cache hit -> exit 70 WITHOUT `sess.close()`!
    {
        let fake_bin = make_fake_dec("fake_mutate_warm", "mutate_warm_sha");
        let ev = tmp.path().join("mutate_warm_sha.jsonl");
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_bin),
            cache_dir: tmp.path().join("cache_mutate_warm"),
            evidence_path: Some(ev.clone()),
            ..JitConfig::default()
        })
        .unwrap();
        let h = sess.admit(&unit_ci).unwrap();
        let first = sess.invoke(&h, &[]).unwrap();
        assert_eq!(first.cache_status, "miss");
        let err = sess.invoke(&h, &[]).unwrap_err();
        assert_eq!(err.phase, "materialize");
        assert_eq!(err.code, "materialization_failed");
        assert_eq!(err.exit_code, 70);
        assert!(
            err.message
                .contains("non-deterministic JIT code_sha256 on warm cache hit")
        );
        assert_valid_jit_witness(&ev, "error", 70);
        drop(sess);
        let rows = assert_valid_jit_witness(&ev, "error", 70);
        assert_eq!(
            rows.last()
                .unwrap()
                .get("entry_count")
                .and_then(JsonValue::as_int),
            Some(1)
        );
        assert_eq!(
            rows.last()
                .unwrap()
                .get("return_count")
                .and_then(JsonValue::as_int),
            Some(1)
        );
    }

    // 3d. `Drop for JitSession` flushes valid `"ok"` witness when dropped WITHOUT calling `sess.close()`,
    //     and `cicode jit session` unknown unit alias flushes `dispatch / invalid_handle` (exit 66)!
    {
        let fake_ok = make_fake_dec("fake_ok_drop", "ok");
        let drop_ev = tmp.path().join("drop_without_close.jsonl");
        {
            let mut sess = JitSession::open(JitConfig {
                dec_bin: Some(fake_ok.clone()),
                cache_dir: tmp.path().join("cache_ok_drop"),
                evidence_path: Some(drop_ev.clone()),
                ..JitConfig::default()
            })
            .unwrap();
            let h = sess.admit(&unit_ci).unwrap();
            sess.invoke(&h, &[]).unwrap();
            // Intentionally drop `sess` without calling `sess.close()`!
        }
        assert_valid_jit_witness(&drop_ev, "ok", 0);

        let bad_alias_plan = tmp.path().join("bad_alias_plan.json");
        fs::write(
            &bad_alias_plan,
            format!(
                r#"{{"units":[{{"id":"u1","file":"{}"}}],"calls":[{{"unit":"nonexistent_alias"}}]}}"#,
                unit_ci.display()
            ),
        )
        .unwrap();
        let bad_alias_ev = tmp.path().join("bad_alias.jsonl");
        let out_alias = Command::new(cicode_bin())
            .args(["jit", "session", "--plan"])
            .arg(&bad_alias_plan)
            .arg("--dec-bin")
            .arg(&fake_ok)
            .arg("--evidence")
            .arg(&bad_alias_ev)
            .output()
            .unwrap();
        assert_eq!(out_alias.status.code(), Some(66));
        let alias_rows = assert_valid_jit_witness(&bad_alias_ev, "error", 66);
        assert_eq!(alias_rows.len(), 3);
        assert_eq!(
            alias_rows[1].get("phase").and_then(JsonValue::as_str),
            Some("dispatch")
        );
        assert_eq!(
            alias_rows[1].get("code").and_then(JsonValue::as_str),
            Some("invalid_handle")
        );
    }
}

#[test]
fn jit_adversarial_cli_and_collision_regression_controls() {
    let tmp = TempDirGuard::new("jit-adversarial-regressions");
    let victim_src = concat!(
        "use lexicon core\n\n",
        "scope simple_unit frozen:\n",
        "    given immutable count x = 5\n",
        "    step s0:\n",
        "        verify x >= 0 strictly\n",
        "        otherwise hold with HOLD_NEG_X\n",
        "    step s1 after s0:\n",
        "        compute x + 2 from x + 2\n",
        "        yielding immutable count y\n",
        "    emit y\n",
        "    falsify when:\n",
        "        y < 0\n"
    );
    let victim_ci = tmp.path().join("victim.ci");
    fs::write(&victim_ci, victim_src).unwrap();

    let fake_ok = tmp.path().join("fake_ok_dec.sh");
    write_executable_script(
        &fake_ok,
        r#"#!/bin/sh
set -eu
if [ "$#" -eq 1 ] && [ "$1" = "jit" ]; then
    echo "usage: dec jit [--evidence <path>] <file.dec>" >&2
    exit 64
fi
SUB_EV=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --evidence)
            shift
            SUB_EV="$1"
            ;;
        --evidence=*)
            SUB_EV="${1#--evidence=}"
            ;;
    esac
    shift
done
SHA_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_C="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
cat <<EOF > "$SUB_EV"
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{"parameters":[],"result":"()"},"sources":[{"path":"main.dec","sha256":"$SHA_C"}]}
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$SHA_A","call_id":1,"entry_count":1,"actual_backend":"jit","process_id":4242}
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"returned","unit_id":"$SHA_C","call_id":1,"value":{"kind":"unit"}}
{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":5,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":1}
EOF
exit 0
"#,
    );

    let ok_plan_src = format!(
        r#"{{"units":[{{"id":"u1","file":"{}"}}],"calls":[{{"unit":"u1"}}]}}"#,
        victim_ci.display()
    );
    let ok_plan = tmp.path().join("ok_plan.json");
    fs::write(&ok_plan, &ok_plan_src).unwrap();

    // =========================================================================
    // Defect 1.1: Empty `--evidence ""` / directory paths & unswallowed flush_evidence_stream error
    // =========================================================================
    let clean_cwd = tmp.path().join("clean_cwd");
    fs::create_dir_all(&clean_cwd).unwrap();

    for empty_arg in ["", ".", "./"] {
        let out_empty_jit = Command::new(cicode_bin())
            .current_dir(&clean_cwd)
            .args(["jit", "--evidence", empty_arg])
            .arg(&victim_ci)
            .output()
            .unwrap();
        assert_eq!(out_empty_jit.status.code(), Some(73), "arg={:?}", empty_arg);
        assert!(
            String::from_utf8_lossy(&out_empty_jit.stderr).contains("evidence_io"),
            "arg={:?}",
            empty_arg
        );

        let out_empty_sess = Command::new(cicode_bin())
            .current_dir(&clean_cwd)
            .args(["jit", "session", "--plan"])
            .arg(&ok_plan)
            .args(["--evidence", empty_arg])
            .output()
            .unwrap();
        assert_eq!(
            out_empty_sess.status.code(),
            Some(73),
            "session arg={:?}",
            empty_arg
        );
        assert!(String::from_utf8_lossy(&out_empty_sess.stderr).contains("evidence_io"));
    }
    assert_eq!(
        fs::read_dir(&clean_cwd).unwrap().count(),
        0,
        "clean_cwd must remain untouched (no .cicode-ev-probe-* artifacts)"
    );

    for bad_ep in [
        PathBuf::from(""),
        PathBuf::from("."),
        PathBuf::from(format!("{}/", clean_cwd.display())),
    ] {
        let err = JitSession::open(JitConfig {
            dec_bin: Some(fake_ok.clone()),
            cache_dir: tmp.path().join("cache_bad_ep"),
            evidence_path: Some(bad_ep.clone()),
            ..JitConfig::default()
        })
        .err()
        .expect("empty or directory evidence_path must fail");
        assert_eq!(err.phase, "evidence", "{:?}", bad_ep);
        assert_eq!(err.code, "evidence_io", "{:?}", bad_ep);
        assert_eq!(err.exit_code, 73, "{:?}", bad_ep);
    }

    // `record_terminal_failure` MUST NOT swallow `flush_evidence_stream` failure as exit 65/74!
    {
        let vanishing_dir = tmp.path().join("vanishing_admit_dir");
        fs::create_dir_all(&vanishing_dir).unwrap();
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_ok.clone()),
            cache_dir: tmp.path().join("cache_vanish_admit"),
            evidence_path: Some(vanishing_dir.join("ev.jsonl")),
            ..JitConfig::default()
        })
        .unwrap();
        fs::remove_dir_all(&vanishing_dir).unwrap();
        let err = sess
            .admit(&tmp.path().join("does_not_exist.ci"))
            .expect_err("admit must fail and surface evidence_io when parent dir vanished");
        assert_eq!(err.phase, "evidence");
        assert_eq!(err.code, "evidence_io");
        assert_eq!(
            err.exit_code, 73,
            "evidence_io must NOT be masked as compile exit 65"
        );
    }
    {
        let fake_trap = tmp.path().join("fake_trap_dec.sh");
        write_executable_script(
            &fake_trap,
            "#!/bin/sh\nif [ \"$#\" -eq 1 ] && [ \"$1\" = \"jit\" ]; then echo 'usage: dec jit <file.dec>' >&2; exit 64; fi\necho 'runtime boom' >&2\nexit 74\n",
        );
        let vanishing_dir2 = tmp.path().join("vanishing_invoke_dir");
        fs::create_dir_all(&vanishing_dir2).unwrap();
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_trap),
            cache_dir: tmp.path().join("cache_vanish_invoke"),
            evidence_path: Some(vanishing_dir2.join("ev.jsonl")),
            ..JitConfig::default()
        })
        .unwrap();
        let h = sess.admit(&victim_ci).unwrap();
        fs::remove_dir_all(&vanishing_dir2).unwrap();
        let err = sess
            .invoke(&h, &[])
            .expect_err("invoke failure with vanished evidence dir must surface exit 73");
        assert_eq!(err.phase, "evidence");
        assert_eq!(err.code, "evidence_io");
        assert_eq!(
            err.exit_code, 73,
            "evidence_io must NOT be masked as execute exit 74"
        );
    }

    // =========================================================================
    // Defect 1.2: `--flag=value` syntax, `--evidence=`, and duplicate `--evidence` rejection
    // =========================================================================
    let cat_json = tmp.path().join("empty_catalog.json");
    let cat_src = r#"{"schema":"cicode.compact.catalog.v1","domains":[],"measures":[]}"#;
    fs::write(&cat_json, cat_src).unwrap();
    let setup_json = tmp.path().join("dummy_setup.json");
    let setup_src = r#"{"r05_q4":{"model":"four-bit cube with single-axis flips","axes":[0,1,2,3],"origin_vertex":0,"initial_incoming_axis":null,"window_steps":[0,4],"cases":{"incoming_axis_memory":"exclude immediate reversal","immediate_reversal_control":"allow immediate reversal"},"path_law":"uniform over admissible axes at every step","observable":"Hamming weight of the final vertex","shell_order":[0,1,2,3,4]}}"#;
    fs::write(&setup_json, setup_src).unwrap();
    let stage_dir_eq = tmp.path().join("stage_eq");
    fs::create_dir_all(&stage_dir_eq).unwrap();
    let lex_dir_eq = tmp.path().join("lex_eq");
    fs::create_dir_all(&lex_dir_eq).unwrap();
    let aod_root_eq = tmp.path().join("aod_eq");
    fs::create_dir_all(&aod_root_eq).unwrap();
    let cache_dir_eq = tmp.path().join("cache_eq");
    let ev_eq = tmp.path().join("ok_equals.jsonl");

    let out_eq_jit = Command::new(cicode_bin())
        .arg("jit")
        .arg("--target=dec-pure")
        .arg(format!("--dec-bin={}", fake_ok.display()))
        .arg(format!("--cache-dir={}", cache_dir_eq.display()))
        .arg(format!("--aod-root={}", aod_root_eq.display()))
        .arg(format!("--stage-dir={}", stage_dir_eq.display()))
        .arg(format!("--catalog={}", cat_json.display()))
        .arg(format!("--setup={}", setup_json.display()))
        .arg(format!("--lexicon-dir={}", lex_dir_eq.display()))
        .arg("--operand=x=9")
        .arg("--repeat=2")
        .arg(format!("--evidence={}", ev_eq.display()))
        .arg(&victim_ci)
        .output()
        .unwrap();
    assert_eq!(
        out_eq_jit.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_eq_jit.stderr)
    );
    let eq_rows = assert_valid_jit_witness(&ev_eq, "ok", 0);
    assert_eq!(
        eq_rows
            .last()
            .unwrap()
            .get("entry_count")
            .and_then(JsonValue::as_int),
        Some(2)
    );

    let ev_sess_eq = tmp.path().join("ok_sess_equals.jsonl");
    let rep_sess_eq = tmp.path().join("ok_sess_report.json");
    let out_eq_sess = Command::new(cicode_bin())
        .args(["jit", "session"])
        .arg(format!("--plan={}", ok_plan.display()))
        .arg(format!("--dec-bin={}", fake_ok.display()))
        .arg(format!(
            "--cache-dir={}",
            tmp.path().join("cache_sess_eq").display()
        ))
        .arg(format!("--aod-root={}", aod_root_eq.display()))
        .arg(format!("--evidence={}", ev_sess_eq.display()))
        .arg(format!("--output={}", rep_sess_eq.display()))
        .output()
        .unwrap();
    assert_eq!(
        out_eq_sess.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_eq_sess.stderr)
    );
    assert_valid_jit_witness(&ev_sess_eq, "ok", 0);
    let rep_doc = parse_json(&fs::read_to_string(&rep_sess_eq).unwrap()).unwrap();
    assert_eq!(
        rep_doc.get("schema").and_then(JsonValue::as_str),
        Some("cicode.jit.session_report.v1")
    );

    // `--evidence=` (empty after `=`) MUST fail closed with exit 73 (`evidence_io`)!
    for args_slice in [
        vec![
            "jit".to_string(),
            "--evidence=".to_string(),
            victim_ci.display().to_string(),
        ],
        vec![
            "jit".to_string(),
            "--evidence=".to_string(),
            "--unknown-flag".to_string(),
        ],
        vec![
            "jit".to_string(),
            "session".to_string(),
            format!("--plan={}", ok_plan.display()),
            "--evidence=".to_string(),
        ],
    ] {
        let out_eq_empty = Command::new(cicode_bin())
            .current_dir(&clean_cwd)
            .args(&args_slice)
            .output()
            .unwrap();
        assert_eq!(
            out_eq_empty.status.code(),
            Some(73),
            "args={:?}",
            args_slice
        );
        assert!(String::from_utf8_lossy(&out_eq_empty.stderr).contains("evidence_io"));
    }

    // Duplicate `--evidence` MUST fail closed with exit 64 (`usage / invalid_arguments`)
    // WITHOUT creating or writing to either `dup_a.jsonl` or `dup_b.jsonl`!
    let dup_a = tmp.path().join("dup_a.jsonl");
    let dup_b = tmp.path().join("dup_b.jsonl");
    for dup_args in [
        vec![
            "jit".to_string(),
            "--evidence".to_string(),
            dup_a.display().to_string(),
            "--evidence".to_string(),
            dup_b.display().to_string(),
            victim_ci.display().to_string(),
        ],
        vec![
            "jit".to_string(),
            format!("--evidence={}", dup_a.display()),
            format!("--evidence={}", dup_b.display()),
            victim_ci.display().to_string(),
        ],
        vec![
            "jit".to_string(),
            "--evidence".to_string(),
            dup_a.display().to_string(),
            format!("--evidence={}", dup_b.display()),
            victim_ci.display().to_string(),
        ],
        vec![
            "jit".to_string(),
            "--unknown-flag".to_string(),
            "--evidence".to_string(),
            dup_a.display().to_string(),
            "--evidence".to_string(),
            dup_b.display().to_string(),
        ],
        vec![
            "jit".to_string(),
            "session".to_string(),
            format!("--plan={}", ok_plan.display()),
            "--evidence".to_string(),
            dup_a.display().to_string(),
            format!("--evidence={}", dup_b.display()),
        ],
    ] {
        let out_dup = Command::new(cicode_bin()).args(&dup_args).output().unwrap();
        assert_eq!(out_dup.status.code(), Some(64), "args={:?}", dup_args);
        assert!(
            String::from_utf8_lossy(&out_dup.stderr).contains("invalid_arguments"),
            "args={:?}",
            dup_args
        );
        assert!(
            !dup_a.exists() && !dup_b.exists(),
            "duplicate --evidence must NEVER create ambiguous witness files ({:?})",
            dup_args
        );
    }

    // Unknown subcommand-crossed flags (`-o` in `jit`, `-t` in `jit session`) before `--evidence` still emit 3-row witness!
    let cross_jit_ev = tmp.path().join("cross_jit_o.jsonl");
    let out_cross_jit = Command::new(cicode_bin())
        .args(["jit", "-o", "--evidence"])
        .arg(&cross_jit_ev)
        .arg(&victim_ci)
        .output()
        .unwrap();
    assert_eq!(out_cross_jit.status.code(), Some(64));
    assert_eq!(
        assert_valid_jit_witness(&cross_jit_ev, "error", 64).len(),
        3
    );

    let cross_sess_ev = tmp.path().join("cross_sess_t.jsonl");
    let out_cross_sess = Command::new(cicode_bin())
        .args(["jit", "session", "-t", "--evidence"])
        .arg(&cross_sess_ev)
        .output()
        .unwrap();
    assert_eq!(out_cross_sess.status.code(), Some(64));
    assert_eq!(
        assert_valid_jit_witness(&cross_sess_ev, "error", 64).len(),
        3
    );

    // =========================================================================
    // Defect 1.3: Separate-path collision guards (protecting inputs & outputs)
    // =========================================================================
    for col_args in [
        vec!["jit", "victim.ci", "--evidence", "victim.ci"],
        vec!["jit", "victim.ci", "--evidence=./victim.ci"],
        vec![
            "jit",
            "victim.ci",
            "--evidence",
            "./victim.ci",
            "--unknown-flag",
        ],
        vec![
            "jit",
            "victim.ci",
            "--catalog",
            "empty_catalog.json",
            "--evidence=./empty_catalog.json",
        ],
        vec![
            "jit",
            "victim.ci",
            "--setup=dummy_setup.json",
            "--evidence",
            "./dummy_setup.json",
        ],
        vec![
            "jit",
            "session",
            "--plan",
            "ok_plan.json",
            "--evidence",
            "./ok_plan.json",
        ],
        vec![
            "jit",
            "session",
            "--plan=ok_plan.json",
            "--evidence=./ok_plan.json",
            "--unknown-flag",
        ],
        vec![
            "jit",
            "session",
            "--plan=ok_plan.json",
            "--evidence=./victim.ci",
        ],
    ] {
        let out_col = Command::new(cicode_bin())
            .current_dir(tmp.path())
            .args(&col_args)
            .output()
            .unwrap();
        assert_eq!(out_col.status.code(), Some(73), "col_args={:?}", col_args);
        assert!(
            String::from_utf8_lossy(&out_col.stderr).contains("evidence_io"),
            "col_args={:?}",
            col_args
        );
        assert_eq!(
            fs::read_to_string(&victim_ci).unwrap(),
            victim_src,
            "victim.ci clobbered by {:?}",
            col_args
        );
        assert_eq!(
            fs::read_to_string(&ok_plan).unwrap(),
            ok_plan_src,
            "ok_plan.json clobbered by {:?}",
            col_args
        );
        assert_eq!(fs::read_to_string(&cat_json).unwrap(), cat_src);
        assert_eq!(fs::read_to_string(&setup_json).unwrap(), setup_src);
    }

    // Library-level `JitSession::admit` collision guard + `Drop` safety (`victim.ci` untouched even on drop)!
    {
        let mut sess = JitSession::open(JitConfig {
            dec_bin: Some(fake_ok.clone()),
            cache_dir: tmp.path().join("cache_lib_col"),
            evidence_path: Some(victim_ci.clone()),
            ..JitConfig::default()
        })
        .unwrap();
        let err = sess
            .admit(&victim_ci)
            .expect_err("admitting ci_path == evidence_path must fail with exit 73");
        assert_eq!(err.phase, "evidence");
        assert_eq!(err.code, "evidence_io");
        assert_eq!(err.exit_code, 73);
        drop(sess);
        assert_eq!(
            fs::read_to_string(&victim_ci).unwrap(),
            victim_src,
            "Drop for JitSession must NOT clobber colliding victim.ci"
        );
    }

    // `jit session --evidence same.jsonl -o ./same.jsonl` (and `--output=same.jsonl`) -> exit 73 before creating `same.jsonl`!
    let same_jsonl = tmp.path().join("same.jsonl");
    for out_flag in [
        vec!["-o".to_string(), "./same.jsonl".to_string()],
        vec!["--output=same.jsonl".to_string()],
    ] {
        let mut cmd = Command::new(cicode_bin());
        cmd.current_dir(tmp.path())
            .args(["jit", "session", "--plan=ok_plan.json"])
            .arg(format!("--dec-bin={}", fake_ok.display()))
            .arg("--evidence=same.jsonl")
            .args(&out_flag);
        let out_same = cmd.output().unwrap();
        assert_eq!(out_same.status.code(), Some(73), "out_flag={:?}", out_flag);
        assert!(String::from_utf8_lossy(&out_same.stderr).contains("evidence_io"));
        assert!(
            !same_jsonl.exists(),
            "colliding same.jsonl must not be written"
        );
    }

    // =========================================================================
    // Defect 1.4: Pre-validated `-o <output_path>` before session open & no post-close `?` exit 2
    // =========================================================================
    let bad_out_ev = tmp.path().join("bad_out_ev.jsonl");
    let bad_out_rep = tmp.path().join("no_such_dir").join("rep.json");
    let out_bad_rep = Command::new(cicode_bin())
        .args(["jit", "session", "--plan"])
        .arg(&ok_plan)
        .arg("--dec-bin")
        .arg(&fake_ok)
        .arg("--evidence")
        .arg(&bad_out_ev)
        .arg("-o")
        .arg(&bad_out_rep)
        .output()
        .unwrap();
    assert_eq!(
        out_bad_rep.status.code(),
        Some(64),
        "unwritable -o parent dir must fail cleanly (exit 64), NEVER exit 2 after status:ok"
    );
    let bad_out_rows = assert_valid_jit_witness(&bad_out_ev, "error", 64);
    assert_eq!(bad_out_rows.len(), 3);
    assert_eq!(
        bad_out_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("usage")
    );
    assert_eq!(
        bad_out_rows[1].get("code").and_then(JsonValue::as_str),
        Some("invalid_arguments")
    );

    // `-o` colliding with `--plan` or unit input (`./ok_plan.json` / `./victim.ci`) -> exit 64 + error witness, inputs untouched!
    for (idx, col_out_rel) in ["./ok_plan.json", "./victim.ci", ""]
        .into_iter()
        .enumerate()
    {
        let col_out_ev = tmp.path().join(format!("col_out_ev_{}.jsonl", idx));
        let out_col_rep = Command::new(cicode_bin())
            .current_dir(tmp.path())
            .args(["jit", "session", "--plan", "ok_plan.json", "--dec-bin"])
            .arg(&fake_ok)
            .arg("--evidence")
            .arg(&col_out_ev)
            .arg(format!("--output={}", col_out_rel))
            .output()
            .unwrap();
        assert_eq!(
            out_col_rep.status.code(),
            Some(64),
            "col_out_rel={:?}",
            col_out_rel
        );
        let rows = assert_valid_jit_witness(&col_out_ev, "error", 64);
        assert_eq!(rows.len(), 3);
        assert_eq!(fs::read_to_string(&ok_plan).unwrap(), ok_plan_src);
        assert_eq!(fs::read_to_string(&victim_ci).unwrap(), victim_src);
    }
}

#[test]
fn pass2_parser_recovery_and_trailing_dot_destination_regressions() {
    let tmp = TempDirGuard::new("pass2-adversarial-regressions");
    let valid_ci = tmp.path().join("valid_unit.ci");
    fs::write(
        &valid_ci,
        concat!(
            "use lexicon core\n\n",
            "scope simple_unit frozen:\n",
            "    given immutable count x = 5\n",
            "    step s0:\n",
            "        verify x >= 0 strictly\n",
            "        otherwise hold with HOLD_NEG_X\n",
            "    step s1 after s0:\n",
            "        compute x + 2 from x + 2\n",
            "        yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 0\n"
        ),
    )
    .unwrap();

    let guest_runs_file = tmp.path().join("guest_runs.txt");
    let counting_fake_dec = tmp.path().join("counting_fake_dec.sh");
    write_executable_script(
        &counting_fake_dec,
        &format!(
            r#"#!/bin/sh
set -eu
if [ "$#" -eq 1 ] && [ "$1" = "jit" ]; then
    echo "usage: dec jit [--evidence <path>] <file.dec>" >&2
    exit 64
fi
printf "ran\n" >> "{runs}"
SUB_EV=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --evidence)
            shift
            SUB_EV="$1"
            ;;
        --evidence=*)
            SUB_EV="${{1#--evidence=}}"
            ;;
    esac
    shift
done
SHA_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_C="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
cat <<EOF > "$SUB_EV"
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":0,"event":"start","requested_backend":"jit","target_abi":"dec-num-jit-linux-x86_64-v1","process_id":4242,"compiler_sha256":"$SHA_C","runtime_sha256":"$SHA_C"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":1,"event":"compiled","unit_id":"$SHA_C","entry":"main","code_sha256":"$SHA_A","signature":{{"parameters":[],"result":"()"}},"sources":[{{"path":"main.dec","sha256":"$SHA_C"}}]}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":2,"event":"ready","unit_id":"$SHA_C","code_sha256":"$SHA_A","process_id":4242,"target_abi":"dec-num-jit-linux-x86_64-v1"}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":3,"event":"entered","unit_id":"$SHA_C","code_sha256":"$SHA_A","call_id":1,"entry_count":1,"actual_backend":"jit","process_id":4242}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":4,"event":"returned","unit_id":"$SHA_C","call_id":1,"value":{{"kind":"unit"}}}}
{{"schema":"aod.dec.jit.events.v1","acceptance_id":"JIT","run_id":"fake-sub","seq":5,"event":"end","status":"ok","exit":0,"entry_count":1,"return_count":1}}
EOF
exit 0
"#,
            runs = guest_runs_file.display()
        ),
    );

    // =========================================================================
    // Defect 2.A: Malformed top-level & nested indentation in `cicode check` and `cicode jit --evidence`
    // =========================================================================
    for (tag, bad_src) in [
        ("top_level_indent", "  unexpected_indented_line\n"),
        (
            "nested_scope_indent",
            concat!(
                "scope probe_ok:\n",
                "  target: \"x86_64-linux\"\n",
                "  entrypoint main() -> Int:\n",
                "    emit 42\n"
            ),
        ),
        (
            "step_non_ident_and_nested",
            concat!(
                "use lexicon core\n",
                "scope broken_step frozen:\n",
                "    step s0:\n",
                "        123\n",
                "        : bogus\n",
                "        when :\n",
                "            compute x from 1\n"
            ),
        ),
    ] {
        let bad_ci = tmp.path().join(format!("{}.ci", tag));
        fs::write(&bad_ci, bad_src).unwrap();

        let chk = Command::new(cicode_bin())
            .args(["check"])
            .arg(&bad_ci)
            .output()
            .unwrap();
        assert_eq!(chk.status.code(), Some(1), "check {}", tag);

        let ev_path = tmp.path().join(format!("{}_ev.jsonl", tag));
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&counting_fake_dec)
            .arg("--cache-dir")
            .arg(tmp.path().join(format!("cache_{}", tag)))
            .arg("--evidence")
            .arg(&ev_path)
            .arg(&bad_ci)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(65),
            "jit {} stderr={}",
            tag,
            String::from_utf8_lossy(&jit_out.stderr)
        );
        let rows = assert_valid_jit_witness(&ev_path, "error", 65);
        assert_eq!(rows.len(), 3, "{}", tag);
        assert_eq!(
            rows[1].get("phase").and_then(JsonValue::as_str),
            Some("compile")
        );
        assert_eq!(
            rows[1].get("code").and_then(JsonValue::as_str),
            Some("invalid_source")
        );
    }
    assert!(
        !guest_runs_file.exists(),
        "guest must never run on malformed source"
    );

    // =========================================================================
    // Defect 2.B: Nonexistent paths ending in `/.`, `/..`, `..`, `\.`, `\..` rejected BEFORE running guest
    // =========================================================================
    let ok_plan = tmp.path().join("ok_plan.json");
    fs::write(
        &ok_plan,
        format!(
            r#"{{"units":[{{"id":"u1","file":"{}"}}],"calls":[{{"unit":"u1"}}]}}"#,
            valid_ci.display()
        ),
    )
    .unwrap();

    let bad_dot_paths = [
        PathBuf::from(".."),
        PathBuf::from(format!("{}/no_such_dir/.", tmp.path().display())),
        PathBuf::from(format!("{}/no_such_dir/..", tmp.path().display())),
        PathBuf::from(format!("{}/no_such_dir\\.", tmp.path().display())),
        PathBuf::from(format!("{}/no_such_dir\\..", tmp.path().display())),
    ];

    for (idx, bad_dest) in bad_dot_paths.iter().enumerate() {
        // 1. `JitSession::open` rejects `evidence_path` with `evidence / evidence_io` (exit 73)
        let open_err = JitSession::open(JitConfig {
            dec_bin: Some(counting_fake_dec.clone()),
            cache_dir: tmp.path().join(format!("cache_open_dot_{}", idx)),
            evidence_path: Some(bad_dest.clone()),
            ..JitConfig::default()
        })
        .err()
        .expect("trailing-dot directory path must be rejected in JitSession::open");
        assert_eq!(open_err.phase, "evidence", "{:?}", bad_dest);
        assert_eq!(open_err.code, "evidence_io", "{:?}", bad_dest);
        assert_eq!(open_err.exit_code, 73, "{:?}", bad_dest);

        // 2. `cicode jit --evidence <bad_dest>` rejects upfront with exit 73 without running guest
        let jit_ev_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&counting_fake_dec)
            .arg("--evidence")
            .arg(bad_dest)
            .arg(&valid_ci)
            .output()
            .unwrap();
        assert_eq!(jit_ev_out.status.code(), Some(73), "{:?}", bad_dest);
        assert!(String::from_utf8_lossy(&jit_ev_out.stderr).contains("evidence_io"));

        // 3. `cicode jit session -o <bad_dest> --evidence <ev>` fails pre-session with exit 64 + 3-row witness without running guest
        let sess_ev = tmp.path().join(format!("sess_dot_ev_{}.jsonl", idx));
        let sess_out = Command::new(cicode_bin())
            .args(["jit", "session", "--plan"])
            .arg(&ok_plan)
            .arg("--dec-bin")
            .arg(&counting_fake_dec)
            .arg("--evidence")
            .arg(&sess_ev)
            .arg("-o")
            .arg(bad_dest)
            .output()
            .unwrap();
        assert_eq!(
            sess_out.status.code(),
            Some(64),
            "bad_dest={:?} stderr={}",
            bad_dest,
            String::from_utf8_lossy(&sess_out.stderr)
        );
        let sess_rows = assert_valid_jit_witness(&sess_ev, "error", 64);
        assert_eq!(sess_rows.len(), 3, "{:?}", bad_dest);
        assert_eq!(
            sess_rows[1].get("phase").and_then(JsonValue::as_str),
            Some("usage")
        );
        assert_eq!(
            sess_rows[1].get("code").and_then(JsonValue::as_str),
            Some("invalid_arguments")
        );
    }

    assert!(
        !guest_runs_file.exists(),
        "guest code must NEVER execute when --evidence or -o has trailing /. or /.."
    );
}

#[test]
fn w3_p0_1_precedence_hashes_fmt_idempotence_and_direct_ast_operand_override() {
    let tmp = TempDirGuard::new("w3-p0-1");
    let reg = LexiconRegistry::with_builtins().unwrap();

    // 1. Distinct scope_semantic_sha256 & Graph SHA-256 across precedence-sensitive AST pairs.
    let pairs = [
        ("-(3 + 4)", "(-3) + 4"),
        ("not (k == 1 and k == 2)", "(not (k == 1)) and k == 2"),
        ("(p + q).f", "p + q.f"),
        ("(-p).f", "-(p.f)"),
        ("10 - (3 + 4)", "(10 - 3) + 4"),
        ("10 - (3 - 4)", "(10 - 3) - 4"),
        ("12 / (3 * 2)", "(12 / 3) * 2"),
        ("12 / (6 / 2)", "(12 / 6) / 2"),
        ("(k == 1) == true", "k == (1 == 1)"),
    ];
    for (idx, (lhs_expr, rhs_expr)) in pairs.iter().enumerate() {
        let mk = |ex: &str| {
            format!(
                concat!(
                    "use lexicon core\n",
                    "define noun rec:\n",
                    "    f: count\n\n",
                    "scope s_{} frozen:\n",
                    "    given immutable count k = 1\n",
                    "    given immutable rec p\n",
                    "    given immutable rec q\n",
                    "    step s1:\n",
                    "        verify k == 1 strictly\n",
                    "        otherwise hold with HOLD_BAD_K\n",
                    "        then\n",
                    "        derive from ({})\n",
                    "        yielding immutable value y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        k != 1\n"
                ),
                idx, ex
            )
        };
        let ca = check_source("lhs.ci", &mk(lhs_expr), &reg, true);
        let cb = check_source("rhs.ci", &mk(rhs_expr), &reg, true);
        assert!(
            ca.rubric.is_converged(),
            "{}: {:?}",
            lhs_expr,
            ca.diagnostics
        );
        assert!(
            cb.rubric.is_converged(),
            "{}: {:?}",
            rhs_expr,
            cb.diagnostics
        );
        assert_ne!(
            cicode_front::ast::scope_semantic_sha256(&ca.program.scopes[0]),
            cicode_front::ast::scope_semantic_sha256(&cb.program.scopes[0]),
            "scope_semantic_sha256 collided for {} vs {}",
            lhs_expr,
            rhs_expr
        );
        assert_ne!(
            ca.dags[0].graph_sha256, cb.dags[0].graph_sha256,
            "graph_sha256 collided for {} vs {}",
            lhs_expr, rhs_expr
        );
    }

    // 2. `cicode fmt` on `derive from (k == 1 and k == 1)` is idempotent and `[11111111]`.
    let fmt_ci = tmp.path().join("fmt_logic_prep.ci");
    fs::write(
        &fmt_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fmt_logic frozen:\n",
            "    given immutable count k = 1\n",
            "    step s1:\n",
            "        verify k == 1 strictly\n",
            "        otherwise hold with HOLD_BAD_K\n",
            "        then\n",
            "        derive from (k == 1 and k == 1)\n",
            "        yielding immutable verdict ok\n",
            "        then\n",
            "        derive from -(3 + 4)\n",
            "        yielding immutable count neg7\n",
            "    emit ok, neg7\n",
            "    falsify when:\n",
            "        k != 1\n"
        ),
    )
    .unwrap();
    let fmt_out1 = Command::new(cicode_bin())
        .arg("fmt")
        .arg(&fmt_ci)
        .output()
        .unwrap();
    assert!(
        fmt_out1.status.success(),
        "{}",
        String::from_utf8_lossy(&fmt_out1.stderr)
    );
    let formatted1 = String::from_utf8(fmt_out1.stdout).unwrap();
    let fmt_ci_2 = tmp.path().join("fmt_logic_prep_2.ci");
    fs::write(&fmt_ci_2, &formatted1).unwrap();
    let chk = Command::new(cicode_bin())
        .args(["check", "--strict"])
        .arg(&fmt_ci_2)
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "formatted file failed check: {}\n{}",
        String::from_utf8_lossy(&chk.stdout),
        formatted1
    );
    let fmt_out2 = Command::new(cicode_bin())
        .arg("fmt")
        .arg(&fmt_ci_2)
        .output()
        .unwrap();
    assert!(fmt_out2.status.success());
    assert_eq!(formatted1, String::from_utf8(fmt_out2.stdout).unwrap());

    // 3. `cicode run --backend ci-dag` ([P1-L1.5]) and `cicode jit` ([P0-1]) on `-(3 + 4)` output `-7`
    //    both without `--operand` and with `--operand k=1`!
    let neg7_ci = tmp.path().join("neg7.ci");
    fs::write(
        &neg7_ci,
        concat!(
            "use lexicon core\n",
            "define noun int = count\n\n",
            "scope neg7_scope frozen:\n",
            "    given immutable int k = 1\n",
            "    step s1:\n",
            "        verify k == 1 strictly\n",
            "        otherwise hold with HOLD_BAD_K\n",
            "        then\n",
            "        derive from -(3 + 4)\n",
            "        yielding immutable int y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        k != 1\n"
        ),
    )
    .unwrap();

    let dag_run = Command::new(cicode_bin())
        .args(["run", "--backend", "ci-dag", "--json"])
        .arg(&neg7_ci)
        .output()
        .unwrap();
    assert!(
        dag_run.status.success(),
        "{}",
        String::from_utf8_lossy(&dag_run.stderr)
    );
    let dag_doc = parse_json(&String::from_utf8(dag_run.stdout).unwrap()).unwrap();
    assert_eq!(
        dag_doc
            .get("emits")
            .and_then(|e| e.get("y"))
            .and_then(JsonValue::as_int),
        Some(-7)
    );

    if let Some((dec_bin, aod_root)) = live_jit_env() {
        for extra in [Vec::<&str>::new(), vec!["--operand", "k=1"]] {
            let jit_out = Command::new(cicode_bin())
                .arg("jit")
                .arg("--dec-bin")
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .args(&extra)
                .arg(&neg7_ci)
                .output()
                .unwrap();
            assert!(
                jit_out.status.success(),
                "jit {:?} failed: {}",
                extra,
                String::from_utf8_lossy(&jit_out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&jit_out.stdout).trim(), "-7");
        }
    }
}

#[test]
fn w3_p0_2_lazy_nested_when_hold_trap_and_guard_when_conformance() {
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };
    let tmp = TempDirGuard::new("w3-p0-2");

    // 1. Nested 2-level and 3-level yielding `when` (`x = 25 -> 3`, `x = 15 -> 2`, `x = 5 -> 1`, `x = -1 -> 0`).
    let nested_ci = tmp.path().join("nested_when.ci");
    fs::write(
        &nested_ci,
        concat!(
            "use lexicon core\n\n",
            "scope nested_when frozen:\n",
            "    given immutable count x = 15\n",
            "    step s1:\n",
            "        when x > 0:\n",
            "            when x > 10:\n",
            "                when x > 20:\n",
            "                    derive from 3\n",
            "                    yielding immutable count y\n",
            "                otherwise:\n",
            "                    derive from 2\n",
            "                    yielding immutable count y\n",
            "            otherwise:\n",
            "                derive from 1\n",
            "                yielding immutable count y\n",
            "        otherwise:\n",
            "            derive from 0\n",
            "            yielding immutable count y\n",
            "    step check_y after s1:\n",
            "        verify y >= 0 strictly\n",
            "        otherwise hold with HOLD_BAD_Y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 0\n"
        ),
    )
    .unwrap();

    for (arg_x, expected_y) in [("25", "3"), ("15", "2"), ("5", "1"), ("-1", "0")] {
        let out = Command::new(cicode_bin())
            .arg("jit")
            .arg("--dec-bin")
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&nested_ci)
            .args(["--", arg_x])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "nested when x={} failed: {}",
            arg_x,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected_y);
    }

    // 2. Yielding `when` with `hold with HOLD_NEG` in one branch:
    //    `x = -5` -> exit 74 with valid failure witness; `x = 5` -> `15`, exit 0!
    let hold_when_ci = tmp.path().join("hold_when.ci");
    fs::write(
        &hold_when_ci,
        concat!(
            "use lexicon core\n\n",
            "scope hold_when frozen:\n",
            "    given immutable count x = 5\n",
            "    step s1:\n",
            "        when x < 0:\n",
            "            hold with HOLD_NEG\n",
            "        otherwise:\n",
            "            derive from x + 10\n",
            "            yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 10\n"
        ),
    )
    .unwrap();

    let ev_ok = tmp.path().join("hold_when_ok.jsonl");
    let ok_out = Command::new(cicode_bin())
        .arg("jit")
        .arg("--dec-bin")
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&ev_ok)
        .arg(&hold_when_ci)
        .args(["--", "5"])
        .output()
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "15");
    assert_valid_jit_witness(&ev_ok, "ok", 0);

    let ev_trap = tmp.path().join("hold_when_trap.jsonl");
    let trap_out = Command::new(cicode_bin())
        .arg("jit")
        .arg("--dec-bin")
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&ev_trap)
        .arg(&hold_when_ci)
        .args(["--", "-5"])
        .output()
        .unwrap();
    assert_eq!(trap_out.status.code(), Some(74));
    assert!(trap_out.stdout.is_empty());
    assert_valid_jit_witness(&ev_trap, "error", 74);

    // 3. Non-yielding guard `when` with false-branch `verify x == -999`, second `when`, and `otherwise`:
    //    untaken `verify x == -999` MUST NOT fire when `x = 5`; taken `otherwise` `verify x < 100` fires when `x = 150`!
    let guard_when_ci = tmp.path().join("guard_when.ci");
    fs::write(
        &guard_when_ci,
        concat!(
            "use lexicon core\n\n",
            "scope guard_when frozen:\n",
            "    given immutable count x = 5\n",
            "    step s1:\n",
            "        when x < 0:\n",
            "            verify x == -999 strictly\n",
            "            otherwise hold with HOLD_UNTAKEN_NEG\n",
            "        when x == 0:\n",
            "            hold with HOLD_ZERO\n",
            "        otherwise:\n",
            "            verify x < 100 strictly\n",
            "            otherwise hold with HOLD_TOO_LARGE\n",
            "    step s2 after s1:\n",
            "        derive from x + 1\n",
            "        yielding immutable count out_v\n",
            "    emit out_v\n",
            "    falsify when:\n",
            "        out_v <= 0\n"
        ),
    )
    .unwrap();

    let g_ok = Command::new(cicode_bin())
        .arg("jit")
        .arg("--dec-bin")
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&guard_when_ci)
        .args(["--", "5"])
        .output()
        .unwrap();
    assert_eq!(
        g_ok.status.code(),
        Some(0),
        "false-branch verify fired eagerly: {}",
        String::from_utf8_lossy(&g_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&g_ok.stdout).trim(), "6");

    for bad_x in ["0", "150", "-5"] {
        let g_fail = Command::new(cicode_bin())
            .arg("jit")
            .arg("--dec-bin")
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&guard_when_ci)
            .args(["--", bad_x])
            .output()
            .unwrap();
        assert_eq!(
            g_fail.status.code(),
            Some(74),
            "expected exit 74 for guard_when x={}",
            bad_x
        );
    }
}

#[test]
fn w3_p0_3_and_p1_l1_2_markov_ref_contract_compare_invariants_and_horizon_42() {
    let tmp = TempDirGuard::new("w3-p0-3");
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
      "1H": ["proton", "electron"],
      "2H": ["proton", "neutron", "electron"],
      "3H": ["proton", "neutron", "neutron", "electron"]
    },
    "duration_by_carrier": {
      "proton": 61,
      "neutron": 137,
      "electron": 9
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
    "boundary": "post-formation oriented contacts at the prepared outer closure",
    "window": "end of formation through the first outer commit"
  }
}
"#;
    let setup_path = tmp.path().join("setup.json");
    fs::write(&setup_path, setup_json).unwrap();

    // [P1-L1.2] Horizon [0, 42] (`3^42` denominator) succeeds without i128 overflow!
    let setup_42 = tmp.path().join("setup_42.json");
    let out_42 = tmp.path().join("full_42.json");
    fs::write(
        &setup_42,
        setup_json.replace("\"window_steps\": [0, 4]", "\"window_steps\": [0, 42]"),
    )
    .unwrap();
    let an_42 = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&setup_42)
        .args(["--contract", "aod.markov.full_state.v1", "--output"])
        .arg(&out_42)
        .output()
        .unwrap();
    assert!(
        an_42.status.success(),
        "Q4 horizon [0, 42] overflowed: {}",
        String::from_utf8_lossy(&an_42.stderr)
    );
    let cmp_42 = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&setup_42)
        .arg("--left")
        .arg(&out_42)
        .arg("--right")
        .arg(&out_42)
        .output()
        .unwrap();
    assert!(
        cmp_42.status.success(),
        "compare on [0, 42] failed: {}",
        String::from_utf8_lossy(&cmp_42.stderr)
    );

    // Builtin cicode `full_state.v1` baseline for [0, 4].
    let cicode_full = tmp.path().join("cicode_full.json");
    let an_ci = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "--output"])
        .arg(&cicode_full)
        .output()
        .unwrap();
    assert!(an_ci.status.success());
    let base_doc = parse_json(&fs::read_to_string(&cicode_full).unwrap()).unwrap();

    // Fail-closed invariant negative controls on `cicode compare`:
    // (a) Missing/stripped `states` / `full_states` on `aod.markov.full_state.v1` MUST NOT pass with `full_state_checked: false`!
    let mut stripped_states = base_doc.clone();
    if let JsonValue::Object(root) = &mut stripped_states {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                c0.remove("full_states");
            }
        }
    }
    let stripped_path = tmp.path().join("stripped_states.json");
    fs::write(&stripped_path, stripped_states.to_pretty_string()).unwrap();
    let cmp_stripped = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&setup_path)
        .arg("--left")
        .arg(&stripped_path)
        .arg("--right")
        .arg(&stripped_path)
        .output()
        .unwrap();
    assert!(
        !cmp_stripped.status.success(),
        "stripped full_states must fail closed, never pass with full_state_checked:false"
    );

    // (b) Duplicate state key in array -> FAIL!
    let mut dup_state_doc = base_doc.clone();
    if let JsonValue::Object(root) = &mut dup_state_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(st)) = c0.get_mut("full_states") {
                    st[1] = st[0].clone();
                }
            }
        }
    }
    let dup_state_path = tmp.path().join("dup_state.json");
    fs::write(&dup_state_path, dup_state_doc.to_pretty_string()).unwrap();
    assert!(
        !Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&dup_state_path)
            .output()
            .unwrap()
            .status
            .success()
    );

    // (c) Duplicate shell key in array -> FAIL!
    let mut dup_shell_doc = base_doc.clone();
    if let JsonValue::Object(root) = &mut dup_shell_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(sh)) = c0.get_mut("bins") {
                    sh[1] = sh[0].clone();
                }
            }
        }
    }
    let dup_shell_path = tmp.path().join("dup_shell.json");
    fs::write(&dup_shell_path, dup_shell_doc.to_pretty_string()).unwrap();
    assert!(
        !Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&dup_shell_path)
            .output()
            .unwrap()
            .status
            .success()
    );

    // (d) Negative mass & non-unit sum & shell-projection mismatch -> FAIL!
    let mut bad_proj_doc = base_doc.clone();
    if let JsonValue::Object(root) = &mut bad_proj_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(sh)) = c0.get_mut("bins") {
                    // Swap shell 0 (`1/9`) and shell 4 (`2/9`) so shells still sum to 1 and are >= 0,
                    // but disagree with the state-to-shell Hamming projection!
                    let m0 = sh[0].get("mass").cloned().unwrap();
                    let m4 = sh[4].get("mass").cloned().unwrap();
                    if let JsonValue::Object(b0) = &mut sh[0] {
                        b0.insert("mass".to_string(), m4);
                    }
                    if let JsonValue::Object(b4) = &mut sh[4] {
                        b4.insert("mass".to_string(), m0);
                    }
                }
            }
        }
    }
    let bad_proj_path = tmp.path().join("bad_proj.json");
    fs::write(&bad_proj_path, bad_proj_doc.to_pretty_string()).unwrap();
    assert!(
        !Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&bad_proj_path)
            .output()
            .unwrap()
            .status
            .success(),
        "state-to-shell projection mismatch must fail closed"
    );

    // (e) Negative mass -> FAIL!
    let mut neg_mass_doc = base_doc.clone();
    if let JsonValue::Object(root) = &mut neg_mass_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(sh)) = c0.get_mut("bins") {
                    if let JsonValue::Object(b0) = &mut sh[0] {
                        b0.insert("mass".to_string(), JsonValue::Str("-1/9".to_string()));
                    }
                }
            }
        }
    }
    let neg_mass_path = tmp.path().join("neg_mass.json");
    fs::write(&neg_mass_path, neg_mass_doc.to_pretty_string()).unwrap();
    assert!(
        !Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&neg_mass_path)
            .output()
            .unwrap()
            .status
            .success(),
        "negative mass must fail closed"
    );

    // (f) Non-unit sum -> FAIL!
    let mut non_unit_doc = base_doc.clone();
    if let JsonValue::Object(root) = &mut non_unit_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                if let Some(JsonValue::Array(sh)) = c0.get_mut("bins") {
                    if let JsonValue::Object(b0) = &mut sh[0] {
                        b0.insert("mass".to_string(), JsonValue::Str("2/9".to_string()));
                    }
                }
            }
        }
    }
    let non_unit_path = tmp.path().join("non_unit.json");
    fs::write(&non_unit_path, non_unit_doc.to_pretty_string()).unwrap();
    assert!(
        !Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&non_unit_path)
            .output()
            .unwrap()
            .status
            .success(),
        "non-unit probability sum must fail closed"
    );

    // Live 3-producer cross-check: `cicode`, `dec-markov` stdout, and real `aod/markov` (`markov_ref`)!
    if let Some(markov_bin) = find_markov_bin(tmp.path()) {
        let ext_fix = tmp.path().join("markov_ref_fixture.json");
        let an_ext_fix = Command::new(cicode_bin())
            .args(["analyze", "--setup"])
            .arg(&setup_path)
            .args(["--contract", "aod.markov.fixture.v1", "--markov-bin"])
            .arg(&markov_bin)
            .arg("--output")
            .arg(&ext_fix)
            .output()
            .unwrap();
        assert!(
            an_ext_fix.status.success(),
            "cicode analyze --markov-bin fixture.v1 failed: {}",
            String::from_utf8_lossy(&an_ext_fix.stderr)
        );

        let ext_full = tmp.path().join("markov_ref_full.json");
        let an_ext_full = Command::new(cicode_bin())
            .args(["analyze", "--setup"])
            .arg(&setup_path)
            .args(["--contract", "aod.markov.full_state.v1", "--markov-bin"])
            .arg(&markov_bin)
            .arg("--output")
            .arg(&ext_full)
            .output()
            .unwrap();
        assert!(
            an_ext_full.status.success(),
            "cicode analyze --markov-bin full_state.v1 failed: {}",
            String::from_utf8_lossy(&an_ext_full.stderr)
        );

        let cmp_rep = tmp.path().join("cmp_cicode_vs_markov_ref.json");
        let cmp_live = Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&cicode_full)
            .arg("--right")
            .arg(&ext_full)
            .arg("-o")
            .arg(&cmp_rep)
            .output()
            .unwrap();
        assert!(
            cmp_live.status.success(),
            "cicode vs markov_ref compare failed: {}",
            String::from_utf8_lossy(&cmp_live.stderr)
        );
        let rep_json = parse_json(&fs::read_to_string(&cmp_rep).unwrap()).unwrap();
        assert_eq!(
            rep_json
                .get("full_state_checked")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            rep_json.get("passed").and_then(JsonValue::as_bool),
            Some(true)
        );

        // Same-shell state-swapped `markov_ref` JSON (`full_states` key!) MUST FAIL `cicode compare`!
        let mut swapped_ext = parse_json(&fs::read_to_string(&ext_full).unwrap()).unwrap();
        if let JsonValue::Object(root) = &mut swapped_ext {
            if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
                if let Some(JsonValue::Object(c0)) = cases.first_mut() {
                    if let Some(JsonValue::Array(fs_arr)) = c0.get_mut("full_states") {
                        // Vertex 3 (shell 2): swap incoming_axis 0 (idx 12) and incoming_axis 2 (idx 14)
                        let m_a = fs_arr[12].get("mass").cloned().unwrap();
                        let m_b = fs_arr[14].get("mass").cloned().unwrap();
                        assert_ne!(m_a, m_b);
                        if let JsonValue::Object(sa) = &mut fs_arr[12] {
                            sa.insert("mass".to_string(), m_b);
                        }
                        if let JsonValue::Object(sb) = &mut fs_arr[14] {
                            sb.insert("mass".to_string(), m_a);
                        }
                    }
                }
            }
        }
        let swapped_ext_path = tmp.path().join("markov_ref_swapped.json");
        let swapped_rep_path = tmp.path().join("markov_ref_swapped_rep.json");
        fs::write(&swapped_ext_path, swapped_ext.to_pretty_string()).unwrap();
        let cmp_swap = Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&setup_path)
            .arg("--left")
            .arg(&ext_full)
            .arg("--right")
            .arg(&swapped_ext_path)
            .arg("-o")
            .arg(&swapped_rep_path)
            .output()
            .unwrap();
        assert!(
            !cmp_swap.status.success(),
            "same-shell swapped markov_ref full_state.v1 JSON must fail compare"
        );
        let swap_rep = parse_json(&fs::read_to_string(&swapped_rep_path).unwrap()).unwrap();
        assert_eq!(
            swap_rep
                .get("full_state_checked")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            swap_rep.get("shells_equal").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            swap_rep.get("passed").and_then(JsonValue::as_bool),
            Some(false)
        );

        // Also compare `dec-markov` native stdout directly against `markov_ref` `full_state.v1` JSON!
        if let Some((dec_bin, aod_root)) = live_jit_env() {
            let markov_ci = tmp.path().join("q4_live.ci");
            fs::write(
                &markov_ci,
                concat!(
                    "use lexicon core\n",
                    "use lexicon markov\n\n",
                    "scope q4_four_moves frozen:\n",
                    "    given immutable finite_model model\n",
                    "    given immutable window cuts = (0, 4]\n",
                    "    step p:\n",
                    "        propagate model over cuts\n",
                    "        yielding immutable distribution endpoint\n",
                    "    emit endpoint\n",
                    "    falsify when:\n",
                    "        endpoint.total != 1\n"
                ),
            )
            .unwrap();
            let dec_out = Command::new(cicode_bin())
                .args(["jit", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg("--setup")
                .arg(&setup_path)
                .arg(&markov_ci)
                .output()
                .unwrap();
            assert!(dec_out.status.success());
            let dec_stdout_path = tmp.path().join("dec_markov.stdout");
            fs::write(&dec_stdout_path, &dec_out.stdout).unwrap();

            let cmp_dec_vs_ref = Command::new(cicode_bin())
                .args(["compare", "--setup"])
                .arg(&setup_path)
                .arg("--left")
                .arg(&dec_stdout_path)
                .arg("--right")
                .arg(&ext_full)
                .output()
                .unwrap();
            assert!(
                cmp_dec_vs_ref.status.success(),
                "dec-markov stdout vs markov_ref JSON compare failed: {}",
                String::from_utf8_lossy(&cmp_dec_vs_ref.stderr)
            );

            // Corrupting native stdout with a duplicate shell line or projection mismatch fails closed!
            let mut dup_stdout = String::from_utf8(dec_out.stdout).unwrap();
            dup_stdout.push_str("shell 0 0\n");
            let dup_stdout_path = tmp.path().join("dec_markov_dup.stdout");
            fs::write(&dup_stdout_path, dup_stdout).unwrap();
            assert!(
                !Command::new(cicode_bin())
                    .args(["compare", "--setup"])
                    .arg(&setup_path)
                    .arg("--left")
                    .arg(&dup_stdout_path)
                    .arg("--right")
                    .arg(&ext_full)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
    }
}

#[test]
fn w3_p1_foreach_hygiene_typed_operands_timeline_comments_scalar_eval_and_p2_cli_args() {
    let tmp = TempDirGuard::new("w3-p1-p2");

    // 1. [P1-L1.4] Leading `#` comments before `use timeline` work end-to-end via CLI check & run!
    let commented_tl = tmp.path().join("commented_timeline.ci");
    fs::write(
        &commented_tl,
        concat!(
            "# leading comment header\n",
            "   # indented comment\n",
            "use timeline primary_schedule.\n",
            "bind reference ref_clock.\n",
            "bind event 901 at due 100 on ref_clock.\n",
            "repeat event 901 every 14 bips.\n",
            "observe ref_clock at 100, 114.\n"
        ),
    )
    .unwrap();
    let tl_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&commented_tl)
        .output()
        .unwrap();
    assert!(
        tl_run.status.success(),
        "commented use timeline failed: {}",
        String::from_utf8_lossy(&tl_run.stderr)
    );

    // 2. [P1-L1.5] Pure scalar expressions (`Int`, `Ratio`, `Bool`, `Str`) evaluate accurately in `cicode run --backend ci-dag`!
    let scalar_ci = tmp.path().join("scalar_eval.ci");
    fs::write(
        &scalar_ci,
        concat!(
            "use lexicon core\n\n",
            "scope scalar_eval frozen:\n",
            "    given immutable count a = 10\n",
            "    given immutable count b = 4\n",
            "    given immutable value label = \"hello\"\n",
            "    step s1:\n",
            "        derive from (a - b) * 3\n",
            "        yielding immutable count prod\n",
            "        then\n",
            "        compute from (3 + 4) / 2\n",
            "        yielding immutable ratio half7\n",
            "        then\n",
            "        derive from (prod == 18 and a > b)\n",
            "        yielding immutable verdict ok\n",
            "        then\n",
            "        derive from label\n",
            "        yielding immutable value out_label\n",
            "        then\n",
            "        verify prod == 18 strictly\n",
            "        otherwise hold with HOLD_BAD_PROD\n",
            "    emit prod, half7, ok, out_label\n",
            "    falsify when:\n",
            "        prod != 18\n"
        ),
    )
    .unwrap();
    let sc_run = Command::new(cicode_bin())
        .args(["run", "--backend", "ci-dag", "--json"])
        .arg(&scalar_ci)
        .output()
        .unwrap();
    assert!(
        sc_run.status.success(),
        "{}",
        String::from_utf8_lossy(&sc_run.stderr)
    );
    let sc_doc = parse_json(&String::from_utf8(sc_run.stdout).unwrap()).unwrap();
    let emits = sc_doc.get("emits").unwrap();
    assert_eq!(emits.get("prod").and_then(JsonValue::as_int), Some(18));
    assert_eq!(
        emits
            .get("half7")
            .and_then(|v| v.get("rational"))
            .and_then(JsonValue::as_str),
        Some("7/2")
    );
    assert_eq!(emits.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        emits.get("out_label").and_then(JsonValue::as_str),
        Some("hello")
    );

    // 3. [P1-L1.1] Reserved `__cicode_` identifier is rejected fail-closed by `compile --target dec-pure`!
    let reserved_ci = tmp.path().join("reserved_ident.ci");
    fs::write(
        &reserved_ci,
        concat!(
            "use lexicon core\n\n",
            "scope bad_reserved frozen:\n",
            "    given immutable count __cicode_acc = 1\n",
            "    step s1:\n",
            "        derive from __cicode_acc + 1\n",
            "        yielding immutable count y\n",
            "        then\n",
            "        verify y > 0 strictly\n",
            "        otherwise hold with HOLD_BAD_Y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 0\n"
        ),
    )
    .unwrap();
    let res_comp = Command::new(cicode_bin())
        .args(["compile", "--target", "dec-pure"])
        .arg(&reserved_ci)
        .output()
        .unwrap();
    assert!(!res_comp.status.success());

    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // 4. [P1-L1.1] Live `for each` AST identifier lookup (`acc_var = "s"` with `x * scale` -> `60`, NOT `30`!)
    //    AND user variables named `n`, `idx`, `xs` alongside `for each` without parameter collision!
    let foreach_ci = tmp.path().join("foreach_hygiene.ci");
    fs::write(
        &foreach_ci,
        concat!(
            "use lexicon core\n\n",
            "scope foreach_hygiene frozen:\n",
            "    given immutable count scale = 10\n",
            "    given immutable count n = 100\n",
            "    given immutable count idx = 200\n",
            "    given immutable count xs = 300\n",
            "    step fold_scale:\n",
            "        for each count x over bounded [1, 2, 3] at most 3:\n",
            "            derive from x * scale\n",
            "            yielding immutable count s\n",
            "    step combine after fold_scale:\n",
            "        derive from s + (n + idx + xs) - 600\n",
            "        yielding immutable count final_s\n",
            "        then\n",
            "        verify final_s == 60 strictly\n",
            "        otherwise hold with HOLD_BAD_FOLD\n",
            "    emit s, final_s\n",
            "    falsify when:\n",
            "        s != 60\n"
        ),
    )
    .unwrap();
    let fe_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&foreach_ci)
        .output()
        .unwrap();
    assert!(
        fe_out.status.success(),
        "foreach hygiene jit failed: {}",
        String::from_utf8_lossy(&fe_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&fe_out.stdout).trim(), "60\n60");

    // 5. [P1-L1.3] Type-directed `apply_operand_overrides` (`str` `foo/bar`, `bool`, `int` `i128::MIN`, `rational` `p/q`, float rejection)!
    let typed_ops_ci = tmp.path().join("typed_operands.ci");
    fs::write(
        &typed_ops_ci,
        concat!(
            "use lexicon core\n",
            "define noun str = boundary\n",
            "define noun bool = verdict\n",
            "define noun int = count\n",
            "define noun rational = ratio\n\n",
            "scope typed_operands frozen:\n",
            "    given immutable str tag = \"init\"\n",
            "    given immutable bool flag = true\n",
            "    given immutable int k = 1\n",
            "    given immutable rational r = 1 / 2\n",
            "    step s1:\n",
            "        when flag:\n",
            "            derive from k\n",
            "            yielding immutable int out_k\n",
            "        otherwise:\n",
            "            derive from 0\n",
            "            yielding immutable int out_k\n",
            "    step check_flag after s1:\n",
            "        verify flag == true or out_k == 0 strictly\n",
            "        otherwise hold with HOLD_FLAG_MISMATCH\n",
            "    emit out_k, r\n",
            "    falsify when:\n",
            "        flag == false and out_k != 0\n"
        ),
    )
    .unwrap();

    let mut sess = JitSession::open(JitConfig {
        dec_bin: Some(dec_bin.clone()),
        aod_root: Some(aod_root.clone()),
        cache_dir: tmp.path().join("typed_ops_cache"),
        ..JitConfig::default()
    })
    .unwrap();

    // Valid overrides: `tag=foo/bar`, `flag=true`, `k=i128::MIN`, `r=-7/3`!
    let mut ok_req = JitAdmitRequest::new(&typed_ops_ci);
    ok_req
        .operands
        .insert("tag".to_string(), "foo/bar".to_string());
    ok_req
        .operands
        .insert("flag".to_string(), "true".to_string());
    ok_req
        .operands
        .insert("k".to_string(), i128::MIN.to_string());
    ok_req.operands.insert("r".to_string(), "-7/3".to_string());
    let h_ok = sess.admit_with_options(&ok_req).unwrap();
    let inv_ok = sess.invoke(&h_ok, &[]).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&inv_ok.stdout).trim(),
        format!("{}\n-7/3", i128::MIN)
    );
    sess.close().unwrap();

    // Invalid overrides must fail closed with `code == "invalid_operand"` (exit 66):
    for (bad_k, bad_v) in [
        ("k", "1.5"),
        ("k", "1/2"),
        ("r", "1.5"),
        ("r", "1/0"),
        ("flag", "1"),
        ("flag", "yes"),
        ("nonexistent", "1"),
    ] {
        let mut s_bad = JitSession::open(JitConfig {
            dec_bin: Some(dec_bin.clone()),
            aod_root: Some(aod_root.clone()),
            cache_dir: tmp
                .path()
                .join(format!("bad_cache_{}_{}", bad_k, bad_v.replace('/', "_"))),
            ..JitConfig::default()
        })
        .unwrap();
        let mut bad_req = JitAdmitRequest::new(&typed_ops_ci);
        bad_req
            .operands
            .insert(bad_k.to_string(), bad_v.to_string());
        let err = s_bad
            .admit_with_options(&bad_req)
            .expect_err(&format!("expected invalid_operand for {}={}", bad_k, bad_v));
        assert_eq!(err.code, "invalid_operand");
        assert_eq!(err.exit_code, 66);
    }

    // 6. [P2] Runtime CLI arg tightening (`_cicode_parse_cli_arg`):
    //    `-- 1.5`, `-- 1e2`, `-- ""`, `-- 1/2` on `int`, `-- 3/0` on `rational` all trap with exit 74!
    let cli_arg_ci = tmp.path().join("cli_arg_tight.ci");
    fs::write(
        &cli_arg_ci,
        concat!(
            "use lexicon core\n\n",
            "scope cli_arg_tight frozen:\n",
            "    given immutable count x = 1\n",
            "    given immutable ratio q = 1 / 2\n",
            "    step s1:\n",
            "        derive from x + q\n",
            "        yielding immutable ratio total\n",
            "        then\n",
            "        verify total != -999999 strictly\n",
            "        otherwise hold with HOLD_SENTINEL\n",
            "    emit total\n",
            "    falsify when:\n",
            "        total == -999999\n"
        ),
    )
    .unwrap();

    let good_cli = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&cli_arg_ci)
        .args(["--", "-3", "7/2"])
        .output()
        .unwrap();
    assert_eq!(good_cli.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&good_cli.stdout).trim(), "1/2");

    for bad_cli_args in [
        vec!["1.5"],
        vec!["1e2"],
        vec![""],
        vec!["abc"],
        vec!["1/2"],       // `/` forbidden for `count` (`is_int == 1`)!
        vec!["2", "1.5"],  // `.` forbidden for `ratio` (`is_int == 0`)!
        vec!["2", "3/0"],  // zero denominator forbidden!
        vec!["2", "1e-3"], // scientific notation forbidden!
    ] {
        let bad_run = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&cli_arg_ci)
            .arg("--")
            .args(&bad_cli_args)
            .output()
            .unwrap();
        assert_eq!(
            bad_run.status.code(),
            Some(74),
            "expected exit 74 trap for runtime CLI args {:?}, got {:?} stdout={}",
            bad_cli_args,
            bad_run.status.code(),
            String::from_utf8_lossy(&bad_run.stdout)
        );
    }
}

#[test]
fn w4_pass2_zero_defect_convergence_regressions() {
    let tmp = TempDirGuard::new("w4-pass2");

    // =========================================================================
    // [P0-1] & [P1-3] 1-Tuple Trailing Comma, `cicode fmt` Idempotence & `[1]` Runtime,
    // `aod-dec` 1-Tuple Preservation, & Frozen `relational_cadence.ci` Digest Invariance
    // =========================================================================
    let tuple_ci = tmp.path().join("one_tuple.ci");
    let tuple_src = concat!(
        "use lexicon core\n\n",
        "scope one_tuple_scope frozen:\n",
        "    given immutable count k = 1\n",
        "    step s1:\n",
        "        verify k == 1 strictly\n",
        "        otherwise hold with HOLD_K\n",
        "        then\n",
        "        derive from (1,)\n",
        "        yielding immutable value t\n",
        "    emit t, (1,)\n",
        "    falsify when:\n",
        "        k != 1\n"
    );
    fs::write(&tuple_ci, tuple_src).unwrap();

    let fmt_out1 = Command::new(cicode_bin())
        .args(["fmt"])
        .arg(&tuple_ci)
        .output()
        .unwrap();
    assert!(fmt_out1.status.success());
    let fmt_s1 = String::from_utf8(fmt_out1.stdout).unwrap();
    assert!(
        fmt_s1.contains("derive from (1,)"),
        "cicode fmt stripped 1-tuple in derive:\n{}",
        fmt_s1
    );
    assert!(
        fmt_s1.contains("emit t, (1,)"),
        "cicode fmt stripped 1-tuple in emit:\n{}",
        fmt_s1
    );
    fs::write(&tuple_ci, &fmt_s1).unwrap();
    let fmt_out2 = Command::new(cicode_bin())
        .args(["fmt", "--check"])
        .arg(&tuple_ci)
        .output()
        .unwrap();
    assert!(
        fmt_out2.status.success(),
        "cicode fmt not idempotent on (1,)"
    );

    let aod_dec_out = Command::new(cicode_bin())
        .args(["compile", "--target", "aod-dec"])
        .arg(&tuple_ci)
        .output()
        .unwrap();
    assert!(aod_dec_out.status.success());
    let aod_dec_txt = String::from_utf8(aod_dec_out.stdout).unwrap();
    assert!(
        aod_dec_txt.contains("(1,)"),
        "aod-dec stripped 1-tuple comma:\n{}",
        aod_dec_txt
    );

    let run_tup = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&tuple_ci)
        .output()
        .unwrap();
    assert!(run_tup.status.success());
    let run_tup_json = parse_json(&String::from_utf8(run_tup.stdout).unwrap()).unwrap();
    let emits = run_tup_json.get("emits").unwrap();
    assert_eq!(
        emits.get("t"),
        Some(&JsonValue::Array(vec![JsonValue::Int(1)]))
    );
    assert_eq!(
        emits.get("(1,)"),
        Some(&JsonValue::Array(vec![JsonValue::Int(1)]))
    );

    if let Some(aod_root) = find_aod_root() {
        let rel_cad_ci = aod_root.join("cicode/main/relational_cadence.ci");
        if rel_cad_ci.is_file() {
            let exp_out = Command::new(cicode_bin())
                .args(["declare-export"])
                .arg(&rel_cad_ci)
                .output()
                .unwrap();
            assert!(
                exp_out.status.success(),
                "{}",
                String::from_utf8_lossy(&exp_out.stderr)
            );
            let exp_json = parse_json(&String::from_utf8(exp_out.stdout).unwrap()).unwrap();
            assert_eq!(
                exp_json
                    .get("declaration_sha256")
                    .and_then(JsonValue::as_str),
                Some("ecfa278a6b40717014dd172db7a2d135a9780517d1634687eda81a6921bbba88")
            );
            let orig_cad = fs::read_to_string(&rel_cad_ci).unwrap();
            let cad_fmt = Command::new(cicode_bin())
                .args(["fmt"])
                .arg(&rel_cad_ci)
                .output()
                .unwrap();
            assert!(cad_fmt.status.success());
            let cad_fmt_s = String::from_utf8(cad_fmt.stdout).unwrap();
            // Compare non-comment content formatting equivalence & exact re-exported declaration_sha256!
            let cad_copy = tmp.path().join("relational_cadence_fmt.ci");
            fs::write(&cad_copy, &cad_fmt_s).unwrap();
            let exp_out2 = Command::new(cicode_bin())
                .args(["declare-export"])
                .arg(&cad_copy)
                .output()
                .unwrap();
            assert!(exp_out2.status.success());
            let exp_json2 = parse_json(&String::from_utf8(exp_out2.stdout).unwrap()).unwrap();
            assert_eq!(
                exp_json2
                    .get("declaration_sha256")
                    .and_then(JsonValue::as_str),
                Some("ecfa278a6b40717014dd172db7a2d135a9780517d1634687eda81a6921bbba88")
            );
            for hdr_prefix in [
                "    owner repository ",
                "    source driver ",
                "    premises [",
            ] {
                let orig_hdr = orig_cad
                    .lines()
                    .find(|l| l.starts_with(hdr_prefix))
                    .unwrap();
                let fmt_hdr = cad_fmt_s
                    .lines()
                    .find(|l| l.starts_with(hdr_prefix))
                    .unwrap();
                assert_eq!(fmt_hdr, orig_hdr, "declaration header line drifted");
            }
            let cad_fmt2 = Command::new(cicode_bin())
                .args(["fmt", "--check"])
                .arg(&cad_copy)
                .output()
                .unwrap();
            assert!(
                cad_fmt2.status.success(),
                "relational_cadence.ci formatted output is not idempotent"
            );
        }
    }

    // =========================================================================
    // [P0-3] Signed & Constant Premise Extraction + Domain Validation in
    // `dec-timeline`, `dec-cadence`, `dec-markov`, & `cicode compare --ci`
    // =========================================================================
    // (a) `dec-timeline`: negative `initial_due = -5`, `stride_bips = -2`, negative `observations = [4, -3]`, and non-int fail closed!
    for (tag, bad_tl_given) in [
        ("neg_init_due", "    given exact count initial_due = -5\n"),
        ("neg_stride", "    given exact count stride_bips = -2\n"),
        ("zero_stride", "    given exact count stride_bips = 5 - 5\n"),
        (
            "neg_obs",
            "    given immutable trace observations = [4, -3, 10]\n",
        ),
    ] {
        let bad_tl_ci = tmp.path().join(format!("bad_tl_{}.ci", tag));
        let mut src =
            String::from("use lexicon core\nuse lexicon bip_timeline\n\nscope tl frozen:\n");
        src.push_str("    given immutable bip_reference reference_clock = \"clk\"\n");
        src.push_str("    given exact count event_id = 1\n");
        if tag != "neg_init_due" {
            src.push_str("    given exact count initial_due = 0\n");
        }
        if tag != "neg_stride" && tag != "zero_stride" {
            src.push_str("    given exact count stride_bips = 2\n");
        }
        if tag != "neg_obs" {
            src.push_str("    given immutable trace observations = [0, 2]\n");
        }
        src.push_str(bad_tl_given);
        src.push_str(
            "    step v:\n        verify stride_bips >= 1 and initial_due >= 0 strictly\n        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n    step r after v:\n        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n        yielding immutable bip_schedule out\n    emit out\n    falsify when:\n        stride_bips < 1\n",
        );
        fs::write(&bad_tl_ci, src).unwrap();
        let comp = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-timeline"])
            .arg(&bad_tl_ci)
            .output()
            .unwrap();
        assert!(
            !comp.status.success(),
            "dec-timeline must reject {}: stdout={}",
            tag,
            String::from_utf8_lossy(&comp.stdout)
        );
    }

    // (b) `dec-cadence`: `compared_lineage = -1, reference_lineage = -1` -> `HOLD_ALIASED_LINEAGE`,
    //     `window = (-5, -1]` -> `HOLD_INVALID_WINDOW`, `bound_contacts = [-1]` -> `HOLD_INVALID_CONTACT`!
    let decl_ci = tmp.path().join("rel_cad_decl.ci");
    fs::write(
        &decl_ci,
        concat!(
            "use lexicon core\nuse lexicon aod\nfoundation Null ≡ ∞\n\n",
            "declaration aod.main.cadence_ratio version 1:\n",
            "    owner repository \"rpoyau/aod\" commit \"ca1ba4bbe93942d7d0e4718abd57681b6146b2cb\" tree \"bf90eff00d97337445cdd827359b3681f1f7a1fc\"\n",
            "    source driver \"typst/main.typ\" unit \"typst/sections/06_wave_state_relational_time.typ\" blob \"d0a09a27f8d0bd1c830f5f0ffda174768f59d0e6\" sha256 \"03038a82f779d5ad0cff248e178163b973f17d4fb66108a8db7ce3c745227007\"\n",
            "    premises [\"eq:cadence-ratio\"]\n\n",
            "    scope relational_cadence frozen:\n",
            "        given open immutable lineage compared_lineage\n",
            "        given open immutable lineage reference_lineage\n",
            "        given open immutable boundary boundary\n",
            "        given open immutable window window\n",
            "        given open immutable contact_history bound_contacts\n",
            "        given open immutable return_history compared_returns\n",
            "        given open immutable return_history reference_returns\n",
            "        given open immutable cadence_profile profile\n",
            "        step s0:\n",
            "            verify compared_lineage != reference_lineage strictly\n",
            "            otherwise hold with HOLD_ALIASED_LINEAGE\n",
            "        step s1 after s0:\n",
            "            evaluate_cadence compared_lineage relative_to reference_lineage at boundary over window with bound_contacts under profile\n",
            "            yielding immutable cadence_outcome res\n",
            "        emit res\n",
            "        falsify when:\n",
            "            compared_lineage == reference_lineage\n"
        ),
    )
    .unwrap();
    let decl_exp = Command::new(cicode_bin())
        .args(["declare-export"])
        .arg(&decl_ci)
        .output()
        .unwrap();
    assert!(decl_exp.status.success());
    let decl_sha = parse_json(&String::from_utf8(decl_exp.stdout).unwrap())
        .unwrap()
        .get("declaration_sha256")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();

    for (tag, comp_lin, ref_lin, win_s, contacts_s, expected_code) in [
        (
            "neg_aliased",
            "-1",
            "-1",
            "(0, 100]",
            "[1, 2]",
            "HOLD_ALIASED_LINEAGE",
        ),
        (
            "neg_window",
            "1",
            "2",
            "(-5, -1]",
            "[1, 2]",
            "HOLD_INVALID_WINDOW",
        ),
        (
            "neg_contact",
            "1",
            "2",
            "(0, 100]",
            "[1, -7]",
            "HOLD_INVALID_CONTACT",
        ),
    ] {
        let bad_cad_ci = tmp.path().join(format!("bad_cad_{}.ci", tag));
        fs::write(
            &bad_cad_ci,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon aod\n",
                    "use declaration aod.main.cadence_ratio from \"rel_cad_decl.ci\" sha256 \"{}\"\n\n",
                    "scope cad_consumer frozen:\n",
                    "    given immutable lineage compared_lineage = {}\n",
                    "    given immutable lineage reference_lineage = {}\n",
                    "    given immutable boundary boundary = \"B_12\"\n",
                    "    given immutable window window = {}\n",
                    "    given immutable contact_history bound_contacts = {}\n",
                    "    given immutable return_history compared_returns = [14, 30]\n",
                    "    given immutable return_history reference_returns = [10, 20]\n",
                    "    given immutable cadence_profile profile = \"coupled_wavelet_reference\"\n",
                    "    step s0:\n",
                    "        verify compared_lineage != reference_lineage strictly\n",
                    "        otherwise hold with HOLD_ALIASED_LINEAGE\n",
                    "    step s1 after s0:\n",
                    "        evaluate_cadence compared_lineage relative_to reference_lineage at boundary over window with bound_contacts under profile\n",
                    "        yielding immutable cadence_outcome out\n",
                    "    emit out\n",
                    "    falsify when:\n",
                    "        compared_lineage == reference_lineage\n"
                ),
                decl_sha, comp_lin, ref_lin, win_s, contacts_s
            ),
        )
        .unwrap();
        let comp = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-cadence"])
            .arg(&bad_cad_ci)
            .output()
            .unwrap();
        assert!(!comp.status.success(), "dec-cadence accepted {}", tag);
        let stderr = String::from_utf8_lossy(&comp.stderr);
        assert!(
            stderr.contains(expected_code),
            "expected {} for {}, got stderr={}",
            expected_code,
            tag,
            stderr
        );
    }

    // (c) `dec-markov` & `cicode compare --ci`: signed out-of-range `origin_vertex = -1`, `axes = [0, -1, 2, 3]`, `cuts = (-5, -1]` fail closed!
    let q4_setup_path = tmp.path().join("q4_setup.json");
    fs::write(
        &q4_setup_path,
        r#"{
  "r05_q4": {
    "model": "four-bit cube with single-axis flips",
    "axes": [0, 1, 2, 3],
    "origin_vertex": 0,
    "initial_incoming_axis": null,
    "window_steps": [0, 4],
    "cases": {
      "incoming_axis_memory": "exclude immediate reversal"
    },
    "path_law": "uniform over admissible axes at every step",
    "observable": "Hamming weight of the final vertex",
    "shell_order": [0, 1, 2, 3, 4]
  }
}
"#,
    )
    .unwrap();
    let q4_full_out = tmp.path().join("q4_full.json");
    let an_q4 = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&q4_setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "--output"])
        .arg(&q4_full_out)
        .output()
        .unwrap();
    assert!(an_q4.status.success());

    for (tag, extra_given, cuts_s) in [
        (
            "neg_origin",
            "    given immutable count origin_vertex = -1\n",
            "(0, 4]",
        ),
        (
            "big_origin",
            "    given immutable count origin_vertex = 16\n",
            "(0, 4]",
        ),
        (
            "neg_model_origin",
            "    given immutable finite_model model = \"q4/incoming_axis_memory;origin=-1\"\n",
            "(0, 4]",
        ),
        (
            "neg_axis",
            "    given immutable value axes = [0, -1, 2, 3]\n",
            "(0, 4]",
        ),
        (
            "dup_axis",
            "    given immutable value axes = [0, 1, 1, 3]\n",
            "(0, 4]",
        ),
        (
            "empty_axes",
            "    given immutable value axes = []\n",
            "(0, 4]",
        ),
        ("neg_window_span4", "", "(-5, -1]"),
        ("inverted_window", "", "(4, 0]"),
    ] {
        let bad_mk_ci = tmp.path().join(format!("bad_mk_{}.ci", tag));
        let model_given = if tag == "neg_model_origin" {
            ""
        } else {
            "    given immutable finite_model model = \"q4/incoming_axis_memory\"\n"
        };
        fs::write(
            &bad_mk_ci,
            format!(
                "use lexicon core\nuse lexicon markov\n\nscope bad_mk frozen:\n{}{}    given immutable window cuts = {}\n    step p:\n        propagate model over cuts\n        yielding immutable distribution endpoint\n    emit endpoint\n    falsify when:\n        endpoint.total != 1\n",
                model_given, extra_given, cuts_s
            ),
        )
        .unwrap();
        let comp_mk = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-markov"])
            .arg(&bad_mk_ci)
            .output()
            .unwrap();
        assert!(!comp_mk.status.success(), "dec-markov must reject {}", tag);
        let cmp_mk = Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&q4_setup_path)
            .arg("--left")
            .arg(&q4_full_out)
            .arg("--right")
            .arg(&q4_full_out)
            .arg("--ci")
            .arg(&bad_mk_ci)
            .output()
            .unwrap();
        assert!(
            !cmp_mk.status.success(),
            "cicode compare --ci must reject {}",
            tag
        );
    }

    // =========================================================================
    // [P1-4] `cicode analyze --contract aod.markov.empirical.v1 --markov-bin`
    // =========================================================================
    if let Some(markov_bin) = find_markov_bin(tmp.path()) {
        let ext_emp_setup = tmp.path().join("ext_emp_setup.json");
        let ext_emp_out = tmp.path().join("ext_emp_out.json");
        let ext_emp_rec = tmp.path().join("ext_emp_rec.json");
        fs::write(
            &ext_emp_setup,
            r#"{
  "state_space": [0, 1],
  "train_histories": [
    {"history_id": "tr_1", "lineage_id": "lin_tr_1", "run_id": "run_tr_1", "states": [0, 1, 0, 1]}
  ],
  "held_out_histories": [
    {"history_id": "ho_1", "lineage_id": "lin_ho_1", "run_id": "run_ho_1", "states": [0, 1, 0]}
  ]
}
"#,
        )
        .unwrap();
        let an_ext_emp = Command::new(cicode_bin())
            .args(["analyze", "--setup"])
            .arg(&ext_emp_setup)
            .args(["--contract", "aod.markov.empirical.v1", "--markov-bin"])
            .arg(&markov_bin)
            .arg("--output")
            .arg(&ext_emp_out)
            .arg("--receipt")
            .arg(&ext_emp_rec)
            .output()
            .unwrap();
        assert!(
            an_ext_emp.status.success(),
            "cicode analyze --contract aod.markov.empirical.v1 --markov-bin failed: {}",
            String::from_utf8_lossy(&an_ext_emp.stderr)
        );
        let ext_emp_doc = parse_json(&fs::read_to_string(&ext_emp_out).unwrap()).unwrap();
        assert_eq!(
            ext_emp_doc.get("contract").and_then(JsonValue::as_str),
            Some("aod.markov.empirical.v1")
        );
        assert!(ext_emp_doc.get("state_rows").is_some());
    }

    // =========================================================================
    // Live `dec jit` tests for `[P0-1]`, `[P0-2]`, `[P1-1]`, & `[P1-2]`
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // [P0-1] Live `cicode jit` on `derive from (1,)` + `emit t, (1,)` outputs `[1]\n[1]`!
    let jit_tup = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&tuple_ci)
        .output()
        .unwrap();
    assert!(
        jit_tup.status.success(),
        "1-tuple jit failed: {}",
        String::from_utf8_lossy(&jit_tup.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&jit_tup.stdout).trim(), "[1]\n[1]");

    // [P0-2](a) `for each` with nested `when x > 0: compute from acc + x ... otherwise: compute from acc` on `[10, -5, 20]` -> `30` (both `cicode run` and `cicode jit`!)
    let fe_when_ci = tmp.path().join("fe_when_sum.ci");
    fs::write(
        &fe_when_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_when_sum frozen:\n",
            "    given immutable value xs = [10, -5, 20]\n",
            "    given immutable count acc = 0\n",
            "    step s1:\n",
            "        verify acc == 0 strictly\n",
            "        otherwise hold with HOLD_INIT\n",
            "        for each count x over bounded xs at most 10:\n",
            "            when x > 0:\n",
            "                compute from acc + x\n",
            "                yielding immutable count acc\n",
            "            otherwise:\n",
            "                compute from acc\n",
            "                yielding immutable count acc\n",
            "    emit acc\n",
            "    falsify when:\n",
            "        acc < 0\n"
        ),
    )
    .unwrap();
    let run_fe_when = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&fe_when_ci)
        .output()
        .unwrap();
    assert!(run_fe_when.status.success());
    let run_fe_json = parse_json(&String::from_utf8(run_fe_when.stdout).unwrap()).unwrap();
    assert_eq!(
        run_fe_json
            .get("emits")
            .and_then(|e| e.get("acc"))
            .and_then(JsonValue::as_int),
        Some(30)
    );
    let jit_fe_when = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&fe_when_ci)
        .output()
        .unwrap();
    assert!(
        jit_fe_when.status.success(),
        "fe_when jit failed: {}",
        String::from_utf8_lossy(&jit_fe_when.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&jit_fe_when.stdout).trim(), "30");

    // [P0-2](b) `for each` with `when x < 0: hold with HOLD_NEG` AND `verify x > 0` on `[10, -5, 20]` -> traps with `exit 74` + flushes valid `--evidence` JSONL!
    let fe_hold_ci = tmp.path().join("fe_hold_trap.ci");
    fs::write(
        &fe_hold_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_hold_trap frozen:\n",
            "    given immutable value xs = [10, -5, 20]\n",
            "    given immutable count acc = 0\n",
            "    step s1:\n",
            "        for each count x over bounded xs at most 10:\n",
            "            when x < 0:\n",
            "                hold with HOLD_NEG\n",
            "            otherwise:\n",
            "                compute from acc + x\n",
            "                yielding immutable count acc\n",
            "    emit acc\n",
            "    falsify when:\n",
            "        acc < 0\n"
        ),
    )
    .unwrap();
    let fe_hold_ev = tmp.path().join("fe_hold_ev.jsonl");
    let jit_fe_hold = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&fe_hold_ev)
        .arg(&fe_hold_ci)
        .output()
        .unwrap();
    assert_eq!(jit_fe_hold.status.code(), Some(74));
    assert_valid_jit_witness(&fe_hold_ev, "error", 74);

    let fe_verify_ci = tmp.path().join("fe_verify_trap.ci");
    fs::write(
        &fe_verify_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_verify_trap frozen:\n",
            "    given immutable value xs = [10, -5, 20]\n",
            "    step s1:\n",
            "        for each count x over bounded xs at most 10:\n",
            "            verify x > 0 strictly\n",
            "            otherwise hold with HOLD_NEG\n",
            "    emit 1\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let fe_verify_ev = tmp.path().join("fe_verify_ev.jsonl");
    let jit_fe_verify = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&fe_verify_ev)
        .arg(&fe_verify_ci)
        .output()
        .unwrap();
    assert_eq!(jit_fe_verify.status.code(), Some(74));
    assert_valid_jit_witness(&fe_verify_ev, "error", 74);

    // [P0-2](c) Unsupported multi-accumulator `for each` fails closed at `admit` with `unsupported_feature` (`exit 66`)!
    let fe_unsup_ci = tmp.path().join("fe_unsupported.ci");
    fs::write(
        &fe_unsup_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_unsupported frozen:\n",
            "    given immutable value xs = [1, 2]\n",
            "    given immutable count a = 0\n",
            "    given immutable count b = 0\n",
            "    step s1:\n",
            "        verify a == 0 strictly\n",
            "        otherwise hold with HOLD_A\n",
            "        for each count x over bounded xs at most 10:\n",
            "            compute from a + x\n",
            "            yielding immutable count a\n",
            "            then\n",
            "            compute from b + x\n",
            "            yielding immutable count b\n",
            "    emit a, b\n",
            "    falsify when:\n",
            "        a < 0\n"
        ),
    )
    .unwrap();
    let fe_unsup_ev = tmp.path().join("fe_unsup_ev.jsonl");
    let jit_fe_unsup = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&fe_unsup_ev)
        .arg(&fe_unsup_ci)
        .output()
        .unwrap();
    assert_eq!(jit_fe_unsup.status.code(), Some(66));
    let unsup_rows = assert_valid_jit_witness(&fe_unsup_ev, "error", 66);
    assert_eq!(
        unsup_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("admit")
    );
    assert_eq!(
        unsup_rows[1].get("code").and_then(JsonValue::as_str),
        Some("unsupported_feature")
    );

    // [P1-1] `find_stmt_yield_var` ignores branch terminating in `Stmt::Hold` (`carrying tmp`): `k = 5 -> 15` (exit 0), `k = -5 -> exit 74`!
    let hold_carry_ci = tmp.path().join("when_hold_carrying_tmp.ci");
    fs::write(
        &hold_carry_ci,
        concat!(
            "use lexicon core\n\n",
            "scope when_hold_carrying frozen:\n",
            "    given immutable count k = 5\n",
            "    step s1:\n",
            "        when k < 0:\n",
            "            compute from -k\n",
            "            yielding immutable count tmp\n",
            "            hold with HOLD_NEG carrying tmp\n",
            "        otherwise:\n",
            "            compute from k + 10\n",
            "            yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y < 0\n"
        ),
    )
    .unwrap();
    let hc_ok = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&hold_carry_ci)
        .args(["--", "5"])
        .output()
        .unwrap();
    assert_eq!(hc_ok.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&hc_ok.stdout).trim(), "15");

    let hc_trap_ev = tmp.path().join("hc_trap.jsonl");
    let hc_trap = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&hc_trap_ev)
        .arg(&hold_carry_ci)
        .args(["--", "-5"])
        .output()
        .unwrap();
    assert_eq!(hc_trap.status.code(), Some(74));
    assert_valid_jit_witness(&hc_trap_ev, "error", 74);

    // [P1-2] `emit_dec_markov` `__cicode_mk_` hygiene: user bindings named `steps`, `endpoint_total`, `_hdr`, `cut_lo` run cleanly via `cicode jit`,
    //        and user identifiers starting with `__cicode_` fail closed (`exit 66`)!
    let mk_hygiene_ci = tmp.path().join("mk_hygiene.ci");
    fs::write(
        &mk_hygiene_ci,
        concat!(
            "use lexicon core\n",
            "use lexicon markov\n\n",
            "scope mk_hygiene frozen:\n",
            "    given immutable finite_model model = \"q4/incoming_axis_memory\"\n",
            "    given immutable count endpoint_total = 99\n",
            "    given immutable count _hdr = 7\n",
            "    given immutable count cut_lo = 123\n",
            "    given immutable window cuts = (0, 2]\n",
            "    step p:\n",
            "        propagate model over cuts\n",
            "        yielding immutable distribution steps\n",
            "    emit steps\n",
            "    falsify when:\n",
            "        steps.total != 1\n"
        ),
    )
    .unwrap();
    let mk_hyg_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&mk_hygiene_ci)
        .output()
        .unwrap();
    assert!(
        mk_hyg_out.status.success(),
        "dec-markov hygiene jit failed: {}",
        String::from_utf8_lossy(&mk_hyg_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&mk_hyg_out.stdout)
            .contains("scope mk_hygiene symbol propagate_q4_full_state")
    );

    let mk_bad_res_ci = tmp.path().join("mk_bad_reserved.ci");
    fs::write(
        &mk_bad_res_ci,
        concat!(
            "use lexicon core\n",
            "use lexicon markov\n\n",
            "scope mk_bad_reserved frozen:\n",
            "    given immutable finite_model model = \"q4/incoming_axis_memory\"\n",
            "    given immutable window cuts = (0, 2]\n",
            "    step p:\n",
            "        propagate model over cuts\n",
            "        yielding immutable distribution __cicode_mk_steps\n",
            "    emit __cicode_mk_steps\n",
            "    falsify when:\n",
            "        __cicode_mk_steps.total != 1\n"
        ),
    )
    .unwrap();
    let mk_bad_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&mk_bad_res_ci)
        .output()
        .unwrap();
    assert_eq!(mk_bad_out.status.code(), Some(66));
}

#[test]
fn w5_pass3_zero_defect_closure_regressions() {
    let tmp = TempDirGuard::new("w5-pass3-closure");
    let ws_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // =========================================================================
    // [P0-3] CLI `cicode fmt` leftmost-token disambiguation & committed examples invariance
    // =========================================================================
    let fmt_tricky_ci = tmp.path().join("fmt_tricky.ci");
    fs::write(
        &fmt_tricky_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fmt_tricky frozen:\n",
            "    given open immutable value x\n",
            "    given open immutable value bounded\n",
            "    given open immutable value from\n",
            "    given open immutable value strictly\n",
            "    given open immutable value yielding\n",
            "    given open immutable value otherwise\n",
            "    step s1:\n",
            "        verify (from == 1) strictly\n",
            "        otherwise hold with HOLD_F1\n",
            "        then\n",
            "        verify (from(x)) strictly\n",
            "        otherwise hold with HOLD_F2\n",
            "        then\n",
            "        verify (strictly(x)) strictly\n",
            "        otherwise hold with HOLD_F3\n",
            "        then\n",
            "        verify (yielding(x)) strictly\n",
            "        otherwise hold with HOLD_F4\n",
            "        then\n",
            "        verify (otherwise + 1 == 2) strictly\n",
            "        otherwise hold with HOLD_F5\n",
            "        then\n",
            "        derive (from + 2) from 1 over (bounded(x))\n",
            "        yielding immutable value d1\n",
            "        then\n",
            "        derive (bounded.f) from 1 over (bounded + 2)\n",
            "        yielding immutable value d2\n",
            "        then\n",
            "        for each elem over bounded (bounded(x)) at most 4:\n",
            "            derive from elem\n",
            "            yielding immutable value inner\n",
            "    emit d1, d2\n",
            "    falsify when:\n",
            "        from != 1\n"
        ),
    )
    .unwrap();
    let chk_before = Command::new(cicode_bin())
        .args(["check", "--json"])
        .arg(&fmt_tricky_ci)
        .output()
        .unwrap();
    assert!(
        chk_before.status.success(),
        "initial tricky check failed: {}",
        String::from_utf8_lossy(&chk_before.stdout)
    );
    let sha_before = parse_json(&String::from_utf8(chk_before.stdout).unwrap())
        .unwrap()
        .get("graph_hashes")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();

    let fmt1_out = Command::new(cicode_bin())
        .arg("fmt")
        .arg(&fmt_tricky_ci)
        .output()
        .unwrap();
    assert!(fmt1_out.status.success());
    let fmt1_str = String::from_utf8(fmt1_out.stdout).unwrap();
    assert!(
        fmt1_str.contains("over (bounded(x))"),
        "fmt1:\n{}",
        fmt1_str
    );
    assert!(
        fmt1_str.contains("over (bounded + 2)"),
        "fmt1:\n{}",
        fmt1_str
    );
    assert!(
        fmt1_str.contains("verify (from == 1) strictly"),
        "fmt1:\n{}",
        fmt1_str
    );
    assert!(
        fmt1_str.contains("verify (from(x)) strictly"),
        "fmt1:\n{}",
        fmt1_str
    );

    let fmt_tricky_2 = tmp.path().join("fmt_tricky_2.ci");
    fs::write(&fmt_tricky_2, &fmt1_str).unwrap();
    let chk_after = Command::new(cicode_bin())
        .args(["check", "--json"])
        .arg(&fmt_tricky_2)
        .output()
        .unwrap();
    assert!(
        chk_after.status.success(),
        "post-fmt tricky check failed:\n{}\n{}",
        fmt1_str,
        String::from_utf8_lossy(&chk_after.stdout)
    );
    let sha_after = parse_json(&String::from_utf8(chk_after.stdout).unwrap())
        .unwrap()
        .get("graph_hashes")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    assert_eq!(sha_before, sha_after);

    let fmt2_out = Command::new(cicode_bin())
        .args(["fmt", "--check"])
        .arg(&fmt_tricky_2)
        .output()
        .unwrap();
    assert!(fmt2_out.status.success(), "fmt --check must be idempotent");

    // Also test unbounded `for each elem over (bounded(x)):` via `cicode fmt` so `bounded == false` never flips to `true`!
    let fmt_unb_fe = tmp.path().join("fmt_unb_fe.ci");
    fs::write(
        &fmt_unb_fe,
        concat!(
            "use lexicon core\n\n",
            "scope s_unb frozen:\n",
            "    given open immutable value x\n",
            "    given open immutable value bounded\n",
            "    step s1:\n",
            "        for each elem over (bounded(x)):\n",
            "            derive from elem\n",
            "            yielding immutable value y\n",
            "    emit 1\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let unb_fmt_out = Command::new(cicode_bin())
        .arg("fmt")
        .arg(&fmt_unb_fe)
        .output()
        .unwrap();
    assert!(unb_fmt_out.status.success());
    let unb_fmt_s = String::from_utf8(unb_fmt_out.stdout).unwrap();
    assert!(
        unb_fmt_s.contains("for each elem over (bounded(x)):"),
        "unb_fmt_s:\n{}",
        unb_fmt_s
    );
    let fmt_unb_fe_2 = tmp.path().join("fmt_unb_fe_2.ci");
    fs::write(&fmt_unb_fe_2, &unb_fmt_s).unwrap();
    let unb_fmt_chk = Command::new(cicode_bin())
        .args(["fmt", "--check"])
        .arg(&fmt_unb_fe_2)
        .output()
        .unwrap();
    assert!(unb_fmt_chk.status.success());

    // Verify all committed `.ci` examples format idempotently via CLI `cicode fmt` and preserve exact `graph_hashes`
    for (idx, rel) in [
        "examples/01_repo_patch_workflow.ci",
        "examples/02_q4_hinge_walk_audit.ci",
        "examples/03_channel_operativity.ci",
        "examples/04_active_inquiry_round.ci",
        "examples/app_schedule_timeline/timeline_app.ci",
    ]
    .iter()
    .enumerate()
    {
        let p = ws_root.join(rel);
        let c1 = Command::new(cicode_bin())
            .args(["check", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(c1.status.success());
        let g1 = parse_json(&String::from_utf8(c1.stdout).unwrap())
            .unwrap()
            .get("graph_hashes")
            .cloned()
            .unwrap();

        let f1 = Command::new(cicode_bin())
            .arg("fmt")
            .arg(&p)
            .output()
            .unwrap();
        assert!(f1.status.success());
        let fp = tmp.path().join(format!("ex_fmt_{}.ci", idx));
        fs::write(&fp, &f1.stdout).unwrap();

        let fc = Command::new(cicode_bin())
            .args(["fmt", "--check"])
            .arg(&fp)
            .output()
            .unwrap();
        assert!(
            fc.status.success(),
            "committed example {} not idempotent under cicode fmt: {}",
            rel,
            String::from_utf8_lossy(&fc.stderr)
        );
        let c2 = Command::new(cicode_bin())
            .args(["check", "--json"])
            .arg(&fp)
            .output()
            .unwrap();
        assert!(c2.status.success());
        let g2 = parse_json(&String::from_utf8(c2.stdout).unwrap())
            .unwrap()
            .get("graph_hashes")
            .cloned()
            .unwrap();
        assert_eq!(g1, g2, "graph_hashes drifted for {}", rel);
    }

    // =========================================================================
    // [P2-1] CLI `cicode expand` rejects duplicate `repeat` & multi-reference `observe`
    // =========================================================================
    for (tag, bad_tl) in [
        (
            "dup_repeat",
            concat!(
                "use timeline s1.\n",
                "bind reference clk_a.\n",
                "bind event 1 at due 0 on clk_a.\n",
                "repeat event 1 every 5 bips.\n",
                "repeat event 1 every 7 bips.\n",
                "observe clk_a at 0.\n",
            ),
        ),
        (
            "multi_ref_observe",
            concat!(
                "use timeline s2.\n",
                "bind reference clk_a.\n",
                "bind reference clk_b.\n",
                "bind event 1 at due 0 on clk_b.\n",
                "repeat event 1 every 5 bips.\n",
                "observe clk_a at 99.\n",
                "observe clk_b at 2.\n",
            ),
        ),
    ] {
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(&p, bad_tl).unwrap();
        let out = Command::new(cicode_bin())
            .arg("check")
            .arg(&p)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected {} to fail closed", tag);
    }

    // =========================================================================
    // Live `dec jit` tests for `[P0-1]`, `[P0-2]`, `[P1-1]`, `[P0-3]`, & `[P2-2]`
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // Verify `cicode/main/relational_cadence.ci` formats idempotently and preserves pinned `declaration_sha256`
    let rel_cad_ci = aod_root.join("cicode/main/relational_cadence.ci");
    if rel_cad_ci.is_file() {
        let f1 = Command::new(cicode_bin())
            .arg("fmt")
            .arg(&rel_cad_ci)
            .output()
            .unwrap();
        assert!(f1.status.success());
        let rel_cad_fmt = tmp.path().join("relational_cadence_fmt.ci");
        fs::write(&rel_cad_fmt, &f1.stdout).unwrap();
        let fc = Command::new(cicode_bin())
            .args(["fmt", "--check"])
            .arg(&rel_cad_fmt)
            .output()
            .unwrap();
        assert!(
            fc.status.success(),
            "relational_cadence.ci not idempotent under cicode fmt: {}",
            String::from_utf8_lossy(&fc.stderr)
        );
        for target_p in [&rel_cad_ci, &rel_cad_fmt] {
            let de = Command::new(cicode_bin())
                .arg("declare-export")
                .arg(target_p)
                .output()
                .unwrap();
            assert!(de.status.success());
            let de_json = parse_json(&String::from_utf8(de.stdout).unwrap()).unwrap();
            assert_eq!(
                de_json
                    .get("declaration_sha256")
                    .and_then(JsonValue::as_str),
                Some("ecfa278a6b40717014dd172db7a2d135a9780517d1634687eda81a6921bbba88")
            );
        }
    }

    // [P0-1] `step b after a:` appearing lexically BEFORE `step a:`, reading both rebound `x` AND fresh `z` bound by `step a:`!
    let topo_steps_ci = tmp.path().join("topo_steps_b_after_a.ci");
    fs::write(
        &topo_steps_ci,
        concat!(
            "use lexicon core\n\n",
            "scope topo_steps frozen:\n",
            "    given immutable count x = 1\n",
            "    step b after a:\n",
            "        verify z == 95 strictly\n",
            "        otherwise hold with HOLD_BAD_Z\n",
            "        then\n",
            "        compute from x + z\n",
            "        yielding immutable count y\n",
            "    step a:\n",
            "        verify x == 1 strictly\n",
            "        otherwise hold with HOLD_BAD_X\n",
            "        then\n",
            "        compute from 10\n",
            "        yielding immutable count x\n",
            "        then\n",
            "        compute from 95\n",
            "        yielding immutable count z\n",
            "    emit y, x, z\n",
            "    falsify when:\n",
            "        y != 105\n"
        ),
    )
    .unwrap();
    let run_topo = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&topo_steps_ci)
        .output()
        .unwrap();
    assert!(
        run_topo.status.success(),
        "run topo failed: {}",
        String::from_utf8_lossy(&run_topo.stderr)
    );
    let run_topo_json = parse_json(&String::from_utf8(run_topo.stdout).unwrap()).unwrap();
    assert_eq!(
        run_topo_json
            .get("emits")
            .and_then(|e| e.get("y"))
            .and_then(JsonValue::as_int),
        Some(105)
    );
    let jit_topo = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&topo_steps_ci)
        .output()
        .unwrap();
    assert!(
        jit_topo.status.success(),
        "jit topo failed: {}",
        String::from_utf8_lossy(&jit_topo.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit_topo.stdout).trim(),
        "105\n10\n95"
    );

    // [P0-2](a) Recursive `collect_non_diverging_yields`: `for each` whose nested `when` mutates `>= 2` pre-bound accumulators (`acc1`, `acc2`) fails closed at `admit` (`exit 66`)!
    let nested_multi_acc_ci = tmp.path().join("fe_nested_multi_acc.ci");
    fs::write(
        &nested_multi_acc_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_nested_multi_acc frozen:\n",
            "    given immutable value xs = [1, 2, 3]\n",
            "    given immutable count acc1 = 0\n",
            "    given immutable count acc2 = 0\n",
            "    step s1:\n",
            "        verify acc1 == 0 strictly\n",
            "        otherwise hold with HOLD_ACC\n",
            "        for each count x over bounded xs at most 10:\n",
            "            when x > 0:\n",
            "                compute from acc1 + x\n",
            "                yielding immutable count acc1\n",
            "                then\n",
            "                compute from acc2 + x * 10\n",
            "                yielding immutable count acc2\n",
            "            otherwise:\n",
            "                compute from acc1\n",
            "                yielding immutable count acc1\n",
            "    emit acc1, acc2\n",
            "    falsify when:\n",
            "        acc1 < 0\n"
        ),
    )
    .unwrap();
    let nested_acc_ev = tmp.path().join("fe_nested_multi_acc.jsonl");
    let jit_nested_acc = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg("--evidence")
        .arg(&nested_acc_ev)
        .arg(&nested_multi_acc_ci)
        .output()
        .unwrap();
    assert_eq!(jit_nested_acc.status.code(), Some(66));
    let nested_acc_rows = assert_valid_jit_witness(&nested_acc_ev, "error", 66);
    assert_eq!(
        nested_acc_rows[1].get("phase").and_then(JsonValue::as_str),
        Some("admit")
    );
    assert_eq!(
        nested_acc_rows[1].get("code").and_then(JsonValue::as_str),
        Some("unsupported_feature")
    );

    // [P0-2](b) & [P1-1] Multi-yield `Stmt::When` (`>= 2` yielded vars across `Num`, `Text`, `[num]`) + Asymmetric `Stmt::When` preserving outer values (NEVER `"0"`!) + holding branch!
    for (flag, expected_stdout, expected_code) in [
        (1, Some("11\nbranch_one\n[10, 20]"), 0),
        (2, Some("42\nkeep_me\n[7, 8, 9]"), 0),
        (-1, None, 74),
    ] {
        let multi_when_ci = tmp.path().join(format!("multi_when_{}.ci", flag));
        fs::write(
            &multi_when_ci,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope multi_when frozen:\n",
                    "    given immutable count flag = {}\n",
                    "    given immutable count a = 42\n",
                    "    given immutable value label = \"keep_me\"\n",
                    "    given immutable value seq = [1, 2]\n",
                    "    step s1:\n",
                    "        when flag < 0:\n",
                    "            hold with HOLD_NEG_FLAG\n",
                    "        when flag == 1:\n",
                    "            compute from a - 31\n",
                    "            yielding immutable count a\n",
                    "            then\n",
                    "            derive from \"branch_one\"\n",
                    "            yielding immutable value label\n",
                    "            then\n",
                    "            derive from [10, 20]\n",
                    "            yielding immutable value seq\n",
                    "        otherwise:\n",
                    "            derive from [7, 8, 9]\n",
                    "            yielding immutable value seq\n",
                    "    emit a, label, seq\n",
                    "    falsify when:\n",
                    "        a < 0\n"
                ),
                flag
            ),
        )
        .unwrap();

        let jit_mw = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&multi_when_ci)
            .output()
            .unwrap();
        assert_eq!(
            jit_mw.status.code(),
            Some(expected_code),
            "flag={} stderr={}",
            flag,
            String::from_utf8_lossy(&jit_mw.stderr)
        );
        if let Some(exp) = expected_stdout {
            assert_eq!(String::from_utf8_lossy(&jit_mw.stdout).trim(), exp);
            let run_mw = Command::new(cicode_bin())
                .args(["run", "--json"])
                .arg(&multi_when_ci)
                .output()
                .unwrap();
            assert!(run_mw.status.success());
            let rj = parse_json(&String::from_utf8(run_mw.stdout).unwrap()).unwrap();
            let emits = rj.get("emits").unwrap();
            let exp_lines: Vec<&str> = exp.lines().collect();
            assert_eq!(
                emits.get("a").and_then(JsonValue::as_int),
                Some(exp_lines[0].parse::<i128>().unwrap())
            );
            assert_eq!(
                emits.get("label").and_then(JsonValue::as_str),
                Some(exp_lines[1])
            );
        }
    }

    // Asymmetric `Stmt::When` binding a fresh (NOT pre-bound) variable in only one branch MUST fail closed at `admit` (`exit 66`), NEVER fabricating `0`!
    let asym_unbound_ci = tmp.path().join("asym_unbound_when.ci");
    fs::write(
        &asym_unbound_ci,
        concat!(
            "use lexicon core\n\n",
            "scope asym_unbound frozen:\n",
            "    given immutable count k = 2\n",
            "    step s1:\n",
            "        verify k > 0 strictly\n",
            "        otherwise hold with HOLD_K\n",
            "        when k == 1:\n",
            "            compute from 99\n",
            "            yielding immutable count fresh_only_in_then\n",
            "        otherwise:\n",
            "            verify k == 2 strictly\n",
            "            otherwise hold with HOLD_K2\n",
            "    emit fresh_only_in_then\n",
            "    falsify when:\n",
            "        k < 0\n"
        ),
    )
    .unwrap();
    let jit_asym_unb = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&asym_unbound_ci)
        .output()
        .unwrap();
    assert_eq!(
        jit_asym_unb.status.code(),
        Some(66),
        "stderr={}",
        String::from_utf8_lossy(&jit_asym_unb.stderr)
    );

    // [P0-2](c) Text & list type propagation (`derive from "hello/world" -> msg; derive from msg -> msg2`, `derive from xs -> ys`, 2D homogeneous `((1,),)` / `[[1, 2], []]` / `[[]]`)
    let typed_prop_ci = tmp.path().join("typed_prop.ci");
    fs::write(
        &typed_prop_ci,
        concat!(
            "use lexicon core\n\n",
            "scope typed_prop frozen:\n",
            "    given immutable value s0 = \"seed/text\"\n",
            "    given immutable value xs = [4, 5, 6]\n",
            "    step s1:\n",
            "        verify s0 == \"seed/text\" strictly\n",
            "        otherwise hold with HOLD_S0\n",
            "        then\n",
            "        derive from \"hello/world\"\n",
            "        yielding immutable value msg\n",
            "        then\n",
            "        derive from msg\n",
            "        yielding immutable value msg2\n",
            "        then\n",
            "        derive from s0\n",
            "        yielding immutable value s1_copy\n",
            "        then\n",
            "        derive from xs\n",
            "        yielding immutable value ys\n",
            "        then\n",
            "        derive from ((1,),)\n",
            "        yielding immutable value nested_tup\n",
            "        then\n",
            "        derive from [[1, 2], []]\n",
            "        yielding immutable value mat\n",
            "    emit msg, msg2, s1_copy, ys, nested_tup, mat, [[]]\n",
            "    falsify when:\n",
            "        msg != msg2\n"
        ),
    )
    .unwrap();
    let jit_tp = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&typed_prop_ci)
        .output()
        .unwrap();
    assert!(
        jit_tp.status.success(),
        "typed_prop jit failed: {}",
        String::from_utf8_lossy(&jit_tp.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&jit_tp.stdout).trim(),
        "hello/world\nhello/world\nseed/text\n[4, 5, 6]\n[[1]]\n[[1, 2], []]\n[[]]"
    );

    // [P0-2](c) ZERO leaked `exit 65` (`[compile / invalid_source]`): heterogeneous tuples, `>2D` / string lists,
    // symbolic `Expr::Field`, uninterpreted `Expr::Call`, incompatible operator types, and symbolic examples ALL fail closed at `admit` (`exit 66`)!
    for (tag, bad_expr) in [
        ("het_tuple_str", "(1, \"a\")"),
        ("het_tuple_list", "(1, [2])"),
        ("str_list", "[\"a\", \"b\"]"),
        ("list_3d", "[[[1]]]"),
        ("int_field", "(5).f"),
        ("neg_field", "(-5).f"),
        ("bin_field", "(k + 2).f"),
        ("uninterpreted_call", "unknown_fn(k)"),
        ("str_arith", "\"a\" + \"b\""),
        ("str_eq_numlist", "\"abc\" == [97, 98, 99]"),
        ("mat_eq_mat", "[[1]] == [[1]]"),
    ] {
        let p = tmp.path().join(format!("fail_closed_{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fc_{} frozen:\n",
                    "    given immutable count k = 1\n",
                    "    step s1:\n",
                    "        verify k == 1 strictly\n",
                    "        otherwise hold with HOLD_K\n",
                    "        then\n",
                    "        derive from {}\n",
                    "        yielding immutable value out\n",
                    "    emit out\n",
                    "    falsify when:\n",
                    "        k != 1\n"
                ),
                tag, bad_expr
            ),
        )
        .unwrap();
        let ev_p = tmp.path().join(format!("fc_{}.jsonl", tag));
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ev_p)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(66),
            "case `{}` (`{}`) must fail closed at admit (exit 66, never 65), got {:?}: {}",
            tag,
            bad_expr,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let rows = assert_valid_jit_witness(&ev_p, "error", 66);
        assert_eq!(
            rows[1].get("phase").and_then(JsonValue::as_str),
            Some("admit")
        );
        assert_eq!(
            rows[1].get("code").and_then(JsonValue::as_str),
            Some("unsupported_feature")
        );
    }

    // `for each` over `Text` string also fails closed at `admit` (`exit 66`), never iterating raw UTF-8 code units or failing in `dec`
    let fe_str_ci = tmp.path().join("fe_over_str.ci");
    fs::write(
        &fe_str_ci,
        concat!(
            "use lexicon core\n\n",
            "scope fe_over_str frozen:\n",
            "    given immutable value s = \"abc\"\n",
            "    step s1:\n",
            "        verify s == \"abc\" strictly\n",
            "        otherwise hold with HOLD_S\n",
            "        for each x over bounded s at most 10:\n",
            "            derive from x\n",
            "            yielding immutable value y\n",
            "    emit 1\n",
            "    falsify when:\n",
            "        s != \"abc\"\n"
        ),
    )
    .unwrap();
    let fe_str_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&fe_str_ci)
        .output()
        .unwrap();
    assert_eq!(fe_str_out.status.code(), Some(66));

    // Every converged symbolic committed example (`examples/*.ci`) passed to `cicode jit` either executes (`exit 0` / `74`) or fails closed at `admit` (`exit 66`), NEVER `exit 65`!
    for rel in [
        "examples/01_repo_patch_workflow.ci",
        "examples/02_q4_hinge_walk_audit.ci",
        "examples/03_channel_operativity.ci",
        "examples/04_active_inquiry_round.ci",
        "examples/app_schedule_timeline/timeline_app.ci",
    ] {
        let p = ws_root.join(rel);
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&p)
            .output()
            .unwrap();
        assert_ne!(
            out.status.code(),
            Some(65),
            "committed example {} leaked invalid `.dec` (exit 65): {}",
            rel,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn w6_pass4_leaf_final_closure_regressions() {
    let tmp = TempDirGuard::new("w6-pass4");

    // =========================================================================
    // [P1-1] Complete D.E.C. keyword & banned legacy boolean set in `is_valid_dec_ident`
    // =========================================================================
    for kw in [
        "dec", "let", "use", "struct", "enum", "const", "assert", "and", "or", "not", "with",
        "emit", "where", "return", "true", "false",
    ] {
        assert!(
            !cicode_backends::is_valid_dec_ident(kw),
            "keyword/banned ident `{}` must be rejected by is_valid_dec_ident",
            kw
        );
    }
    for bad in ["dist-out", "1bad", "", "a::b", "foo.bar"] {
        assert!(
            !cicode_backends::is_valid_dec_ident(bad),
            "malformed ident `{}` must be rejected by is_valid_dec_ident",
            bad
        );
    }

    // =========================================================================
    // [P0-2] `cicode run` (`eval.rs`) un-pre-bound `Stmt::ForEach` implicit additive fold
    // =========================================================================
    for (tag, seq_lit, scale_lit, exp_int, exp_str) in [
        ("nonempty_ints", "[1, 2, 3]", "10", Some(60_i128), "60"),
        ("empty_list", "[]", "10", Some(0_i128), "0"),
        ("exact_ratios", "[1 / 2, 3 / 4, 5 / 4]", "1", None, "5/2"),
        (
            "scaled_ratios",
            "[1 / 2, 3 / 4, 5 / 4]",
            "10",
            Some(25_i128),
            "25",
        ),
    ] {
        let fe_ci = tmp.path().join(format!("foreach_hygiene_{}.ci", tag));
        fs::write(
            &fe_ci,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope foreach_hygiene frozen:\n",
                    "    given immutable count scale = {}\n",
                    "    step loop_step:\n",
                    "        verify scale > 0 strictly\n",
                    "        otherwise hold with HOLD_SCALE\n",
                    "        for each value x over bounded {} at most 5:\n",
                    "            derive from x * scale\n",
                    "            yielding immutable value s\n",
                    "    emit s\n",
                    "    falsify when:\n",
                    "        s < 0\n"
                ),
                scale_lit, seq_lit
            ),
        )
        .unwrap();

        let run_fe = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&fe_ci)
            .output()
            .unwrap();
        assert!(
            run_fe.status.success(),
            "cicode run failed for {}: {}",
            tag,
            String::from_utf8_lossy(&run_fe.stderr)
        );
        let rj = parse_json(&String::from_utf8(run_fe.stdout).unwrap()).unwrap();
        let s_val = rj.get("emits").and_then(|e| e.get("s")).unwrap();
        if let Some(ei) = exp_int {
            assert_eq!(s_val.as_int(), Some(ei), "run mismatch on {}", tag);
        } else {
            assert_eq!(
                s_val.get("rational").and_then(JsonValue::as_str),
                Some(exp_str),
                "run ratio mismatch on {}",
                tag
            );
        }
    }

    // =========================================================================
    // [P1-2] `markov_analysis.rs` strict `fixture.v1` vs generalized `full_state.v1` & canonical `empirical.v1`
    // =========================================================================
    let canonical_fixture_setup = r#"{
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
      "1H": ["proton", "electron"],
      "2H": ["proton", "neutron", "electron"],
      "3H": ["proton", "neutron", "neutron", "electron"]
    },
    "duration_by_carrier": {
      "proton": 61,
      "neutron": 137,
      "electron": 9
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
    "boundary": "post-formation oriented contacts at the prepared outer closure",
    "window": "end of formation through the first outer commit"
  }
}
"#;
    let canon_fix_in = tmp.path().join("canon_fix_ok.json");
    let canon_fix_out = tmp.path().join("canon_fix_ok_out.json");
    fs::write(&canon_fix_in, canonical_fixture_setup).unwrap();
    let canon_ok = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&canon_fix_in)
        .args(["--contract", "aod.markov.fixture.v1", "--output"])
        .arg(&canon_fix_out)
        .output()
        .unwrap();
    assert!(
        canon_ok.status.success(),
        "canonical fixture.v1 baseline failed: {}",
        String::from_utf8_lossy(&canon_ok.stderr)
    );

    // 1. Strict `aod.markov.fixture.v1` single-field negative controls MUST fail closed (`exit 1`)!
    for (mut_tag, mutated_json) in [
        (
            "window_0_10",
            canonical_fixture_setup.replace("[0, 4]", "[0, 10]"),
        ),
        (
            "biased_signs",
            canonical_fixture_setup
                .replace("\"-1\": \"1/2\"", "\"-1\": \"1/3\"")
                .replace("\"+1\": \"1/2\"", "\"+1\": \"2/3\""),
        ),
        (
            "subset_axes",
            canonical_fixture_setup.replace("[0, 1, 2, 3]", "[0, 1, 2]"),
        ),
        (
            "permuted_shells",
            canonical_fixture_setup.replace("[0, 1, 2, 3, 4]", "[4, 3, 2, 1, 0]"),
        ),
        (
            "subset_rings",
            canonical_fixture_setup.replace(
                ",\n      \"3H\": [\"proton\", \"neutron\", \"neutron\", \"electron\"]",
                "",
            ),
        ),
    ] {
        let mp = tmp.path().join(format!("bad_fix_{}.json", mut_tag));
        let mo = tmp.path().join(format!("bad_fix_{}_out.json", mut_tag));
        fs::write(&mp, mutated_json).unwrap();
        let res = Command::new(cicode_bin())
            .env_remove("AOD_MARKOV_BIN")
            .args(["analyze", "--setup"])
            .arg(&mp)
            .args(["--contract", "aod.markov.fixture.v1", "--output"])
            .arg(&mo)
            .output()
            .unwrap();
        assert!(
            !res.status.success(),
            "strict fixture.v1 mutation `{}` unexpectedly succeeded!",
            mut_tag
        );
    }

    // 2. Generalized `aod.markov.full_state.v1` setup (`axes: [0, 1, 2]`, `shell_order: [4, 3, 2, 1, 0]`,
    //    `window_steps: [0, 6]`, `sign_masses: {"-1": "1/3", "+1": "2/3"}`, custom rings) MUST succeed
    //    and emit exact canonical `aod.markov.full_state.v1` keys!
    let generalized_setup = r#"{
  "r05_q4": {
    "model": "four-bit cube with single-axis flips",
    "axes": [0, 1, 2],
    "origin_vertex": 5,
    "initial_incoming_axis": null,
    "window_steps": [0, 6],
    "cases": {
      "incoming_axis_memory": "exclude immediate reversal",
      "immediate_reversal_control": "allow immediate reversal"
    },
    "path_law": "uniform over admissible axes at every step",
    "observable": "Hamming weight of the final vertex",
    "shell_order": [4, 3, 2, 1, 0]
  },
  "r07_current": {
    "model": "conditional coupled-preparation first round",
    "support": "ordered cyclic ring",
    "rings": {
      "alpha_ring": ["c1", "c2", "c3"]
    },
    "duration_by_carrier": {
      "c1": 11,
      "c2": 17,
      "c3": 29
    },
    "initial_orientation_response": 0,
    "initial_reflection_memory": 0,
    "commit_offset": "r[i] * (r[i] + r[previous])",
    "orientation_law": "independent signs on the carriers",
    "sign_masses": {
      "-1": "1/3",
      "+1": "2/3"
    },
    "observable": "sum -sign[i] * r[i] where offset[i] < offset[next]",
    "boundary": "post-formation oriented contacts at the prepared outer closure",
    "window": "end of formation through the first outer commit"
  }
}
"#;
    let gen_setup_path = tmp.path().join("generalized_full_setup.json");
    let gen_builtin_out = tmp.path().join("generalized_builtin_full.json");
    fs::write(&gen_setup_path, generalized_setup).unwrap();

    let gen_an = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&gen_setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "--output"])
        .arg(&gen_builtin_out)
        .output()
        .unwrap();
    assert!(
        gen_an.status.success(),
        "generalized full_state.v1 builtin analyze failed: {}",
        String::from_utf8_lossy(&gen_an.stderr)
    );
    let gen_doc = parse_json(&fs::read_to_string(&gen_builtin_out).unwrap()).unwrap();
    let gen_top_keys: BTreeSet<&str> = gen_doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        gen_top_keys,
        BTreeSet::from([
            "cases",
            "contract",
            "evidence_kind",
            "q4_memory_adjacent_step_tv",
            "setup_sha256"
        ])
    );

    // Also verify `load_producer_law` backward compatibility with legacy `"states"` / `"shells"` JSON!
    let mut legacy_doc = gen_doc.clone();
    if let JsonValue::Object(root) = &mut legacy_doc {
        if let Some(JsonValue::Array(cases)) = root.get_mut("cases") {
            for c in cases.iter_mut().take(2) {
                if let JsonValue::Object(cm) = c {
                    if let Some(fs_arr) = cm.remove("full_states") {
                        cm.insert("states".to_string(), fs_arr);
                    }
                    if let Some(b_arr) = cm.remove("bins") {
                        cm.insert("shells".to_string(), b_arr);
                    }
                }
            }
        }
    }
    let legacy_path = tmp.path().join("legacy_states_shells.json");
    fs::write(&legacy_path, legacy_doc.to_pretty_string()).unwrap();
    let cmp_legacy = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&gen_setup_path)
        .arg("--left")
        .arg(&gen_builtin_out)
        .arg("--right")
        .arg(&legacy_path)
        .output()
        .unwrap();
    assert!(
        cmp_legacy.status.success(),
        "cicode compare backward compatibility with legacy states/shells failed: {}",
        String::from_utf8_lossy(&cmp_legacy.stderr)
    );

    // 3. Canonical `aod.markov.empirical.v1` builtin schema parity!
    let canonical_emp_setup = r#"{
  "state_space": [
    [0, "north"],
    [1, "east"],
    [2, "south"],
    [3, "west"]
  ],
  "projection": "q4_directed_edge",
  "smoothing": "none",
  "train_histories": [
    {
      "history_id": "tr_1",
      "lineage_id": "lin_train_a",
      "run_id": "run_train_1",
      "window": [0, 4],
      "states": [[0, "north"], [1, "east"], [2, "south"], [0, "north"]]
    },
    {
      "history_id": "tr_2",
      "lineage_id": "lin_train_b",
      "run_id": "run_train_2",
      "window": [4, 8],
      "states": [[0, "north"], [2, "south"], [1, "east"], [2, "south"]]
    }
  ],
  "held_out_histories": [
    {
      "history_id": "ho_1",
      "lineage_id": "lin_held_a",
      "run_id": "run_held_1",
      "window": [10, 14],
      "states": [[0, "north"], [1, "east"], [3, "west"], [2, "south"]]
    }
  ]
}
"#;
    let emp_canon_in = tmp.path().join("emp_canonical_in.json");
    let emp_canon_out = tmp.path().join("emp_canonical_builtin.json");
    fs::write(&emp_canon_in, canonical_emp_setup).unwrap();
    let emp_canon_an = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&emp_canon_in)
        .args(["--contract", "aod.markov.empirical.v1", "--output"])
        .arg(&emp_canon_out)
        .output()
        .unwrap();
    assert!(
        emp_canon_an.status.success(),
        "canonical empirical.v1 builtin analyze failed: {}",
        String::from_utf8_lossy(&emp_canon_an.stderr)
    );
    let emp_canon_doc = parse_json(&fs::read_to_string(&emp_canon_out).unwrap()).unwrap();
    assert_eq!(
        emp_canon_doc
            .get("state_rows")
            .and_then(|sr| sr.get("[3,\"west\"]"))
            .and_then(|r| r.get("status"))
            .and_then(JsonValue::as_str),
        Some("undefined")
    );

    // Live cross-verification against `markov_ref` (`compare --require-full-states` & `validate-empirical`)!
    if let Some(markov_bin) = find_markov_bin(tmp.path()) {
        let gen_ref_out = tmp.path().join("generalized_markov_ref_full.json");
        let ref_exact = Command::new(&markov_bin)
            .arg("exact")
            .arg("--setup")
            .arg(&gen_setup_path)
            .args(["--contract", "aod.markov.full_state.v1", "--output"])
            .arg(&gen_ref_out)
            .output()
            .unwrap();
        assert!(
            ref_exact.status.success(),
            "markov_ref exact failed on generalized setup: {}",
            String::from_utf8_lossy(&ref_exact.stderr)
        );

        // `markov_ref compare --require-full-states` comparing builtin `cicode` output vs `markov_ref exact` -> `exit 0`!
        let ref_cmp = Command::new(&markov_bin)
            .arg("compare")
            .arg("--left")
            .arg(&gen_builtin_out)
            .arg("--right")
            .arg(&gen_ref_out)
            .arg("--require-full-states")
            .output()
            .unwrap();
        assert!(
            ref_cmp.status.success(),
            "markov_ref compare --require-full-states failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ref_cmp.stdout),
            String::from_utf8_lossy(&ref_cmp.stderr)
        );

        // `cicode compare` comparing builtin `cicode` vs `markov_ref exact` on generalized setup -> `exit 0`!
        let ci_cmp = Command::new(cicode_bin())
            .args(["compare", "--setup"])
            .arg(&gen_setup_path)
            .arg("--left")
            .arg(&gen_builtin_out)
            .arg("--right")
            .arg(&gen_ref_out)
            .output()
            .unwrap();
        assert!(
            ci_cmp.status.success(),
            "cicode compare failed on generalized setup: {}",
            String::from_utf8_lossy(&ci_cmp.stderr)
        );

        // `markov_ref validate-empirical` on builtin `cicode analyze --contract aod.markov.empirical.v1` -> `exit 0`!
        let ref_val_emp = Command::new(&markov_bin)
            .arg("validate-empirical")
            .arg("--input")
            .arg(&emp_canon_out)
            .output()
            .unwrap();
        assert!(
            ref_val_emp.status.success(),
            "markov_ref validate-empirical failed on builtin cicode empirical.v1: stdout={} stderr={}",
            String::from_utf8_lossy(&ref_val_emp.stdout),
            String::from_utf8_lossy(&ref_val_emp.stderr)
        );

        // Exact semantic agreement with `markov_ref estimate`!
        let emp_ref_out = tmp.path().join("emp_canonical_markov_ref.json");
        let ref_est = Command::new(&markov_bin)
            .arg("estimate")
            .arg("--setup")
            .arg(&emp_canon_in)
            .arg("--output")
            .arg(&emp_ref_out)
            .output()
            .unwrap();
        assert!(
            ref_est.status.success(),
            "markov_ref estimate failed: {}",
            String::from_utf8_lossy(&ref_est.stderr)
        );
        let emp_ref_doc = parse_json(&fs::read_to_string(&emp_ref_out).unwrap()).unwrap();
        assert_eq!(emp_canon_doc, emp_ref_doc);
    } else if require_live_jit() {
        panic!("CICODE_REQUIRE_DEC_JIT=1 requires markov_ref binary for live [P1-2] verification");
    }

    // =========================================================================
    // Live `dec jit` tests for `[P0-1]`, `[P0-2]`, & `[P1-1]`
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // 1. `[P0-2]` Live `cicode run --json` == `cicode jit` parity on `foreach_hygiene.ci`!
    for (tag, exp_out) in [
        ("nonempty_ints", "60"),
        ("empty_list", "0"),
        ("exact_ratios", "5/2"),
        ("scaled_ratios", "25"),
    ] {
        let fe_ci = tmp.path().join(format!("foreach_hygiene_{}.ci", tag));
        let jit_fe = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&fe_ci)
            .output()
            .unwrap();
        assert!(
            jit_fe.status.success(),
            "cicode jit failed on foreach_hygiene {}: {}",
            tag,
            String::from_utf8_lossy(&jit_fe.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&jit_fe.stdout).trim(),
            exp_out,
            "jit parity mismatch on {}",
            tag
        );
    }

    // 2. `[P0-1]` Preserve 100% byte-identical `.dec` and `expected.stdout` on ALL committed Manual I & II files!
    let m1_cad_ci = aod_root.join("manual/cicode/cadence/cadence_import.ci");
    let m1_cad_dec = aod_root.join("manual/cicode/cadence/cadence_import.dec");
    let m1_cad_exp = aod_root.join("manual/cicode/cadence/expected.stdout");
    let m1_cad_compiled = Command::new(cicode_bin())
        .args(["compile", "--target", "dec-cadence"])
        .arg(&m1_cad_ci)
        .output()
        .unwrap();
    assert!(m1_cad_compiled.status.success());
    assert_eq!(
        m1_cad_compiled.stdout,
        fs::read(&m1_cad_dec).unwrap(),
        "Manual I dec-cadence output drifted from committed cadence_import.dec!"
    );
    let m1_cad_jit = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&m1_cad_ci)
        .output()
        .unwrap();
    assert!(m1_cad_jit.status.success());
    assert_eq!(m1_cad_jit.stdout, fs::read(&m1_cad_exp).unwrap());

    let m1_rc_ci = aod_root.join("manual/cicode/rc035/example.ci");
    let m1_rc_dec = aod_root.join("manual/cicode/rc035/example.dec");
    let m1_rc_exp = aod_root.join("manual/cicode/rc035/expected.stdout");
    let m1_rc_compiled = Command::new(cicode_bin())
        .args(["compile", "--target", "dec-native-manual"])
        .arg(&m1_rc_ci)
        .output()
        .unwrap();
    assert!(m1_rc_compiled.status.success());
    assert_eq!(m1_rc_compiled.stdout, fs::read(&m1_rc_dec).unwrap());
    let m1_rc_jit = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&m1_rc_ci)
        .output()
        .unwrap();
    assert!(m1_rc_jit.status.success());
    assert_eq!(m1_rc_jit.stdout, fs::read(&m1_rc_exp).unwrap());

    if let Some(m2_root) = find_manual2_root() {
        let m2_cad_ci = m2_root.join("manual2/cicode/cadence/cadence_import.ci");
        let m2_cad_dec = m2_root.join("manual2/cicode/cadence/cadence_import.dec");
        let m2_cad_exp = m2_root.join("manual2/cicode/cadence/expected.stdout");
        let m2_cad_compiled = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-cadence"])
            .arg(&m2_cad_ci)
            .output()
            .unwrap();
        assert!(m2_cad_compiled.status.success());
        assert_eq!(
            m2_cad_compiled.stdout,
            fs::read(&m2_cad_dec).unwrap(),
            "Manual II dec-cadence output drifted from committed cadence_import.dec!"
        );
        let m2_cad_stage = tmp.path().join("m2_cad_stage");
        fs::create_dir_all(&m2_cad_stage).unwrap();
        fs::copy(
            m2_root.join("manual2/cicode/cadence/manual_two_cadence_adapter.dec"),
            m2_cad_stage.join("manual_two_cadence_adapter.dec"),
        )
        .unwrap();
        for dep in ["calculus.dec", "roster_1_118.dec"] {
            fs::copy(
                m2_root.join("manual2/dec").join(dep),
                m2_cad_stage.join(dep),
            )
            .unwrap();
        }
        let m2_cad_jit = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--stage-dir")
            .arg(&m2_cad_stage)
            .arg(&m2_cad_ci)
            .output()
            .unwrap();
        assert!(
            m2_cad_jit.status.success(),
            "m2_cad_jit failed: {}",
            String::from_utf8_lossy(&m2_cad_jit.stderr)
        );
        assert_eq!(m2_cad_jit.stdout, fs::read(&m2_cad_exp).unwrap());

        // Manual II `cadence_import.ci` with prepended `step injected_blocking_gate:` MUST ALSO exit `74`, NEVER `0`!
        let m2_staged_tree = tmp.path().join("staged_m2");
        fs::create_dir_all(m2_staged_tree.join("cicode/main")).unwrap();
        fs::create_dir_all(m2_staged_tree.join("manual2/cicode/cadence")).unwrap();
        fs::copy(
            m2_root.join("cicode/main/relational_cadence.ci"),
            m2_staged_tree.join("cicode/main/relational_cadence.ci"),
        )
        .unwrap();
        let m2_mut_ci = m2_staged_tree.join("manual2/cicode/cadence/cadence_blocked.ci");
        let orig_m2_cad = fs::read_to_string(&m2_cad_ci).unwrap();
        let m2_mut_src = orig_m2_cad.replacen(
            "    step verify_distinct_lineages:\n",
            concat!(
                "    step injected_blocking_gate:\n",
                "        verify 1 == 2 strictly\n",
                "        otherwise hold with HOLD_M2_CADENCE_BLOCKED\n",
                "    step verify_distinct_lineages:\n",
            ),
            1,
        );
        assert_ne!(m2_mut_src, orig_m2_cad);
        fs::write(&m2_mut_ci, m2_mut_src).unwrap();
        let m2_mut_ev = tmp.path().join("m2_cad_blocked.jsonl");
        let m2_mut_jit = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--stage-dir")
            .arg(&m2_cad_stage)
            .arg("--evidence")
            .arg(&m2_mut_ev)
            .arg(&m2_mut_ci)
            .output()
            .unwrap();
        assert_eq!(m2_mut_jit.status.code(), Some(74));
        assert!(m2_mut_jit.stdout.is_empty());
        assert_valid_jit_witness(&m2_mut_ev, "error", 74);

        let m2_cp_ci = m2_root.join("manual2/cicode/coupled/example.ci");
        let m2_cp_dec = m2_root.join("manual2/cicode/coupled/example.dec");
        let m2_cp_exp = m2_root.join("manual2/cicode/coupled/expected.stdout");
        let m2_cp_compiled = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-native-manual"])
            .arg(&m2_cp_ci)
            .output()
            .unwrap();
        assert!(m2_cp_compiled.status.success());
        assert_eq!(m2_cp_compiled.stdout, fs::read(&m2_cp_dec).unwrap());
        let m2_cp_stage = tmp.path().join("m2_cp_stage");
        fs::create_dir_all(&m2_cp_stage).unwrap();
        fs::copy(
            m2_root.join("manual2/cicode/coupled/manual_two_view.dec"),
            m2_cp_stage.join("manual_two_view.dec"),
        )
        .unwrap();
        for dep in ["calculus.dec", "roster_1_118.dec"] {
            fs::copy(m2_root.join("manual2/dec").join(dep), m2_cp_stage.join(dep)).unwrap();
        }
        let m2_cp_jit = Command::new(cicode_bin())
            .args(["jit", "--target", "dec-native-manual", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--stage-dir")
            .arg(&m2_cp_stage)
            .arg(&m2_cp_ci)
            .output()
            .unwrap();
        assert!(
            m2_cp_jit.status.success(),
            "m2_cp_jit failed: {}",
            String::from_utf8_lossy(&m2_cp_jit.stderr)
        );
        assert_eq!(m2_cp_jit.stdout, fs::read(&m2_cp_exp).unwrap());
    } else if require_manual2() {
        panic!("CICODE_REQUIRE_MANUAL2=1 requires Manual II root");
    }

    // 3. `[P0-1]` `dec-markov` MUST NEVER silently drop gates, `Stmt::Hold`, or `falsify when:`,
    //    and MUST fail closed at `admit` (`exit 66`) on unsupported statements/verbs!
    for (tag, mk_body, mk_falsifier, exp_code) in [
        (
            "blocking_verify_gate",
            concat!(
                "    step gate:\n",
                "        verify 1 == 2 strictly\n",
                "        otherwise hold with HOLD_MARKOV_BLOCKED\n",
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        endpoint.total != 1\n",
            74,
        ),
        (
            "explicit_hold_stmt",
            concat!(
                "    step gate:\n",
                "        hold with HOLD_MARKOV_EXPLICIT\n",
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        endpoint.total != 1\n",
            74,
        ),
        (
            "falsifier_true",
            concat!(
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        1 == 1\n",
            74,
        ),
        (
            "unsupported_when_stmt",
            concat!(
                "    step gate:\n",
                "        when 1 == 1:\n",
                "            verify 1 == 1 strictly\n",
                "            otherwise hold with HOLD_W\n",
                "        otherwise:\n",
                "            verify 1 == 1 strictly\n",
                "            otherwise hold with HOLD_W2\n",
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        endpoint.total != 1\n",
            66,
        ),
        (
            "unsupported_foreach_stmt",
            concat!(
                "    step gate:\n",
                "        for each count x over bounded [1, 2] at most 2:\n",
                "            verify x > 0 strictly\n",
                "            otherwise hold with HOLD_FE\n",
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        endpoint.total != 1\n",
            66,
        ),
        (
            "unsupported_verb",
            concat!(
                "    step gate passively:\n",
                "        observe model on cuts passively without-back-reaction\n",
                "    step p:\n",
                "        propagate model over cuts\n",
                "        yielding immutable distribution endpoint\n",
            ),
            "        endpoint.total != 1\n",
            66,
        ),
    ] {
        let p = tmp.path().join(format!("mk_p01_{}.ci", tag));
        let ev = tmp.path().join(format!("mk_p01_{}.jsonl", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon markov\n\n",
                    "scope mk_p01_{} frozen:\n",
                    "    given immutable finite_model model\n",
                    "    given immutable window cuts = (0, 4]\n",
                    "{}",
                    "    emit endpoint\n",
                    "    falsify when:\n",
                    "{}"
                ),
                tag, mk_body, mk_falsifier
            ),
        )
        .unwrap();
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ev)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exp_code),
            "dec-markov case `{}` expected exit {}, got {:?}: {}",
            tag,
            exp_code,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "dec-markov case `{}` must not leak stdout before failing!",
            tag
        );
        let exp_status = if exp_code == 74 { "error" } else { "error" };
        let rows = assert_valid_jit_witness(&ev, exp_status, exp_code as i128);
        if exp_code == 66 {
            assert_eq!(
                rows[1].get("phase").and_then(JsonValue::as_str),
                Some("admit")
            );
            assert_eq!(
                rows[1].get("code").and_then(JsonValue::as_str),
                Some("unsupported_feature")
            );
        }
    }

    // 4. `[P0-1]` `dec-cadence` (`cadence_import.ci` with prepended `step injected_blocking_gate:`,
    //    `Stmt::Hold`, `falsify when: 1 == 1`, and unsupported `Stmt::When`/`Stmt::ForEach`/verb)!
    let staged_m1_tree = tmp.path().join("staged_m1");
    fs::create_dir_all(staged_m1_tree.join("cicode/main")).unwrap();
    fs::create_dir_all(staged_m1_tree.join("manual/cicode/cadence")).unwrap();
    fs::copy(
        aod_root.join("cicode/main/relational_cadence.ci"),
        staged_m1_tree.join("cicode/main/relational_cadence.ci"),
    )
    .unwrap();
    fs::copy(
        aod_root.join("manual/cicode/cadence/manual_one_cadence_adapter.dec"),
        staged_m1_tree.join("manual/cicode/cadence/manual_one_cadence_adapter.dec"),
    )
    .unwrap();
    let orig_m1_cad = fs::read_to_string(&m1_cad_ci).unwrap();

    for (tag, mutated_cad, exp_code) in [
        (
            "prepended_blocking_gate",
            orig_m1_cad.replacen(
                "    step verify_distinct_lineages:\n",
                concat!(
                    "    step injected_blocking_gate:\n",
                    "        verify 1 == 2 strictly\n",
                    "        otherwise hold with HOLD_INJECTED_CADENCE_GATE\n",
                    "    step verify_distinct_lineages:\n",
                ),
                1,
            ),
            74,
        ),
        (
            "prepended_hold_stmt",
            orig_m1_cad.replacen(
                "    step verify_distinct_lineages:\n",
                concat!(
                    "    step injected_hold:\n",
                    "        hold with HOLD_INJECTED_CADENCE_STOP\n",
                    "    step verify_distinct_lineages:\n",
                ),
                1,
            ),
            74,
        ),
        (
            "extra_falsifier_true",
            format!("{}        1 == 1\n", orig_m1_cad),
            74,
        ),
        (
            "unsupported_when_in_cadence",
            orig_m1_cad.replacen(
                "    step verify_distinct_lineages:\n",
                concat!(
                    "    step injected_when:\n",
                    "        when 1 == 1:\n",
                    "            verify 1 == 1 strictly\n",
                    "            otherwise hold with HOLD_W\n",
                    "        otherwise:\n",
                    "            verify 1 == 1 strictly\n",
                    "            otherwise hold with HOLD_W2\n",
                    "    step verify_distinct_lineages:\n",
                ),
                1,
            ),
            66,
        ),
        (
            "unsupported_verb_in_cadence",
            orig_m1_cad.replacen(
                "    step verify_distinct_lineages:\n",
                concat!(
                    "    step injected_verb passively:\n",
                    "        observe compared_lineage on window passively without-back-reaction\n",
                    "    step verify_distinct_lineages:\n",
                ),
                1,
            ),
            66,
        ),
    ] {
        assert_ne!(mutated_cad, orig_m1_cad, "mutation `{}` was a no-op!", tag);
        let mut_ci = staged_m1_tree
            .join("manual/cicode/cadence")
            .join(format!("cadence_mut_{}.ci", tag));
        let ev = tmp.path().join(format!("cad_mut_{}.jsonl", tag));
        fs::write(&mut_ci, mutated_cad).unwrap();
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ev)
            .arg(&mut_ci)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exp_code),
            "dec-cadence case `{}` expected exit {}, got {:?}: {}",
            tag,
            exp_code,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "dec-cadence case `{}` leaked stdout before failing!",
            tag
        );
        let rows = assert_valid_jit_witness(&ev, "error", exp_code as i128);
        if exp_code == 66 {
            assert_eq!(
                rows[1].get("phase").and_then(JsonValue::as_str),
                Some("admit")
            );
        }
    }

    // 5. `[P0-1]` `dec-timeline` with `verify 1 == 2 strictly / otherwise hold ...`, `Stmt::Hold`,
    //    `falsify when: 1 == 1`, and unsupported statements/verbs!
    for (tag, tl_steps, tl_falsifier, exp_code) in [
        (
            "blocking_verify_gate",
            concat!(
                "    step gate:\n",
                "        verify 1 == 2 strictly\n",
                "        otherwise hold with HOLD_TL_BLOCKED\n",
                "    step run_schedule after gate:\n",
                "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                "        yielding immutable bip_schedule schedule_out\n",
            ),
            "        stride_bips < 1\n",
            74,
        ),
        (
            "explicit_hold_stmt",
            concat!(
                "    step gate:\n",
                "        hold with HOLD_TL_STOP\n",
                "    step run_schedule after gate:\n",
                "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                "        yielding immutable bip_schedule schedule_out\n",
            ),
            "        stride_bips < 1\n",
            74,
        ),
        (
            "falsifier_true",
            concat!(
                "    step verify_recurrence:\n",
                "        verify stride_bips >= 1 and initial_due >= 0 strictly\n",
                "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
                "    step run_schedule after verify_recurrence:\n",
                "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                "        yielding immutable bip_schedule schedule_out\n",
            ),
            "        1 == 1\n",
            74,
        ),
        (
            "unsupported_when_stmt",
            concat!(
                "    step gate:\n",
                "        when 1 == 1:\n",
                "            verify 1 == 1 strictly\n",
                "            otherwise hold with HOLD_W\n",
                "        otherwise:\n",
                "            verify 1 == 1 strictly\n",
                "            otherwise hold with HOLD_W2\n",
                "    step run_schedule after gate:\n",
                "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                "        yielding immutable bip_schedule schedule_out\n",
            ),
            "        stride_bips < 1\n",
            66,
        ),
        (
            "unsupported_foreach_stmt",
            concat!(
                "    step gate:\n",
                "        for each count x over bounded [1, 2] at most 2:\n",
                "            verify x > 0 strictly\n",
                "            otherwise hold with HOLD_FE\n",
                "    step run_schedule after gate:\n",
                "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                "        yielding immutable bip_schedule schedule_out\n",
            ),
            "        stride_bips < 1\n",
            66,
        ),
    ] {
        let p = tmp.path().join(format!("tl_p01_{}.ci", tag));
        let ev = tmp.path().join(format!("tl_p01_{}.jsonl", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon bip_timeline\n\n",
                    "scope timeline_p01_{} frozen:\n",
                    "    given immutable bip_reference reference_clock = \"clk_a\"\n",
                    "    given exact count event_id = 1\n",
                    "    given exact count initial_due = 0\n",
                    "    given exact count stride_bips = 5\n",
                    "    given immutable trace observations = [2, 12]\n",
                    "{}",
                    "    emit schedule_out\n",
                    "    falsify when:\n",
                    "{}"
                ),
                tag, tl_steps, tl_falsifier
            ),
        )
        .unwrap();
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ev)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exp_code),
            "dec-timeline case `{}` expected exit {}, got {:?}: {}",
            tag,
            exp_code,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "dec-timeline case `{}` leaked stdout before failing!",
            tag
        );
        let exp_status = if exp_code == 74 { "error" } else { "error" };
        let rows = assert_valid_jit_witness(&ev, exp_status, exp_code as i128);
        if exp_code == 66 {
            assert_eq!(
                rows[1].get("phase").and_then(JsonValue::as_str),
                Some("admit")
            );
        }
    }

    // 6. `[P1-1]` Live zero-leaked-`exit 65` admission checks across `adapter_entry`, `dec-markov` (`dist_var`, `given`, `BinaryOp::In`),
    //    `dec-pure`, `dec-cadence`, and `dec-timeline`!
    for kw in [
        "emit", "where", "return", "true", "false", "let", "dec", "struct",
    ] {
        // (a) `adapter_entry = "local::mod_ok::<kw>"` -> `exit 66` `[admit / unsupported_feature]`, NEVER `exit 65`!
        let ad_p = tmp.path().join(format!("bad_adapter_{}.ci", kw));
        let ad_ev = tmp.path().join(format!("bad_adapter_{}.jsonl", kw));
        fs::write(
            &ad_p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_adapter frozen:\n",
                    "    given immutable value adapter_entry = \"local::mod_ok::{}\"\n",
                    "    given immutable count x = 1\n",
                    "    step s1:\n",
                    "        verify x == 1 strictly\n",
                    "        otherwise hold with HOLD_X\n",
                    "    emit x\n",
                    "    falsify when:\n",
                    "        x != 1\n"
                ),
                kw
            ),
        )
        .unwrap();
        let ad_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ad_ev)
            .arg(&ad_p)
            .output()
            .unwrap();
        assert_eq!(
            ad_out.status.code(),
            Some(66),
            "adapter_entry `{}` must exit 66, got {:?}: {}",
            kw,
            ad_out.status.code(),
            String::from_utf8_lossy(&ad_out.stderr)
        );
        let ad_rows = assert_valid_jit_witness(&ad_ev, "error", 66);
        assert_eq!(
            ad_rows[1].get("phase").and_then(JsonValue::as_str),
            Some("admit")
        );
    }

    // (b) `dec-markov` invalid `dist_var` (`dist-out`, `where`, `let`, `true`, `emit`, `return`) and `BinaryOp::In` in `falsify when:` -> `exit 66` (or `64` if rejected by CiCode parser), NEVER `65`!
    for (tag, dist_name, falsifier_expr, must_be_66) in [
        ("hyphen_dist", "dist-out", "1 == 2", true),
        ("where_dist", "where", "where.total != 1", true),
        ("let_dist", "let", "let.total != 1", true),
        ("return_dist", "return", "return.total != 1", true),
        ("in_op_falsifier", "d", "d.total in [1]", true),
        ("in_scalar_falsifier", "d", "1 in 1", true),
    ] {
        let p = tmp.path().join(format!("mk_p11_{}.ci", tag));
        let ev = tmp.path().join(format!("mk_p11_{}.jsonl", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon markov\n\n",
                    "scope mk_p11 frozen:\n",
                    "    given immutable finite_model model\n",
                    "    given immutable window cuts = (0, 4]\n",
                    "    step p:\n",
                    "        propagate model over cuts\n",
                    "        yielding immutable distribution {}\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        {}\n"
                ),
                dist_name, dist_name, falsifier_expr
            ),
        )
        .unwrap();
        let out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg("--evidence")
            .arg(&ev)
            .arg(&p)
            .output()
            .unwrap();
        assert_ne!(
            out.status.code(),
            Some(65),
            "dec-markov case `{}` leaked exit 65: {}",
            tag,
            String::from_utf8_lossy(&out.stderr)
        );
        if must_be_66 {
            assert_eq!(
                out.status.code(),
                Some(66),
                "dec-markov case `{}` expected exit 66, got {:?}: {}",
                tag,
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            let rows = assert_valid_jit_witness(&ev, "error", 66);
            assert_eq!(
                rows[1].get("phase").and_then(JsonValue::as_str),
                Some("admit")
            );
        }
    }

    // (c) `dec-pure`, `dec-markov` `given`, and `dec-timeline` hyphenated/keyword variable names (`where`, `let`, `return`, `bad-var`) -> `exit 66`, NEVER `exit 65`!
    for bad_ident in ["where", "let", "return", "bad-var"] {
        let pure_p = tmp.path().join(format!("pure_bad_id_{}.ci", bad_ident));
        fs::write(
            &pure_p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope pure_bad_id frozen:\n",
                    "    given immutable count {} = 5\n",
                    "    step s1:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_OK\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        1 == 2\n"
                ),
                bad_ident, bad_ident
            ),
        )
        .unwrap();
        let pure_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&pure_p)
            .output()
            .unwrap();
        assert_eq!(
            pure_out.status.code(),
            Some(66),
            "dec-pure bad ident `{}` expected 66, got {:?}: {}",
            bad_ident,
            pure_out.status.code(),
            String::from_utf8_lossy(&pure_out.stderr)
        );

        let tl_p = tmp.path().join(format!("tl_bad_id_{}.ci", bad_ident));
        fs::write(
            &tl_p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon bip_timeline\n\n",
                    "scope timeline_bad_id frozen:\n",
                    "    given immutable bip_reference reference_clock = \"clk_a\"\n",
                    "    given exact count event_id = 1\n",
                    "    given exact count initial_due = 0\n",
                    "    given exact count stride_bips = 5\n",
                    "    given immutable trace observations = [2, 12]\n",
                    "    step verify_recurrence:\n",
                    "        verify stride_bips >= 1 and initial_due >= 0 strictly\n",
                    "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
                    "    step run_schedule after verify_recurrence:\n",
                    "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                    "        yielding immutable bip_schedule {}\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        stride_bips < 1\n"
                ),
                bad_ident, bad_ident
            ),
        )
        .unwrap();
        let tl_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&tl_p)
            .output()
            .unwrap();
        assert_eq!(
            tl_out.status.code(),
            Some(66),
            "dec-timeline bad ident `{}` expected 66, got {:?}: {}",
            bad_ident,
            tl_out.status.code(),
            String::from_utf8_lossy(&tl_out.stderr)
        );

        let cad_bad_p = staged_m1_tree
            .join("manual/cicode/cadence")
            .join(format!("cad_bad_id_{}.ci", bad_ident));
        let cad_bad_src = orig_m1_cad
            .replacen(
                "yielding immutable cadence_outcome cadence_result",
                &format!("yielding immutable cadence_outcome {}", bad_ident),
                1,
            )
            .replacen("emit cadence_result", &format!("emit {}", bad_ident), 1);
        assert_ne!(cad_bad_src, orig_m1_cad);
        fs::write(&cad_bad_p, cad_bad_src).unwrap();
        let cad_bad_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&cad_bad_p)
            .output()
            .unwrap();
        assert_eq!(
            cad_bad_out.status.code(),
            Some(66),
            "dec-cadence bad ident `{}` expected 66, got {:?}: {}",
            bad_ident,
            cad_bad_out.status.code(),
            String::from_utf8_lossy(&cad_bad_out.stderr)
        );
    }
}

#[test]
fn w7_pass5_cadence_byte_identity_ident_collisions_foreach_parity_and_bigrational_markov() {
    let tmp = TempDirGuard::new("w7_pass5_remediation");

    // =========================================================================
    // 1. `[P1-1]` Offline compile/admit fail-closed checks: `_` discard, `_cicode_*`,
    //    and `adapter_entry` symbol collisions with `main`/`num`/stdlib/all 45 `dec.dec` intrinsics!
    // =========================================================================
    let reserved_adapter_syms = [
        "_",
        "main",
        "num",
        "_cicode_parse_cli_arg",
        "_cicode_hdr",
        "__cicode_cli",
        "__CicodeWhenOut_1",
        "exit_process",
        "join_text",
        "propagate_q4_full_state",
        "q4_flip_axis",
        "q4_hamming",
        "q4_shell_bin_mass",
        "q4_state_code",
        "q4_state_mass",
        "Q4Setup",
        "Q4Dist",
        "len",
        "mux",
        "sgn",
        "abs",
        "min",
        "max",
        "push",
        "gate",
        "walk",
        "fold",
        "each",
        "slice",
        "select",
        "concat",
        "set_at",
        "settle",
        "i32_le_nums",
        "u32_le_nums",
        "i64_le_nums",
        "u16_le_nums",
        "cli_args",
        "read_file",
        "write_executable_elf",
        "range_seq",
        "num_part",
        "den_part",
        "has_hinge",
        "structural_eq",
        "barrier_add",
        "trit_shift",
        "trit_lane",
        "write_file",
        "write_stdout",
        "read_stdin",
        "num_to_text",
        "sha256_hex",
        "exec_capture",
        "exec_status",
        "accept_stream",
        "connect_stream",
        "read_stream_line",
        "write_stream_all",
        "read_stream_frame",
        "write_stream_frame",
        "arena_used",
        "arena_mark",
        "arena_reset",
    ];
    for sym in reserved_adapter_syms {
        let p = tmp.path().join(format!("bad_adapter_{}.ci", sym));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_adapter frozen:\n",
                    "    given immutable value adapter_entry = \"local::helper_mod::{}\"\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        derive from 1\n",
                    "        yielding immutable count y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        y < 0\n"
                ),
                sym
            ),
        )
        .unwrap();
        let comp = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !comp.status.success(),
            "expected adapter_entry `local::helper_mod::{}` to fail closed in dec-pure",
            sym
        );
        let comp_err = String::from_utf8_lossy(&comp.stderr);
        assert!(
            comp_err.contains("adapter_entry"),
            "expected adapter_entry diagnostic for `{}`, got: {}",
            sym,
            comp_err
        );
    }

    // `_` and `_cicode_*` fail closed as `given`, `yielding`, and `for each` bindings across backends,
    // while non-reserved `_hdr` and `_ok` remain valid!
    for bad_bind in ["_", "_cicode_parse_cli_arg", "_cicode_hdr"] {
        for (idx, body_src) in [
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_given frozen:\n",
                    "    given immutable count {} = 5\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        derive from {} + 1\n",
                    "        yielding immutable count y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        y < 0\n"
                ),
                bad_bind, bad_bind
            ),
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_yield frozen:\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        derive from 5\n",
                    "        yielding immutable count {}\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        {} < 0\n"
                ),
                bad_bind, bad_bind, bad_bind
            ),
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_loop_var frozen:\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count {} over bounded [1, 2] at most 4:\n",
                    "            derive from {} * 2\n",
                    "            yielding immutable count y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        y < 0\n"
                ),
                bad_bind, bad_bind
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let p = tmp.path().join(format!("bad_bind_{}_{}.ci", bad_bind, idx));
            fs::write(&p, body_src).unwrap();
            let comp = Command::new(cicode_bin())
                .args(["compile", "--target", "dec-pure"])
                .arg(&p)
                .output()
                .unwrap();
            assert!(
                !comp.status.success(),
                "expected binding `{}` (case {}) to fail closed in dec-pure",
                bad_bind,
                idx
            );
            let comp_err = String::from_utf8_lossy(&comp.stderr);
            assert!(
                !comp_err.contains("MissingFalsificationHook"),
                "unexpected MissingFalsificationHook for `{}` (case {}): {}",
                bad_bind,
                idx,
                comp_err
            );
        }
    }

    let ok_underscore_ci = tmp.path().join("ok_single_underscore.ci");
    fs::write(
        &ok_underscore_ci,
        concat!(
            "use lexicon core\n\n",
            "scope ok_underscore frozen:\n",
            "    given immutable count _hdr = 7\n",
            "    step guard:\n",
            "        verify _hdr == 7 strictly\n",
            "        otherwise hold with HOLD_W7_GUARD\n",
            "    step s1 after guard:\n",
            "        derive from _hdr + 5\n",
            "        yielding immutable count _ok\n",
            "    emit _ok\n",
            "    falsify when:\n",
            "        _ok != 12\n"
        ),
    )
    .unwrap();
    let ok_underscore_comp = Command::new(cicode_bin())
        .args(["compile", "--target", "dec-pure"])
        .arg(&ok_underscore_ci)
        .output()
        .unwrap();
    assert!(
        ok_underscore_comp.status.success(),
        "_hdr / _ok must remain valid: {}",
        String::from_utf8_lossy(&ok_underscore_comp.stderr)
    );

    // =========================================================================
    // 2. `[P1-2]` `Stmt::ForEach` parity & uninitialized-accumulator guard between `eval.rs` and `jit.rs`
    // =========================================================================
    for (bad_tag, seq_lit, loop_body) in [
        (
            "self_ref_empty",
            "[]",
            "            derive from x * 2 yielding immutable count s\n            then\n            derive from s + 1 yielding immutable count s\n",
        ),
        (
            "self_ref_nonempty",
            "[1, 2, 3]",
            "            derive from x * 2 yielding immutable count s\n            then\n            derive from s + 1 yielding immutable count s\n",
        ),
        (
            "post_verify_empty",
            "[]",
            "            derive from x * 2 yielding immutable count s\n            then\n            verify s >= 0 strictly otherwise hold with HOLD_NEG\n",
        ),
        (
            "post_verify_nonempty",
            "[1, 2, 3]",
            "            derive from x * 2 yielding immutable count s\n            then\n            verify s >= 0 strictly otherwise hold with HOLD_NEG\n",
        ),
        (
            "multi_stmt_uninit_empty",
            "[]",
            "            verify x >= 0 strictly otherwise hold with HOLD_NEG\n            derive from x * 2 yielding immutable count s\n",
        ),
        (
            "multi_stmt_uninit_nonempty",
            "[1, 2, 3]",
            "            verify x >= 0 strictly otherwise hold with HOLD_NEG\n            derive from x * 2 yielding immutable count s\n",
        ),
        (
            "scratch_uninit_nonempty",
            "[1, 2, 3]",
            "            derive from x * 2 yielding immutable count tmp\n            then\n            derive from tmp + 1 yielding immutable count s\n",
        ),
        (
            "when_uninit_empty",
            "[]",
            "            when x >= 0:\n                derive from x * 2 yielding immutable count s\n            otherwise:\n                derive from 0 yielding immutable count s\n",
        ),
    ] {
        let p = tmp.path().join(format!("fe_uninit_{}.ci", bad_tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_uninit frozen:\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count x over bounded {} at most 8:\n",
                    "{}",
                    "    emit s\n",
                    "    falsify when:\n",
                    "        1 == 0\n"
                ),
                seq_lit, loop_body
            ),
        )
        .unwrap();

        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !run_out.status.success(),
            "cicode run must fail closed on uninitialized accumulator case `{}` (stdout={})",
            bad_tag,
            String::from_utf8_lossy(&run_out.stdout)
        );
        assert!(
            !String::from_utf8_lossy(&run_out.stderr).contains("MissingFalsificationHook"),
            "unexpected MissingFalsificationHook on `{}`: {}",
            bad_tag,
            String::from_utf8_lossy(&run_out.stderr)
        );

        let comp_out = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !comp_out.status.success(),
            "cicode compile --target dec-pure must fail closed on uninitialized accumulator case `{}`",
            bad_tag
        );
        assert!(
            !String::from_utf8_lossy(&comp_out.stderr).contains("MissingFalsificationHook"),
            "unexpected MissingFalsificationHook on compile `{}`: {}",
            bad_tag,
            String::from_utf8_lossy(&comp_out.stderr)
        );
    }

    // Valid implicit additive fold with leading non-yielding `verify` guard on `[]` (`0`) and `[1, 2, 3]` (`12`),
    // PLUS pre-bound accumulator with iteration-local scratch `tmp` (`acc = 0` on `[]`, `acc = 12` on `[1, 2, 3]`,
    // `tmp` excluded from `step_outputs`, and reading `tmp` outside the loop fails closed!).
    let mut valid_parity_cases: Vec<(PathBuf, i128)> = Vec::new();
    for (tag, seq_lit, exp_val) in [("empty", "[]", 0_i128), ("nonempty", "[1, 2, 3]", 12_i128)] {
        let guarded_fold = tmp.path().join(format!("fe_guarded_fold_{}.ci", tag));
        fs::write(
            &guarded_fold,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_guarded_fold frozen:\n",
                    "    step s1:\n",
                    "        for each count x over bounded {} at most 8:\n",
                    "            verify x >= 0 strictly otherwise hold with HOLD_NEG\n",
                    "            then\n",
                    "            derive from x * 2 yielding immutable count s\n",
                    "    emit s\n",
                    "    falsify when:\n",
                    "        s < 0\n"
                ),
                seq_lit
            ),
        )
        .unwrap();
        let gf_run = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&guarded_fold)
            .output()
            .unwrap();
        assert!(
            gf_run.status.success(),
            "{}",
            String::from_utf8_lossy(&gf_run.stderr)
        );
        let gf_doc = parse_json(&String::from_utf8(gf_run.stdout).unwrap()).unwrap();
        assert_eq!(
            gf_doc
                .get("emits")
                .and_then(|e| e.get("s"))
                .and_then(JsonValue::as_int),
            Some(exp_val)
        );
        valid_parity_cases.push((guarded_fold, exp_val));

        let prebound_scratch = tmp.path().join(format!("fe_prebound_scratch_{}.ci", tag));
        fs::write(
            &prebound_scratch,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_prebound_scratch frozen:\n",
                    "    given count acc = 0\n",
                    "    step guard:\n",
                    "        verify acc == 0 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count x over bounded {} at most 8:\n",
                    "            derive from x * 2 yielding immutable count tmp\n",
                    "            then\n",
                    "            derive from acc + tmp yielding count acc\n",
                    "    emit acc\n",
                    "    falsify when:\n",
                    "        acc < 0\n"
                ),
                seq_lit
            ),
        )
        .unwrap();
        let ps_run = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&prebound_scratch)
            .output()
            .unwrap();
        assert!(
            ps_run.status.success(),
            "{}",
            String::from_utf8_lossy(&ps_run.stderr)
        );
        let ps_doc = parse_json(&String::from_utf8(ps_run.stdout).unwrap()).unwrap();
        assert_eq!(
            ps_doc
                .get("emits")
                .and_then(|e| e.get("acc"))
                .and_then(JsonValue::as_int),
            Some(exp_val)
        );
        for ev in ps_doc.get("events").and_then(JsonValue::as_array).unwrap() {
            assert!(
                ev.get("outputs").and_then(|o| o.get("tmp")).is_none(),
                "iteration-local scratch `tmp` must not leak into step_outputs"
            );
        }
        valid_parity_cases.push((prebound_scratch, exp_val));

        // Attempting to `emit tmp` after the loop MUST fail closed in both `run` and `compile`/`jit`!
        let leaked_tmp = tmp.path().join(format!("fe_leaked_tmp_{}.ci", tag));
        fs::write(
            &leaked_tmp,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_leaked_tmp frozen:\n",
                    "    given count acc = 0\n",
                    "    step guard:\n",
                    "        verify acc == 0 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count x over bounded {} at most 8:\n",
                    "            derive from x * 2 yielding immutable count tmp\n",
                    "            then\n",
                    "            derive from acc + tmp yielding count acc\n",
                    "    emit tmp\n",
                    "    falsify when:\n",
                    "        acc < 0\n"
                ),
                seq_lit
            ),
        )
        .unwrap();
        let lt_run = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&leaked_tmp)
            .output()
            .unwrap();
        assert!(
            !lt_run.status.success(),
            "cicode run must reject reading out-of-scope iteration-local `tmp` on {}",
            tag
        );
        assert!(
            !String::from_utf8_lossy(&lt_run.stderr).contains("MissingFalsificationHook"),
            "unexpected MissingFalsificationHook on `{}`: {}",
            tag,
            String::from_utf8_lossy(&lt_run.stderr)
        );
        let lt_comp = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(&leaked_tmp)
            .output()
            .unwrap();
        assert!(
            !lt_comp.status.success(),
            "cicode compile must reject reading out-of-scope iteration-local `tmp` on {}",
            tag
        );
        assert!(
            !String::from_utf8_lossy(&lt_comp.stderr).contains("MissingFalsificationHook"),
            "unexpected MissingFalsificationHook on compile `{}`: {}",
            tag,
            String::from_utf8_lossy(&lt_comp.stderr)
        );
    }

    // =========================================================================
    // 3. `[P2-1]` Arbitrary-precision `BigUint`/`BigInt`/`BigRational` in `cicode analyze` & `cicode compare`
    // =========================================================================
    let big_setup_json = r#"{
  "r05_q4": {
    "model": "four-bit cube with single-axis flips",
    "axes": [0, 1, 2, 3],
    "origin_vertex": 0,
    "initial_incoming_axis": null,
    "window_steps": [0, 66],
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
      "1H": ["proton", "electron"],
      "2H": ["proton", "neutron", "electron"],
      "3H": ["proton", "neutron", "neutron", "electron"]
    },
    "duration_by_carrier": {
      "proton": 100000000000000000000,
      "neutron": 100000000000000000001,
      "electron": 9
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
    "boundary": "post-formation oriented contacts at the prepared outer closure",
    "window": "end of formation through the first outer commit"
  }
}
"#;
    let big_setup_path = tmp.path().join("big_setup_0_66.json");
    let big_builtin_out = tmp.path().join("big_builtin_0_66_out.json");
    fs::write(&big_setup_path, big_setup_json).unwrap();
    let big_an = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&big_setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "-o"])
        .arg(&big_builtin_out)
        .output()
        .unwrap();
    assert!(
        big_an.status.success(),
        "builtin cicode analyze failed on [0, 66] + 10^20 durations: {}",
        String::from_utf8_lossy(&big_an.stderr)
    );
    let big_doc = parse_json(&fs::read_to_string(&big_builtin_out).unwrap()).unwrap();
    // 4^66 = 5444517870735015415413993718908291383296 (> i128::MAX = 170141183460469231731687303715884105727)
    let rev_case = big_doc
        .get("cases")
        .and_then(JsonValue::as_array)
        .and_then(|cs| cs.get(1))
        .unwrap();
    assert_eq!(
        rev_case
            .get("total_paths")
            .and_then(JsonValue::as_bigint)
            .map(|b| b.to_string()),
        Some("5444517870735015415413993718908291383296".to_string())
    );

    // Also test [0, 100] + carrier durations > i128::MAX (`10^40`)!
    let huge_setup_json = big_setup_json
        .replace("[0, 66]", "[0, 100]")
        .replace(
            "100000000000000000000",
            "10000000000000000000000000000000000000000",
        )
        .replace(
            "100000000000000000001",
            "10000000000000000000000000000000000000001",
        );
    let huge_setup_path = tmp.path().join("huge_setup_0_100.json");
    let huge_builtin_out = tmp.path().join("huge_builtin_0_100_out.json");
    fs::write(&huge_setup_path, &huge_setup_json).unwrap();
    let huge_an = Command::new(cicode_bin())
        .env_remove("AOD_MARKOV_BIN")
        .args(["analyze", "--setup"])
        .arg(&huge_setup_path)
        .args(["--contract", "aod.markov.full_state.v1", "-o"])
        .arg(&huge_builtin_out)
        .output()
        .unwrap();
    assert!(
        huge_an.status.success(),
        "builtin cicode analyze failed on [0, 100] + 10^40 durations: {}",
        String::from_utf8_lossy(&huge_an.stderr)
    );
    // Self-compare via `cicode compare` on `[0, 100]` (`4^100` denominator!) must pass without overflow!
    let huge_self_cmp = Command::new(cicode_bin())
        .args(["compare", "--setup"])
        .arg(&huge_setup_path)
        .arg("--left")
        .arg(&huge_builtin_out)
        .arg("--right")
        .arg(&huge_builtin_out)
        .output()
        .unwrap();
    assert!(
        huge_self_cmp.status.success(),
        "cicode compare failed on [0, 100]: {}",
        String::from_utf8_lossy(&huge_self_cmp.stderr)
    );

    if let Some(markov_bin) = find_markov_bin(tmp.path()) {
        for (tag, setup_p, builtin_p) in [
            ("big_0_66", &big_setup_path, &big_builtin_out),
            ("huge_0_100", &huge_setup_path, &huge_builtin_out),
        ] {
            let ref_out = tmp.path().join(format!("{}_markov_ref.json", tag));
            let ref_run = Command::new(&markov_bin)
                .args(["exact", "--contract", "aod.markov.full_state.v1", "--setup"])
                .arg(setup_p)
                .arg("--output")
                .arg(&ref_out)
                .output()
                .unwrap();
            assert!(
                ref_run.status.success(),
                "markov_ref exact failed on {}: {}",
                tag,
                String::from_utf8_lossy(&ref_run.stderr)
            );
            let b_doc = parse_json(&fs::read_to_string(builtin_p).unwrap()).unwrap();
            let r_doc = parse_json(&fs::read_to_string(&ref_out).unwrap()).unwrap();
            assert_eq!(
                b_doc, r_doc,
                "JSON parity mismatch vs markov_ref on {}",
                tag
            );

            let ref_cmp = Command::new(&markov_bin)
                .args(["compare", "--left"])
                .arg(builtin_p)
                .arg("--right")
                .arg(&ref_out)
                .arg("--require-full-states")
                .output()
                .unwrap();
            assert!(
                ref_cmp.status.success(),
                "markov_ref compare --require-full-states failed on {}: {}",
                tag,
                String::from_utf8_lossy(&ref_cmp.stderr)
            );

            let ci_cmp = Command::new(cicode_bin())
                .args(["compare", "--setup"])
                .arg(setup_p)
                .arg("--left")
                .arg(builtin_p)
                .arg("--right")
                .arg(&ref_out)
                .output()
                .unwrap();
            assert!(
                ci_cmp.status.success(),
                "cicode compare failed on {}: {}",
                tag,
                String::from_utf8_lossy(&ci_cmp.stderr)
            );
        }
    } else if require_live_jit() {
        panic!("CICODE_REQUIRE_DEC_JIT=1 requires markov_ref binary for live [P2-1] verification");
    }

    // =========================================================================
    // 4. Live `dec jit` tests for `[P1-1]` (zero `exit 65` leaks + local builtin-named vars)
    //    and `[P1-2]` (`ForEach` parity)!
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // Also verify 100% parity against `python3 -B -m markov` on `[0, 66]` + `[0, 100]` when `sympy` is installed
    // (mandatory zero-dep Rust `markov_ref` parity above always runs on every CI runner).
    let has_sympy = Command::new("python3")
        .args(["-B", "-c", "import sympy"])
        .output()
        .is_ok_and(|o| o.status.success());
    if has_sympy {
        for (tag, setup_p, builtin_p) in [
            ("big_0_66", &big_setup_path, &big_builtin_out),
            ("huge_0_100", &huge_setup_path, &huge_builtin_out),
        ] {
            let py_out = tmp.path().join(format!("{}_py_markov.json", tag));
            let py_run = Command::new("python3")
                .args([
                    "-B",
                    "-m",
                    "markov",
                    "exact",
                    "--contract",
                    "aod.markov.full_state.v1",
                    "--setup",
                ])
                .arg(setup_p)
                .arg("--output")
                .arg(&py_out)
                .current_dir(&aod_root)
                .output()
                .unwrap();
            assert!(
                py_run.status.success(),
                "python3 -B -m markov failed on {}: {}",
                tag,
                String::from_utf8_lossy(&py_run.stderr)
            );
            let b_doc = parse_json(&fs::read_to_string(builtin_p).unwrap()).unwrap();
            let py_doc = parse_json(&fs::read_to_string(&py_out).unwrap()).unwrap();
            assert_eq!(
                b_doc, py_doc,
                "JSON parity mismatch vs python3 -m markov on {}",
                tag
            );
        }
    }

    // Live `cicode jit` rejects `_`, `_cicode_*`, and reserved `adapter_entry` symbols with `exit 66` (NEVER `exit 65`)!
    for sym in [
        "_",
        "main",
        "num",
        "_cicode_parse_cli_arg",
        "write_stdout",
        "select",
        "len",
    ] {
        let p = tmp.path().join(format!("bad_adapter_{}.ci", sym));
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(66),
            "expected exit 66 (never 65) for bad adapter_entry `{}`, got {:?}: {}",
            sym,
            jit_out.status.code(),
            String::from_utf8_lossy(&jit_out.stderr)
        );
    }
    for bad_bind in ["_", "_cicode_parse_cli_arg", "_cicode_hdr"] {
        for idx in 0..3 {
            let p = tmp.path().join(format!("bad_bind_{}_{}.ci", bad_bind, idx));
            let jit_out = Command::new(cicode_bin())
                .args(["jit", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg(&p)
                .output()
                .unwrap();
            assert_eq!(
                jit_out.status.code(),
                Some(66),
                "expected exit 66 (never 65) for bad binding `{}` (case {}), got {:?}: {}",
                bad_bind,
                idx,
                jit_out.status.code(),
                String::from_utf8_lossy(&jit_out.stderr)
            );
        }
    }

    // Live `cicode jit` on local `let` variable names `select`, `len`, `write_stdout`, `num_to_text`,
    // `cli_args`, `concat`, `main`, `num`, `_hdr`, `_ok` (including inside `when` and `for each`)!
    let builtin_locals_ci = tmp.path().join("local_builtin_names.ci");
    fs::write(
        &builtin_locals_ci,
        concat!(
            "use lexicon core\n\n",
            "scope local_builtin_names frozen:\n",
            "    given immutable count select = 3\n",
            "    given immutable count len = 4\n",
            "    given immutable count write_stdout = 5\n",
            "    given immutable count main = 6\n",
            "    given count num = 0\n",
            "    step guard:\n",
            "        verify select < len strictly\n",
            "        otherwise hold with HOLD_W7_GUARD\n",
            "    step s1 after guard:\n",
            "        when select < len:\n",
            "            derive from write_stdout + main yielding immutable count num_to_text\n",
            "        otherwise:\n",
            "            derive from 0 yielding immutable count num_to_text\n",
            "        for each count cli_args over bounded [1, 2] at most 4:\n",
            "            derive from num + cli_args + select + num_to_text yielding count num\n",
            "    emit num\n",
            "    falsify when:\n",
            "        num != 31\n"
        ),
    )
    .unwrap();
    let bl_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&builtin_locals_ci)
        .output()
        .unwrap();
    assert!(
        bl_run.status.success(),
        "cicode run failed on local_builtin_names: {}",
        String::from_utf8_lossy(&bl_run.stderr)
    );
    let bl_doc = parse_json(&String::from_utf8(bl_run.stdout).unwrap()).unwrap();
    assert_eq!(
        bl_doc
            .get("emits")
            .and_then(|e| e.get("num"))
            .and_then(JsonValue::as_int),
        Some(31)
    );
    let bl_jit = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&builtin_locals_ci)
        .output()
        .unwrap();
    assert!(
        bl_jit.status.success(),
        "cicode jit failed on local_builtin_names (code {:?}): {}",
        bl_jit.status.code(),
        String::from_utf8_lossy(&bl_jit.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&bl_jit.stdout).trim(), "31");

    // Live `cicode jit` parity on `ok_underscore_ci` (`12`) and `valid_parity_cases`!
    let ok_u_jit = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&ok_underscore_ci)
        .output()
        .unwrap();
    assert!(ok_u_jit.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_u_jit.stdout).trim(), "12");

    for (p, exp_val) in &valid_parity_cases {
        let j_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert!(
            j_out.status.success(),
            "cicode jit failed on {}: {}",
            p.display(),
            String::from_utf8_lossy(&j_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&j_out.stdout).trim(),
            exp_val.to_string()
        );
    }

    // Live `cicode jit` returns `exit 66` on every uninitialized-accumulator / leaked-tmp `ForEach` case!
    for bad_tag in [
        "self_ref_empty",
        "self_ref_nonempty",
        "post_verify_empty",
        "post_verify_nonempty",
        "multi_stmt_uninit_empty",
        "multi_stmt_uninit_nonempty",
        "scratch_uninit_nonempty",
        "when_uninit_empty",
    ] {
        let p = tmp.path().join(format!("fe_uninit_{}.ci", bad_tag));
        let j_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            j_out.status.code(),
            Some(66),
            "expected exit 66 on uninitialized accumulator `{}`",
            bad_tag
        );
    }
    for tag in ["empty", "nonempty"] {
        let p = tmp.path().join(format!("fe_leaked_tmp_{}.ci", tag));
        let j_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            j_out.status.code(),
            Some(66),
            "expected exit 66 on out-of-scope iteration-local `tmp` `{}`",
            tag
        );
    }

    // 5. `[P0-1]` Byte-identical `dec-cadence` compilation against committed Manual I & II `cadence_import.dec`
    //    AND `[P1-1]` `exit 66` (never `65`) for `_`, `_cicode_*`, and reserved `adapter_entry` in `dec-cadence`,
    //    `dec-markov`, and `dec-timeline`!
    let m1_cad_ci = aod_root.join("manual/cicode/cadence/cadence_import.ci");
    let m1_cad_dec = aod_root.join("manual/cicode/cadence/cadence_import.dec");
    let m1_cad_compiled = Command::new(cicode_bin())
        .args(["compile", "--target", "dec-cadence"])
        .arg(&m1_cad_ci)
        .output()
        .unwrap();
    assert!(m1_cad_compiled.status.success());
    assert_eq!(
        m1_cad_compiled.stdout,
        fs::read(&m1_cad_dec).unwrap(),
        "[P0-1] Manual I dec-cadence output must match committed cadence_import.dec byte-for-byte"
    );
    if let Some(m2_root) = find_manual2_root() {
        let m2_cad_ci = m2_root.join("manual2/cicode/cadence/cadence_import.ci");
        let m2_cad_dec = m2_root.join("manual2/cicode/cadence/cadence_import.dec");
        let m2_cad_compiled = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-cadence"])
            .arg(&m2_cad_ci)
            .output()
            .unwrap();
        assert!(m2_cad_compiled.status.success());
        assert_eq!(
            m2_cad_compiled.stdout,
            fs::read(&m2_cad_dec).unwrap(),
            "[P0-1] Manual II dec-cadence output must match committed cadence_import.dec byte-for-byte"
        );
    }

    // Stage Manual I cadence tree in temp dir to test `dec-cadence` collisions cleanly without touching `aod_root`
    let staged_cad = tmp.path().join("staged_m1_cad");
    fs::create_dir_all(staged_cad.join("cicode/main")).unwrap();
    fs::create_dir_all(staged_cad.join("manual/cicode/cadence")).unwrap();
    for rel in [
        "cicode/main/relational_cadence.ci",
        "cicode/main/relational_cadence.declaration.json",
        "manual/cicode/cadence/cadence_import.ci",
        "manual/cicode/cadence/manual_one_cadence_adapter.dec",
    ] {
        fs::copy(aod_root.join(rel), staged_cad.join(rel)).unwrap();
    }
    let orig_m1_cad_src = fs::read_to_string(&m1_cad_ci).unwrap();
    for bad_id in ["_", "_cicode_parse_cli_arg"] {
        let cad_bad_yield = staged_cad
            .join("manual/cicode/cadence")
            .join(format!("cad_bad_yield_{}.ci", bad_id));
        let mutated = orig_m1_cad_src
            .replacen(
                "yielding immutable cadence_outcome cadence_result",
                &format!("yielding immutable cadence_outcome {}", bad_id),
                1,
            )
            .replacen("emit cadence_result", &format!("emit {}", bad_id), 1);
        assert_ne!(mutated, orig_m1_cad_src);
        fs::write(&cad_bad_yield, mutated).unwrap();
        let j_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&cad_bad_yield)
            .output()
            .unwrap();
        assert_eq!(
            j_out.status.code(),
            Some(66),
            "dec-cadence yield `{}` must fail closed with exit 66",
            bad_id
        );

        let tl_bad = tmp.path().join(format!("tl_bad_{}.ci", bad_id));
        fs::write(
            &tl_bad,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon bip_timeline\n\n",
                    "scope timeline_bad frozen:\n",
                    "    given immutable bip_reference reference_clock = \"clk_a\"\n",
                    "    given exact count event_id = 1\n",
                    "    given exact count initial_due = 0\n",
                    "    given exact count stride_bips = 5\n",
                    "    given immutable trace observations = [2, 12]\n",
                    "    step verify_recurrence:\n",
                    "        verify stride_bips >= 1 and initial_due >= 0 strictly\n",
                    "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
                    "    step run_schedule after verify_recurrence:\n",
                    "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                    "        yielding immutable bip_schedule {}\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        stride_bips < 1\n"
                ),
                bad_id, bad_id
            ),
        )
        .unwrap();
        let tl_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&tl_bad)
            .output()
            .unwrap();
        assert_eq!(
            tl_out.status.code(),
            Some(66),
            "dec-timeline yield `{}` must fail closed with exit 66",
            bad_id
        );

        let mk_bad = tmp.path().join(format!("mk_bad_{}.ci", bad_id));
        fs::write(
            &mk_bad,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon markov\n\n",
                    "scope markov_bad frozen:\n",
                    "    given immutable finite_model model\n",
                    "    given immutable window cuts = (0, 4]\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W7_GUARD\n",
                    "    step walk after guard:\n",
                    "        propagate model over cuts\n",
                    "        yielding immutable distribution {}\n",
                    "    emit {}\n",
                    "    falsify when:\n",
                    "        1 == 0\n"
                ),
                bad_id, bad_id
            ),
        )
        .unwrap();
        let mk_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&mk_bad)
            .output()
            .unwrap();
        assert_eq!(
            mk_out.status.code(),
            Some(66),
            "dec-markov yield `{}` must fail closed with exit 66: {}",
            bad_id,
            String::from_utf8_lossy(&mk_out.stderr)
        );
    }

    for bad_cad_sym in ["main", "write_stdout", "select", "_cicode_parse_cli_arg"] {
        let cad_bad_ad = staged_cad
            .join("manual/cicode/cadence")
            .join(format!("cad_bad_adapter_{}.ci", bad_cad_sym));
        let mutated = orig_m1_cad_src.replacen(
            "local::manual_one_cadence_adapter::run_manual_one_cadence",
            &format!("local::manual_one_cadence_adapter::{}", bad_cad_sym),
            1,
        );
        assert_ne!(mutated, orig_m1_cad_src);
        fs::write(&cad_bad_ad, mutated).unwrap();
        let j_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&cad_bad_ad)
            .output()
            .unwrap();
        assert_eq!(
            j_out.status.code(),
            Some(66),
            "dec-cadence adapter_entry `{}` must fail closed with exit 66",
            bad_cad_sym
        );
    }
}

#[test]
fn w8_pass6_dec_jit_reserved_divzero_derive_over_when_asym_and_foreach_nonseq() {
    let tmp = TempDirGuard::new("w8-pass6-remediation");
    fs::write(
        tmp.path().join("m.dec"),
        concat!(
            "dec __dec_jit_getpid() -> num:\n    1\n\n",
            "dec __dec_jit_custom(x: num) -> num:\n    x + 1\n\n",
            "dec ok_fn(x: num) -> num:\n    x + 7\n"
        ),
    )
    .unwrap();

    // =========================================================================
    // 1. `[P0-1]` `__dec_jit_*` reservation across `cicode-backends` (`exit 66` at `admit`)
    // =========================================================================
    let mut p0_1_cases: Vec<(String, PathBuf)> = Vec::new();
    for bad_sym in ["__dec_jit_getpid", "__dec_jit_custom"] {
        let p = tmp.path().join(format!("p0_1_adapter_{}.ci", bad_sym));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_dec_jit_adapter frozen:\n",
                    "    given immutable value adapter_entry = \"local::m::{}\"\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W8_GUARD\n",
                    "    step s1 after guard:\n",
                    "        derive from 1\n",
                    "        yielding immutable count y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        y < 0\n"
                ),
                bad_sym
            ),
        )
        .unwrap();
        p0_1_cases.push((format!("adapter:{}", bad_sym), p));
    }

    for (tag, src) in [
        (
            "given_var",
            concat!(
                "use lexicon core\n\n",
                "scope ok_scope frozen:\n",
                "    given immutable count __dec_jit_x = 5\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        derive from __dec_jit_x + 1\n",
                "        yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
        ),
        (
            "yield_var",
            concat!(
                "use lexicon core\n\n",
                "scope ok_scope frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        derive from 5\n",
                "        yielding immutable count __dec_jit_y\n",
                "    emit __dec_jit_y\n",
                "    falsify when:\n",
                "        __dec_jit_y < 0\n"
            ),
        ),
        (
            "loop_var",
            concat!(
                "use lexicon core\n\n",
                "scope ok_scope frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        for each count __dec_jit_i over bounded [1, 2] at most 4:\n",
                "            derive from __dec_jit_i\n",
                "            yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
        ),
        (
            "scope_name",
            concat!(
                "use lexicon core\n\n",
                "scope __dec_jit_scope frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        derive from 5\n",
                "        yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
        ),
        (
            "call_ident",
            concat!(
                "use lexicon core\n\n",
                "scope ok_scope frozen:\n",
                "    given immutable value adapter_entry = \"local::m::ok_fn\"\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        derive from __dec_jit_getpid()\n",
                "        yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
        ),
    ] {
        let p = tmp.path().join(format!("p0_1_ident_{}.ci", tag));
        fs::write(&p, src).unwrap();
        p0_1_cases.push((format!("ident:{}", tag), p));
    }

    for (label, p) in &p0_1_cases {
        let comp = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(p)
            .output()
            .unwrap();
        assert!(
            !comp.status.success(),
            "[P0-1] expected `{}` to fail closed in dec-pure compile",
            label
        );
    }

    // =========================================================================
    // 2. `[P0-2]` Never swallow `1 / 0`, invalid windows, `q4(99)`, or concrete type traps in `eval.rs`
    // =========================================================================
    let mut p0_2_pure_trap_cases: Vec<(String, PathBuf)> = Vec::new();
    for (tag, src) in [
        (
            "verify_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_verify frozen:\n",
                "    step s1:\n",
                "        verify (1 / 0) == 1 strictly\n",
                "        otherwise hold with HOLD_DZ\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
        ),
        (
            "falsify_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_falsify frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        (1 / 0) == 1\n"
            ),
        ),
        (
            "emit_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_emit frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    emit 1 / 0\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
        ),
        (
            "when_cond_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_when frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        when (1 / 0) == 1:\n",
                "            derive from 10 yielding immutable count y\n",
                "        otherwise:\n",
                "            derive from 20 yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
        ),
    ] {
        let p = tmp.path().join(format!("p0_2_{}.ci", tag));
        fs::write(&p, src).unwrap();
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P0-2] cicode run must fail closed (exit 2, never COMPLETED or HOLD_DZ) on `{}`: stdout={} stderr={}",
            tag,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_out.stderr).contains("division by zero"),
            "[P0-2] expected division-by-zero diagnostic on `{}`, got: {}",
            tag,
            String::from_utf8_lossy(&run_out.stderr)
        );
        p0_2_pure_trap_cases.push((tag.to_string(), p));
    }

    // Engine-only & symbolic-mixed trap cases (`remove`, `derive over (1 / 0)`, `sym_rec`, `q4(99)`, `(5, 2]`, `"abc" > 0`)
    for (tag, src, expected_substr) in [
        (
            "derive_over_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_derive_over frozen:\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        derive over (1 / 0) from 100\n",
                "        yielding immutable count y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        y < 0\n"
            ),
            "division by zero",
        ),
        (
            "remove_from_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_remove:\n",
                "    given immutable state x\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        remove x from (1 / 0) structurally\n",
                "        yielding counterfactual state y\n",
                "    emit y\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "division by zero",
        ),
        (
            "symbolic_and_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_sym_and:\n",
                "    given immutable state sym_rec\n",
                "    step s1:\n",
                "        verify (sym_rec == sym_rec) and ((1 / 0) == 1) strictly\n",
                "        otherwise hold with HOLD_DZ\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "division by zero",
        ),
        (
            "symbolic_cmp_and_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_sym_cmp_and:\n",
                "    given immutable state sym_rec\n",
                "    step s1:\n",
                "        verify (sym_rec > 0) and ((1 / 0) == 1) strictly\n",
                "        otherwise hold with HOLD_DZ\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "division by zero",
        ),
        (
            "symbolic_lhs_divzero",
            concat!(
                "use lexicon core\n\n",
                "scope dz_sym_lhs:\n",
                "    given immutable state sym_rec\n",
                "    step s1:\n",
                "        verify (sym_rec / 0) == 1 strictly\n",
                "        otherwise hold with HOLD_DZ\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "division by zero",
        ),
        (
            "invalid_window_verify",
            concat!(
                "use lexicon core\n\n",
                "scope bad_win frozen:\n",
                "    step s1:\n",
                "        verify (5, 2] == (5, 2] strictly\n",
                "        otherwise hold with HOLD_WIN\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "invalid window",
        ),
        (
            "q4_out_of_range",
            concat!(
                "use lexicon core\n\n",
                "scope bad_q4 frozen:\n",
                "    step s1:\n",
                "        verify q4(99) == q4(0) strictly\n",
                "        otherwise hold with HOLD_Q4\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "out of range",
        ),
        (
            "concrete_str_cmp",
            concat!(
                "use lexicon core\n\n",
                "scope bad_cmp frozen:\n",
                "    step s1:\n",
                "        verify \"abc\" > 0 strictly\n",
                "        otherwise hold with HOLD_CMP\n",
                "    emit 1\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
            "comparison requires exact numeric",
        ),
    ] {
        let p = tmp.path().join(format!("p0_2_extra_{}.ci", tag));
        fs::write(&p, src).unwrap();
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P0-2] expected exit 2 on `{}`: stdout={} stderr={}",
            tag,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_out.stderr).contains(expected_substr),
            "[P0-2] expected `{}` in stderr for `{}`, got: {}",
            expected_substr,
            tag,
            String::from_utf8_lossy(&run_out.stderr)
        );
    }

    // =========================================================================
    // 3. `[P0-3]` Fail-closed on `derive` / `compute` with secondary prepositions (`over` / `with` / `by` / `under`) or distinct `direct_object != from`
    // =========================================================================
    let mut p0_3_bad_cases: Vec<(String, PathBuf)> = Vec::new();
    for (tag, clause_line) in [
        ("derive_over_before_from", "derive over 5 from 100"),
        ("derive_from_before_over", "derive from 100 over 5"),
        ("compute_with_before_from", "compute with 5 from 100"),
        ("derive_under_before_from", "derive under 5 from 100"),
        ("compute_by_before_from", "compute by 5 from 100"),
        ("compute_mismatched_dobj", "compute 5 from 100"),
    ] {
        let p = tmp.path().join(format!("p0_3_{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope bad_derive_mod frozen:\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W8_GUARD\n",
                    "    step s1 after guard:\n",
                    "        {}\n",
                    "        yielding immutable count y\n",
                    "    emit y\n",
                    "    falsify when:\n",
                    "        y < 0\n"
                ),
                clause_line
            ),
        )
        .unwrap();

        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P0-3] cicode run must fail closed on `{}` (stdout={}, stderr={})",
            tag,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );

        let comp_out = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !comp_out.status.success(),
            "[P0-3] dec-pure compile must fail closed on `{}`",
            tag
        );
        p0_3_bad_cases.push((tag.to_string(), p));
    }

    // Valid matching `compute x * 2 from x * 2` continues to succeed with identical output `14`!
    let p0_3_ok = tmp.path().join("p0_3_matching_dobj_ok.ci");
    fs::write(
        &p0_3_ok,
        concat!(
            "use lexicon core\n\n",
            "scope ok_matching_dobj frozen:\n",
            "    given immutable count x = 7\n",
            "    step guard:\n",
            "        verify x > 0 strictly\n",
            "        otherwise hold with HOLD_W8_GUARD\n",
            "    step s1 after guard:\n",
            "        compute x * 2 from x * 2\n",
            "        yielding immutable count y\n",
            "    emit y\n",
            "    falsify when:\n",
            "        y != 14\n"
        ),
    )
    .unwrap();
    let ok_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&p0_3_ok)
        .output()
        .unwrap();
    assert!(ok_run.status.success());
    let ok_doc = parse_json(&String::from_utf8(ok_run.stdout).unwrap()).unwrap();
    assert_eq!(
        ok_doc
            .get("emits")
            .and_then(|e| e.get("y"))
            .and_then(JsonValue::as_int),
        Some(14)
    );

    // =========================================================================
    // 4. `[P1-1]` Reject asymmetric un-pre-bound `Stmt::When` yields & eliminate unbound scope-variable string leaks
    // =========================================================================
    let mut p1_1_cases: Vec<(String, PathBuf)> = Vec::new();
    for (tag, src) in [
        (
            "asym_when_taken",
            concat!(
                "use lexicon core\n\n",
                "scope asym_taken frozen:\n",
                "    given immutable count x = 5\n",
                "    step s1:\n",
                "        when x > 0:\n",
                "            derive from 10 yielding immutable count y\n",
                "        otherwise:\n",
                "            verify x <= 0 strictly\n",
                "            otherwise hold with HOLD_W8_GUARD\n",
                "    emit y\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
        ),
        (
            "asym_when_untaken",
            concat!(
                "use lexicon core\n\n",
                "scope asym_untaken frozen:\n",
                "    given immutable count x = -1\n",
                "    step s1:\n",
                "        when x > 0:\n",
                "            derive from 10 yielding immutable count y\n",
                "        otherwise:\n",
                "            verify x <= 0 strictly\n",
                "            otherwise hold with HOLD_W8_GUARD\n",
                "    emit y\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
        ),
        (
            "asym_when_disjoint_vars",
            concat!(
                "use lexicon core\n\n",
                "scope asym_disjoint frozen:\n",
                "    given immutable count x = 5\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        when x > 0:\n",
                "            derive from 10 yielding immutable count y\n",
                "        otherwise:\n",
                "            derive from 20 yielding immutable count z\n",
                "    emit y\n",
                "    falsify when:\n",
                "        1 == 0\n"
            ),
        ),
        (
            "asym_when_inside_empty_foreach",
            concat!(
                "use lexicon core\n\n",
                "scope asym_in_fe frozen:\n",
                "    given count acc = 0\n",
                "    step guard:\n",
                "        verify acc == 0 strictly\n",
                "        otherwise hold with HOLD_W8_GUARD\n",
                "    step s1 after guard:\n",
                "        for each count k over bounded [] at most 4:\n",
                "            when k > 0:\n",
                "                derive from 10 yielding immutable count only_pos\n",
                "            otherwise:\n",
                "                verify k <= 0 strictly\n",
                "                otherwise hold with HOLD_W8_K\n",
                "            derive from acc + k yielding count acc\n",
                "    emit acc\n",
                "    falsify when:\n",
                "        acc < 0\n"
            ),
        ),
    ] {
        let p = tmp.path().join(format!("p1_1_{}.ci", tag));
        fs::write(&p, src).unwrap();
        let chk_out = Command::new(cicode_bin())
            .args(["check", "--strict"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            chk_out.status.success(),
            "[P1-1] fixture `{}` must converge to 0xFF first: {}",
            tag,
            String::from_utf8_lossy(&chk_out.stdout)
        );
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P1-1] cicode run must fail closed on `{}` (stdout={}, stderr={})",
            tag,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_out.stderr)
                .contains("not bound across all non-holding 'when' branches"),
            "[P1-1] expected branch completeness diagnostic on `{}`, got: {}",
            tag,
            String::from_utf8_lossy(&run_out.stderr)
        );

        let comp_out = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-pure"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !comp_out.status.success(),
            "[P1-1] dec-pure compile must fail closed on `{}`",
            tag
        );
        p1_1_cases.push((tag.to_string(), p));
    }

    // Defense-in-depth: variable yielded ONLY inside a holding branch cannot leak as string `"y"` in a later step!
    let p1_1_leak_ci = tmp.path().join("p1_1_hold_branch_unbound_leak.ci");
    fs::write(
        &p1_1_leak_ci,
        concat!(
            "use lexicon core\n\n",
            "scope hold_branch_leak frozen:\n",
            "    given immutable count x = -1\n",
            "    step s1:\n",
            "        when x > 0:\n",
            "            derive from 10 yielding immutable count y\n",
            "            hold with HOLD_POS\n",
            "        otherwise:\n",
            "            verify x <= 0 strictly\n",
            "            otherwise hold with HOLD_NEG\n",
            "    emit y\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let leak_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&p1_1_leak_ci)
        .output()
        .unwrap();
    assert_eq!(
        leak_run.status.code(),
        Some(2),
        "[P1-1] unbound scope variable `y` must never leak as string \"y\": stdout={} stderr={}",
        String::from_utf8_lossy(&leak_run.stdout),
        String::from_utf8_lossy(&leak_run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&leak_run.stderr).contains("unbound scope variable 'y'"),
        "expected unbound scope variable diagnostic, got: {}",
        String::from_utf8_lossy(&leak_run.stderr)
    );
    p1_1_cases.push(("hold_branch_unbound_leak".to_string(), p1_1_leak_ci));

    // =========================================================================
    // 5. `[P1-2]` Reject non-sequence `Stmt::ForEach` iterables & run loop-body validation unconditionally
    // =========================================================================
    let mut p1_2_nonseq_cases: Vec<(String, PathBuf)> = Vec::new();
    for (tag, given_decl, iter_expr) in [
        ("window_iter", "    given exact window w = (0, 10]\n", "w"),
        ("int_iter", "    given immutable count n = 42\n", "n"),
        ("ratio_iter", "", "(1 / 2)"),
        ("bool_iter", "    given immutable value b = true\n", "b"),
        ("str_iter", "    given immutable value s = \"abc\"\n", "s"),
        ("q4_iter", "", "q4(0)"),
    ] {
        let p = tmp.path().join(format!("p1_2_{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_nonseq frozen:\n",
                    "{}",
                    "    given count acc = 0\n",
                    "    step guard:\n",
                    "        verify acc == 0 strictly\n",
                    "        otherwise hold with HOLD_W8_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count item over bounded {} at most 16:\n",
                    "            derive from acc + 1 yielding count acc\n",
                    "    emit acc\n",
                    "    falsify when:\n",
                    "        acc < 0\n"
                ),
                given_decl, iter_expr
            ),
        )
        .unwrap();

        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P1-2] cicode run must fail closed on non-sequence `for each` `{}`: stdout={} stderr={}",
            tag,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_out.stderr)
                .contains("'for each' iterable must be a finite sequence"),
            "[P1-2] expected finite-sequence diagnostic on `{}`, got: {}",
            tag,
            String::from_utf8_lossy(&run_out.stderr)
        );
        p1_2_nonseq_cases.push((tag.to_string(), p));
    }

    // Unconditional loop-body validation even when `iter` is an open symbolic `given`!
    for (tag, loop_body, expected_err) in [
        (
            "var_collision",
            "            derive from item * 2 yielding immutable count item\n",
            "collides with yielded accumulator",
        ),
        (
            "uninit_self_ref",
            "            derive from item * 2 yielding immutable count s\n            then\n            derive from s + 1 yielding immutable count s\n",
            "must be initialized before",
        ),
        (
            "asym_when_in_sym_loop",
            "            when item > 0:\n                derive from 10 yielding immutable count only_pos\n            otherwise:\n                verify item <= 0 strictly\n                otherwise hold with HOLD_W8_K\n",
            "not bound across all non-holding 'when' branches",
        ),
    ] {
        let p = tmp.path().join(format!("p1_2_sym_bad_{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope fe_sym_bad_body:\n",
                    "    given immutable value sym_seq\n",
                    "    step guard:\n",
                    "        verify 1 == 1 strictly\n",
                    "        otherwise hold with HOLD_W8_GUARD\n",
                    "    step s1 after guard:\n",
                    "        for each count item over bounded sym_seq at most 16:\n",
                    "{}",
                    "    emit 0\n",
                    "    falsify when:\n",
                    "        1 == 0\n"
                ),
                loop_body
            ),
        )
        .unwrap();
        let sym_chk = Command::new(cicode_bin())
            .args(["check", "--strict"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            sym_chk.status.success(),
            "symbolic fixture `{}` must pass check --strict: {}",
            tag,
            String::from_utf8_lossy(&sym_chk.stdout)
        );
        let sym_bad_run = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            sym_bad_run.status.code(),
            Some(2),
            "[P1-2] loop-body validation `{}` must run unconditionally even on symbolic dry-run iterables: stderr={}",
            tag,
            String::from_utf8_lossy(&sym_bad_run.stderr)
        );
        assert!(
            String::from_utf8_lossy(&sym_bad_run.stderr).contains(expected_err),
            "expected `{}` on `{}`, got: {}",
            expected_err,
            tag,
            String::from_utf8_lossy(&sym_bad_run.stderr)
        );
    }

    // =========================================================================
    // 6. Live `cicode jit` + `cicode run --backend dec-aot` parity across all Wave 8 cases!
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // Valid matching `compute x * 2 from x * 2` succeeds (`14`) in both `cicode jit` and `dec-aot`
    for args in [
        vec!["jit", "--dec-bin"],
        vec!["run", "--backend", "dec-aot", "--dec-bin"],
    ] {
        let out = Command::new(cicode_bin())
            .args(&args)
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(&p0_3_ok)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "expected valid p0_3_ok to succeed under {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "14");
    }

    // All `P0-1`, `P0-3`, `P1-1`, and `P1-2` invalid units fail closed at `admit`
    // (`exit 66` `[admit / unsupported_feature]` in `cicode jit`, `exit 2` in `cicode run --backend dec-aot`)!
    for (label, p) in p0_1_cases
        .iter()
        .chain(p0_3_bad_cases.iter())
        .chain(p1_1_cases.iter())
        .chain(p1_2_nonseq_cases.iter())
    {
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(66),
            "expected exit 66 (admit/unsupported_feature, never 65 or 0) in `cicode jit` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&jit_out.stderr).contains("[admit / unsupported_feature]"),
            "expected `[admit / unsupported_feature]` in `cicode jit` stderr for `{}`, got: {}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );

        let aot_out = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            aot_out.status.code(),
            Some(2),
            "expected exit 2 fail-closed admit error in `cicode run --backend dec-aot` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&aot_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&aot_out.stderr).contains("error:"),
            "expected `error:` diagnostic in `dec-aot` stderr for `{}`, got: {}",
            label,
            String::from_utf8_lossy(&aot_out.stderr)
        );
    }

    // Also verify `__dec_jit_*` fails closed with `exit 66` in `dec-cadence`, `dec-timeline`, and `dec-markov`!
    let staged_cad = tmp.path().join("staged_w8_cad");
    fs::create_dir_all(staged_cad.join("cicode/main")).unwrap();
    fs::create_dir_all(staged_cad.join("manual/cicode/cadence")).unwrap();
    for rel in [
        "cicode/main/relational_cadence.ci",
        "cicode/main/relational_cadence.declaration.json",
        "manual/cicode/cadence/cadence_import.ci",
        "manual/cicode/cadence/manual_one_cadence_adapter.dec",
    ] {
        fs::copy(aod_root.join(rel), staged_cad.join(rel)).unwrap();
    }
    let orig_m1_cad_src =
        fs::read_to_string(aod_root.join("manual/cicode/cadence/cadence_import.ci")).unwrap();
    let cad_dec_jit_adapter = staged_cad
        .join("manual/cicode/cadence")
        .join("cad_dec_jit_adapter.ci");
    fs::write(
        &cad_dec_jit_adapter,
        orig_m1_cad_src.replacen(
            "local::manual_one_cadence_adapter::run_manual_one_cadence",
            "local::manual_one_cadence_adapter::__dec_jit_getpid",
            1,
        ),
    )
    .unwrap();
    let cad_dj_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&cad_dec_jit_adapter)
        .output()
        .unwrap();
    assert_eq!(cad_dj_out.status.code(), Some(66));

    let tl_dec_jit = tmp.path().join("tl_dec_jit.ci");
    fs::write(
        &tl_dec_jit,
        concat!(
            "use lexicon core\nuse lexicon bip_timeline\n\n",
            "scope timeline_dj frozen:\n",
            "    given immutable bip_reference reference_clock = \"clk_a\"\n",
            "    given exact count event_id = 1\n",
            "    given exact count initial_due = 0\n",
            "    given exact count stride_bips = 5\n",
            "    given immutable trace observations = [2, 12]\n",
            "    step verify_recurrence:\n",
            "        verify stride_bips >= 1 and initial_due >= 0 strictly\n",
            "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
            "    step run_schedule after verify_recurrence:\n",
            "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
            "        yielding immutable bip_schedule __dec_jit_sched\n",
            "    emit __dec_jit_sched\n",
            "    falsify when:\n",
            "        stride_bips < 1\n"
        ),
    )
    .unwrap();
    let tl_dj_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&tl_dec_jit)
        .output()
        .unwrap();
    assert_eq!(tl_dj_out.status.code(), Some(66));

    let mk_dec_jit = tmp.path().join("mk_dec_jit.ci");
    fs::write(
        &mk_dec_jit,
        concat!(
            "use lexicon core\nuse lexicon markov\n\n",
            "scope markov_dj frozen:\n",
            "    given immutable finite_model model\n",
            "    given immutable window cuts = (0, 4]\n",
            "    step guard:\n",
            "        verify 1 == 1 strictly\n",
            "        otherwise hold with HOLD_W8_GUARD\n",
            "    step walk after guard:\n",
            "        propagate model over cuts\n",
            "        yielding immutable distribution __dec_jit_dist\n",
            "    emit __dec_jit_dist\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let mk_dj_out = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&mk_dec_jit)
        .output()
        .unwrap();
    assert_eq!(mk_dj_out.status.code(), Some(66));

    // All `P0-2` pure division-by-zero traps fail closed (`exit 74` in `cicode jit`, non-zero trap in `dec-aot`)!
    for (label, p) in &p0_2_pure_trap_cases {
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(74),
            "[P0-2] expected exit 74 runtime division-by-zero trap in `cicode jit` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );

        let aot_out = Command::new(cicode_bin())
            .args(["run", "--backend", "dec-aot", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert!(
            !aot_out.status.success(),
            "[P0-2] expected non-zero runtime trap in `dec-aot` for `{}`, got 0: stdout={}",
            label,
            String::from_utf8_lossy(&aot_out.stdout)
        );
    }
}

#[test]
fn w9_pass7_bool_type_ontology_vars_checked_windows_and_shortcircuit() {
    let tmp = TempDirGuard::new("w9-pass7-closure");
    let registry = LexiconRegistry::with_builtins().unwrap();

    // =========================================================================
    // 1. `[P0-L1.2]` Strict Boolean vs Numeric Type Separation (`c1a`..`c1d`)
    // =========================================================================
    let c1a_verify_int_zero = tmp.path().join("c1a_verify_int_zero.ci");
    fs::write(
        &c1a_verify_int_zero,
        concat!(
            "use lexicon core\n\n",
            "scope c1a_verify_int_zero:\n",
            "    given immutable count flag = 0\n",
            "    step s1:\n",
            "        verify flag strictly\n",
            "        otherwise hold with HOLD_W9_C1A\n",
            "    emit 10\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    let c1b_when_int_one = tmp.path().join("c1b_when_int_one.ci");
    fs::write(
        &c1b_when_int_one,
        concat!(
            "use lexicon core\n\n",
            "scope c1b_when_int_one:\n",
            "    given immutable count flag = 1\n",
            "    step guard:\n",
            "        verify 1 == 1 strictly\n",
            "        otherwise hold with HOLD_W9_GUARD\n",
            "    step s1 after guard:\n",
            "        when flag:\n",
            "            derive from 11 yielding immutable count out\n",
            "        otherwise:\n",
            "            derive from 22 yielding immutable count out\n",
            "    emit out\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    let c1c_falsify_int_one = tmp.path().join("c1c_falsify_int_one.ci");
    fs::write(
        &c1c_falsify_int_one,
        concat!(
            "use lexicon core\n\n",
            "scope c1c_falsify_int_one:\n",
            "    given immutable count flag = 1\n",
            "    step guard:\n",
            "        verify 1 == 1 strictly\n",
            "        otherwise hold with HOLD_W9_GUARD\n",
            "    emit 10\n",
            "    falsify when:\n",
            "        flag\n"
        ),
    )
    .unwrap();

    let mut c1_nonbool_run_and_admit_cases: Vec<(String, PathBuf, &str)> = vec![
        (
            "c1a_verify_int_zero".to_string(),
            c1a_verify_int_zero,
            "verify/require predicate must evaluate to boolean",
        ),
        (
            "c1b_when_int_one".to_string(),
            c1b_when_int_one,
            "when condition must evaluate to boolean",
        ),
        (
            "c1c_falsify_int_one".to_string(),
            c1c_falsify_int_one,
            "falsify when condition must evaluate to boolean",
        ),
    ];

    for (tag, expr_src, exp_msg) in [
        ("c1d_not_zero", "not 0", "requires boolean operand"),
        (
            "c1d_int_and_bool",
            "1 and true",
            "logical operator requires boolean lhs",
        ),
        (
            "c1d_bool_or_int",
            "false or 0",
            "logical operator requires boolean rhs",
        ),
    ] {
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope {}:\n",
                    "    step s1:\n",
                    "        verify ({}) strictly\n",
                    "        otherwise hold with HOLD_W9_C1D\n",
                    "    emit 1\n",
                    "    falsify when:\n",
                    "        1 == 0\n"
                ),
                tag, expr_src
            ),
        )
        .unwrap();
        c1_nonbool_run_and_admit_cases.push((tag.to_string(), p, exp_msg));
    }

    for (label, p, exp_msg) in &c1_nonbool_run_and_admit_cases {
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P0-L1.2] `cicode run` must fail closed (`exit 2`) on `{}`: stdout={} stderr={}",
            label,
            String::from_utf8_lossy(&run_out.stdout),
            String::from_utf8_lossy(&run_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_out.stderr).contains(exp_msg),
            "[P0-L1.2] expected `{}` in `cicode run` stderr for `{}`, got: {}",
            exp_msg,
            label,
            String::from_utf8_lossy(&run_out.stderr)
        );
    }

    // Cross-type Bool vs Num equality (`true == 1`, `[true] == [1]`): rejected at admit in `jit` / `dec-aot`!
    let mut c1_admit_only_cases: Vec<(String, PathBuf)> = Vec::new();
    for (tag, expr_src) in [
        ("c1d_bool_eq_int", "true == 1"),
        ("c1d_seq_bool_eq_seq_int", "[true] == [1]"),
    ] {
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\n\n",
                    "scope {}:\n",
                    "    step s1:\n",
                    "        verify ({}) strictly\n",
                    "        otherwise hold with HOLD_W9_EQ\n",
                    "    emit 1\n",
                    "    falsify when:\n",
                    "        1 == 0\n"
                ),
                tag, expr_src
            ),
        )
        .unwrap();
        c1_admit_only_cases.push((tag.to_string(), p));
    }

    // Domain backend compile checks (`dec-timeline` & `dec-markov`) reject non-boolean predicates & falsifiers
    for (tag, verify_cond, falsify_cond) in [
        ("tl_verify_zero", "0", "stride_bips < 1"),
        ("tl_falsify_one", "stride_bips >= 1", "1"),
        ("tl_not_one", "not 1", "stride_bips < 1"),
    ] {
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon bip_timeline\n\n",
                    "scope {} frozen:\n",
                    "    given immutable bip_reference reference_clock = \"clk_a\"\n",
                    "    given exact count event_id = 1\n",
                    "    given exact count initial_due = 0\n",
                    "    given exact count stride_bips = 5\n",
                    "    given immutable trace observations = [2, 12]\n",
                    "    step verify_recurrence:\n",
                    "        verify {} strictly\n",
                    "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
                    "    step run_schedule after verify_recurrence:\n",
                    "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
                    "        yielding immutable bip_schedule sched_out\n",
                    "    emit sched_out\n",
                    "    falsify when:\n",
                    "        {}\n"
                ),
                tag, verify_cond, falsify_cond
            ),
        )
        .unwrap();
        let cmp_out = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-timeline"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !cmp_out.status.success(),
            "[P0-L1.2] `dec-timeline` must reject non-boolean condition in `{}`",
            tag
        );
        c1_admit_only_cases.push((tag.to_string(), p));
    }

    for (tag, verify_cond, falsify_cond) in [
        ("mk_verify_zero", "0", "1 == 0"),
        ("mk_falsify_one", "1 == 1", "1"),
    ] {
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(
            &p,
            format!(
                concat!(
                    "use lexicon core\nuse lexicon markov\n\n",
                    "scope {} frozen:\n",
                    "    given immutable finite_model model\n",
                    "    given immutable window cuts = (0, 4]\n",
                    "    step guard:\n",
                    "        verify {} strictly\n",
                    "        otherwise hold with HOLD_W9_MK\n",
                    "    step walk after guard:\n",
                    "        propagate model over cuts\n",
                    "        yielding immutable distribution dist_out\n",
                    "    emit dist_out\n",
                    "    falsify when:\n",
                    "        {}\n"
                ),
                tag, verify_cond, falsify_cond
            ),
        )
        .unwrap();
        let cmp_out = Command::new(cicode_bin())
            .args(["compile", "--target", "dec-markov"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !cmp_out.status.success(),
            "[P0-L1.2] `dec-markov` must reject non-boolean condition in `{}`",
            tag
        );
        c1_admit_only_cases.push((tag.to_string(), p));
    }

    // =========================================================================
    // 2. `[P0-L1.3]` Variable-Level Ontological Distinctness (`c1e` & `c1f`)
    // =========================================================================
    let mut onto_bad_files: Vec<(String, PathBuf)> = Vec::new();
    for (tag, givens_and_step) in [
        (
            "c1e_vertex0000_eq_zero",
            concat!(
                "    given immutable value v = 0000\n",
                "    given immutable count z = 0\n",
                "    step s1:\n",
                "        verify (v == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1E\n"
            ),
        ),
        (
            "c1e_propagated_vertex_eq_zero",
            concat!(
                "    given immutable value v = 0000\n",
                "    given immutable count z = 0\n",
                "    step s0:\n",
                "        derive from v yielding immutable value v2\n",
                "    step s1 after s0:\n",
                "        verify (v2 == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1E_PROP\n"
            ),
        ),
        (
            "c1f_dwell0d_eq_zero",
            concat!(
                "    given immutable value d = 0_D\n",
                "    given immutable count z = 0\n",
                "    step s1:\n",
                "        verify (d == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1F\n"
            ),
        ),
        (
            "c1f_hinge0h_eq_zero",
            concat!(
                "    given immutable value h = 0_H\n",
                "    given immutable count z = 0\n",
                "    step s1:\n",
                "        verify (h == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1F_H\n"
            ),
        ),
        (
            "c1f_anchor008_eq_zero",
            concat!(
                "    given immutable value a = 00_8\n",
                "    given immutable count z = 0\n",
                "    step s1:\n",
                "        verify (a == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1F_A\n"
            ),
        ),
        (
            "c1f_scopeb0_eq_zero",
            concat!(
                "    given immutable value b = B_0\n",
                "    given immutable count z = 0\n",
                "    step s1:\n",
                "        verify (b == z) strictly\n",
                "        otherwise hold with HOLD_W9_C1F_B\n"
            ),
        ),
        (
            "c1f_vertex_eq_dwell",
            concat!(
                "    given immutable value v = 0000\n",
                "    given immutable value d = 0_D\n",
                "    step s1:\n",
                "        verify (v == d) strictly\n",
                "        otherwise hold with HOLD_W9_C1F_VD\n"
            ),
        ),
        (
            "c1f_dwell_arith",
            concat!(
                "    given immutable value d = 0_D\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W9_GUARD\n",
                "    step s1 after guard:\n",
                "        derive from d + 1 yielding immutable count bad\n"
            ),
        ),
        (
            "c1f_count_bound_to_vertex",
            concat!(
                "    given immutable count bad_z = 0000\n",
                "    step guard:\n",
                "        verify 1 == 1 strictly\n",
                "        otherwise hold with HOLD_W9_GUARD\n"
            ),
        ),
    ] {
        let src = format!(
            "use lexicon core\n\nscope {}:\n{}    emit 0\n    falsify when:\n        1 == 0\n",
            tag, givens_and_step
        );
        let rep = check_source(&format!("{}.ci", tag), &src, &registry, true);
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.code == "OntologicalCategoryMismatch"),
            "[P0-L1.3] expected `OntologicalCategoryMismatch` on `{}`, got diags: {:?}",
            tag,
            rep.diagnostics
        );
        let p = tmp.path().join(format!("{}.ci", tag));
        fs::write(&p, &src).unwrap();
        let chk_out = Command::new(cicode_bin())
            .args(["check", "--strict"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            !chk_out.status.success(),
            "[P0-L1.3] `cicode check --strict` must reject `{}`",
            tag
        );
        onto_bad_files.push((tag.to_string(), p));
    }

    // Valid homogeneous ontological comparisons (`v == 0000`, `d == 0_D`, `h == 0_H`, `z == 0`, `z != 5`)
    let onto_valid = tmp.path().join("onto_valid.ci");
    fs::write(
        &onto_valid,
        concat!(
            "use lexicon core\n\n",
            "scope onto_valid:\n",
            "    given immutable value v = 0000\n",
            "    given immutable value d = 0_D\n",
            "    given immutable value h = 0_H\n",
            "    given immutable count z = 0\n",
            "    step s1:\n",
            "        verify (v == 0000 and d == 0_D and h == 0_H and z == 0 and z != 5) strictly\n",
            "        otherwise hold with HOLD_W9_ONTO_OK\n",
            "    emit 42\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let onto_ok_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&onto_valid)
        .output()
        .unwrap();
    assert!(
        onto_ok_run.status.success(),
        "valid homogeneous ontological equality must succeed in `cicode run`: stderr={}",
        String::from_utf8_lossy(&onto_ok_run.stderr)
    );
    let onto_ok_json = parse_json(&String::from_utf8_lossy(&onto_ok_run.stdout)).unwrap();
    assert_eq!(
        onto_ok_json.get("status").and_then(JsonValue::as_str),
        Some("COMPLETED")
    );

    // =========================================================================
    // 3. `[P1-L1.6]` Runtime Window Validation (`start <= end` & Integer Bounds)
    //    AND Short-Circuiting `and` / `or` Parity
    // =========================================================================
    let c3a_invalid_window_5_2 = tmp.path().join("c3a_invalid_window_5_2.ci");
    fs::write(
        &c3a_invalid_window_5_2,
        concat!(
            "use lexicon core\n\n",
            "scope c3a_invalid_window_5_2:\n",
            "    step s1:\n",
            "        verify (5, 2] == (5, 2] strictly\n",
            "        otherwise hold with HOLD_W9_C3A\n",
            "    emit 1\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    let c3b_fractional_window = tmp.path().join("c3b_fractional_window.ci");
    fs::write(
        &c3b_fractional_window,
        concat!(
            "use lexicon core\n\n",
            "scope c3b_fractional_window:\n",
            "    step s1:\n",
            "        verify (1 / 2, 3] == (1 / 2, 3] strictly\n",
            "        otherwise hold with HOLD_W9_C3B\n",
            "    emit 1\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    for (label, p) in [
        ("c3a_invalid_window_5_2", &c3a_invalid_window_5_2),
        ("c3b_fractional_window", &c3b_fractional_window),
    ] {
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            run_out.status.code(),
            Some(2),
            "[P1-L1.6] `cicode run` must reject `{}` with exit 2",
            label
        );
    }

    let valid_window = tmp.path().join("c3_valid_window.ci");
    fs::write(
        &valid_window,
        concat!(
            "use lexicon core\n\n",
            "scope c3_valid_window:\n",
            "    given immutable count a = 4\n",
            "    step s1:\n",
            "        verify (a / 2, 5] == (2, 5] strictly\n",
            "        otherwise hold with HOLD_W9_WIN_OK\n",
            "    emit 99\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    let true_or_divzero = tmp.path().join("true_or_divzero.ci");
    fs::write(
        &true_or_divzero,
        concat!(
            "use lexicon core\n\n",
            "scope true_or_divzero:\n",
            "    step s1:\n",
            "        verify (true or ((1 / 0) == 1)) strictly\n",
            "        otherwise hold with HOLD_W9_OR_SC\n",
            "    emit 77\n",
            "    falsify when:\n",
            "        false and ((1 / 0) == 1)\n"
        ),
    )
    .unwrap();

    let false_and_divzero = tmp.path().join("false_and_divzero.ci");
    fs::write(
        &false_and_divzero,
        concat!(
            "use lexicon core\n\n",
            "scope false_and_divzero:\n",
            "    step s1:\n",
            "        verify (not (false and ((1 / 0) == 1))) strictly\n",
            "        otherwise hold with HOLD_W9_AND_SC\n",
            "    emit 88\n",
            "    falsify when:\n",
            "        not (true or ((1 / 0) == 1))\n"
        ),
    )
    .unwrap();

    let non_shortcircuit_divzero = tmp.path().join("non_shortcircuit_divzero.ci");
    fs::write(
        &non_shortcircuit_divzero,
        concat!(
            "use lexicon core\n\n",
            "scope non_shortcircuit_divzero:\n",
            "    step s1:\n",
            "        verify (false or ((1 / 0) == 1)) strictly\n",
            "        otherwise hold with HOLD_W9_NOSC\n",
            "    emit 55\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();

    for (label, p, exp_emit) in [
        ("c3_valid_window", &valid_window, 99i128),
        ("true_or_divzero", &true_or_divzero, 77i128),
        ("false_and_divzero", &false_and_divzero, 88i128),
    ] {
        let run_out = Command::new(cicode_bin())
            .args(["run", "--json"])
            .arg(p)
            .output()
            .unwrap();
        assert!(
            run_out.status.success(),
            "`{}` must succeed in `cicode run`: stderr={}",
            label,
            String::from_utf8_lossy(&run_out.stderr)
        );
        let j = parse_json(&String::from_utf8_lossy(&run_out.stdout)).unwrap();
        assert_eq!(
            j.get("status").and_then(JsonValue::as_str),
            Some("COMPLETED")
        );
        assert_eq!(
            j.get("emits")
                .and_then(JsonValue::as_object)
                .and_then(|m| m.values().next())
                .and_then(JsonValue::as_int),
            Some(exp_emit)
        );
    }

    let nosc_run = Command::new(cicode_bin())
        .args(["run", "--json"])
        .arg(&non_shortcircuit_divzero)
        .output()
        .unwrap();
    assert_eq!(
        nosc_run.status.code(),
        Some(2),
        "non-short-circuiting `false or ((1 / 0) == 1)` must trap in `cicode run`"
    );

    // =========================================================================
    // 4. Live `cicode jit` + `cicode run --backend dec-aot` Conformance Parity
    // =========================================================================
    let Some((dec_bin, aod_root)) = live_jit_env() else {
        return;
    };

    // (a) All `[P0-L1.2]` non-boolean cases fail closed at `admit` (`exit 66` in `jit`, `exit 2` in `dec-aot`)
    for (label, p) in c1_nonbool_run_and_admit_cases
        .iter()
        .map(|(l, p, _)| (l.as_str(), p))
        .chain(c1_admit_only_cases.iter().map(|(l, p)| (l.as_str(), p)))
    {
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(66),
            "[P0-L1.2] expected `exit 66` (`[admit / unsupported_feature]`) in `cicode jit` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&jit_out.stderr).contains("[admit / unsupported_feature]"),
            "[P0-L1.2] expected `[admit / unsupported_feature]` in `cicode jit` stderr for `{}`, got: {}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );

        if !label.starts_with("tl_") && !label.starts_with("mk_") {
            let aot_out = Command::new(cicode_bin())
                .args(["run", "--backend", "dec-aot", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg(p)
                .output()
                .unwrap();
            assert_eq!(
                aot_out.status.code(),
                Some(2),
                "[P0-L1.2] expected `exit 2` in `dec-aot` for `{}`: stderr={}",
                label,
                String::from_utf8_lossy(&aot_out.stderr)
            );
        }
    }

    // (b) Boolean `predicate` premise `--operand` & positional CLI parsing (`"true"`/`"false"` only, rejecting `"1"`/`"0"`)
    let bool_premise = tmp.path().join("bool_premise.ci");
    fs::write(
        &bool_premise,
        concat!(
            "use lexicon core\n",
            "define noun predicate\n\n",
            "scope bool_premise:\n",
            "    given immutable predicate p = true\n",
            "    step guard:\n",
            "        verify 1 == 1 strictly\n",
            "        otherwise hold with HOLD_W9_BP\n",
            "    emit p\n",
            "    falsify when:\n",
            "        1 == 0\n"
        ),
    )
    .unwrap();
    let bp_ok_op = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .args(["--operand", "p=false"])
        .arg(&bool_premise)
        .output()
        .unwrap();
    assert!(
        bp_ok_op.status.success(),
        "`--operand p=false` must succeed on boolean premise: {}",
        String::from_utf8_lossy(&bp_ok_op.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&bp_ok_op.stdout).trim(), "0");

    let bp_bad_op = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .args(["--operand", "p=1"])
        .arg(&bool_premise)
        .output()
        .unwrap();
    assert_eq!(
        bp_bad_op.status.code(),
        Some(66),
        "`--operand p=1` must fail closed (`exit 66` `[admit / invalid_operand]`) on boolean premise: stderr={}",
        String::from_utf8_lossy(&bp_bad_op.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bp_bad_op.stderr).contains("[admit / invalid_operand]"),
        "expected `[admit / invalid_operand]` in stderr, got: {}",
        String::from_utf8_lossy(&bp_bad_op.stderr)
    );

    let bp_bad_cli = Command::new(cicode_bin())
        .args(["jit", "--dec-bin"])
        .arg(&dec_bin)
        .arg("-I")
        .arg(&aod_root)
        .arg(&bool_premise)
        .args(["--", "1"])
        .output()
        .unwrap();
    assert_eq!(
        bp_bad_cli.status.code(),
        Some(74),
        "positional `-- 1` must trap (`exit 74`) on boolean premise: stderr={}",
        String::from_utf8_lossy(&bp_bad_cli.stderr)
    );

    // (c) `[P0-L1.3]` Ontological variable mismatches fail closed (`exit 65`) in `cicode jit`,
    //     while valid homogeneous `onto_valid` succeeds (`exit 0`, `"42"`) in `jit` and `dec-aot`!
    for (label, p) in [&onto_bad_files[0], &onto_bad_files[1], &onto_bad_files[2]] {
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(65),
            "[P0-L1.3] expected `exit 65` compile rejection in `cicode jit` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );
    }

    // (d) Valid homogeneous ontological comparisons, valid windows, and short-circuiting `or`/`and`
    //     all succeed with identical outputs across `cicode jit` and `cicode run --backend dec-aot`!
    for (label, p, exp_out) in [
        ("onto_valid", &onto_valid, "42"),
        ("c3_valid_window", &valid_window, "99"),
        ("true_or_divzero", &true_or_divzero, "77"),
        ("false_and_divzero", &false_and_divzero, "88"),
    ] {
        for args in [
            vec!["jit", "--dec-bin"],
            vec!["run", "--backend", "dec-aot", "--dec-bin"],
        ] {
            let out = Command::new(cicode_bin())
                .args(&args)
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg(p)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "`{}` must succeed under {:?}: stderr={}",
                label,
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                exp_out,
                "unexpected stdout for `{}` under {:?}",
                label,
                args
            );
        }
    }

    // (e) `[P1-L1.6]` Invalid windows (`(5, 2]`, `(1 / 2, 3]`) and non-short-circuiting div-zero
    //     trap at runtime (`exit 74` in `cicode jit`, non-zero in `dec-aot`), including in `dec-timeline`!
    let tl_bad_window = tmp.path().join("tl_bad_window_5_2.ci");
    fs::write(
        &tl_bad_window,
        concat!(
            "use lexicon core\nuse lexicon bip_timeline\n\n",
            "scope tl_bad_window_5_2 frozen:\n",
            "    given immutable bip_reference reference_clock = \"clk_a\"\n",
            "    given exact count event_id = 1\n",
            "    given exact count initial_due = 0\n",
            "    given exact count stride_bips = 5\n",
            "    given immutable trace observations = [2, 12]\n",
            "    step verify_recurrence:\n",
            "        verify stride_bips >= 1 and initial_due >= 0 strictly\n",
            "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE\n",
            "    step run_schedule after verify_recurrence:\n",
            "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations\n",
            "        yielding immutable bip_schedule sched_out\n",
            "    emit sched_out\n",
            "    falsify when:\n",
            "        (5, 2] != (5, 2]\n"
        ),
    )
    .unwrap();

    for (label, p, test_aot) in [
        ("c3a_invalid_window_5_2", &c3a_invalid_window_5_2, true),
        ("c3b_fractional_window", &c3b_fractional_window, true),
        ("non_shortcircuit_divzero", &non_shortcircuit_divzero, true),
        ("tl_bad_window_5_2", &tl_bad_window, false),
    ] {
        let jit_out = Command::new(cicode_bin())
            .args(["jit", "--dec-bin"])
            .arg(&dec_bin)
            .arg("-I")
            .arg(&aod_root)
            .arg(p)
            .output()
            .unwrap();
        assert_eq!(
            jit_out.status.code(),
            Some(74),
            "[P1-L1.6] expected `exit 74` runtime trap in `cicode jit` for `{}`: stderr={}",
            label,
            String::from_utf8_lossy(&jit_out.stderr)
        );

        if test_aot {
            let aot_out = Command::new(cicode_bin())
                .args(["run", "--backend", "dec-aot", "--dec-bin"])
                .arg(&dec_bin)
                .arg("-I")
                .arg(&aod_root)
                .arg(p)
                .output()
                .unwrap();
            assert!(
                !aot_out.status.success(),
                "[P1-L1.6] expected non-zero runtime trap in `dec-aot` for `{}`",
                label
            );
        }
    }
}
