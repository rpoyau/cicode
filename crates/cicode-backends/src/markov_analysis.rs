//! Exact float-free Markov fixture evaluator (`cicode analyze`) and full-labelled-state
//! producer comparator (`cicode compare`) for `aod.markov.fixture.v1`, `aod.markov.full_state.v1`,
//! and `aod.markov.empirical.v1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use cicode_core::bigint::{BigInt, BigRational, BigUint};
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_core::sha256::sha256_hex;
use cicode_front::ast::Expr;
use cicode_front::checker::check_source;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Atomically writes one or more destination files in their parent directories,
/// rejecting overlapping destination paths or directory destinations and preserving
/// all pre-existing files on error.
pub fn atomic_publish_files(
    input_guard: Option<&Path>,
    outputs: &[(PathBuf, Vec<u8>)],
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    if let Some(inp) = input_guard {
        seen.insert(normalize_dest_key(inp)?);
    }
    for (dest, _) in outputs {
        if dest.exists() && !dest.is_file() {
            return Err(format!("expected a file destination: {}", dest.display()));
        }
        let key = normalize_dest_key(dest)?;
        if !seen.insert(key) {
            return Err(
                "input, D.E.C. output, source map, expanded CI and DAG need separate paths"
                    .to_string(),
            );
        }
    }

    let pid = std::process::id();
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let write_res: Result<(), String> = (|| {
        for (dest, bytes) in outputs {
            let parent = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !parent.exists() {
                return Err(format!(
                    "destination directory does not exist: {}",
                    parent.display()
                ));
            }
            let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let base_name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("out");
            let tmp = parent.join(format!(".cicode-tmp-{}-{}-{}", pid, seq, base_name));
            fs::write(&tmp, bytes)
                .map_err(|e| format!("failed to stage {}: {}", tmp.display(), e))?;
            staged.push((tmp, dest.clone()));
        }
        for (tmp, dest) in &staged {
            fs::rename(tmp, dest).map_err(|e| {
                format!(
                    "failed to atomically publish {} -> {}: {}",
                    tmp.display(),
                    dest.display(),
                    e
                )
            })?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        for (tmp, _) in &staged {
            let _ = fs::remove_file(tmp);
        }
    }
    write_res
}

fn normalize_dest_key(p: &Path) -> Result<PathBuf, String> {
    if p.exists() {
        return fs::canonicalize(p)
            .map_err(|e| format!("cannot resolve path {}: {}", p.display(), e));
    }
    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = if parent.exists() {
        fs::canonicalize(parent)
            .map_err(|e| format!("cannot resolve parent {}: {}", parent.display(), e))?
    } else {
        parent.to_path_buf()
    };
    let fname = p
        .file_name()
        .ok_or_else(|| format!("invalid file path {}", p.display()))?;
    Ok(canon_parent.join(fname))
}

#[derive(Clone, Debug)]
pub struct AnalyzeRequest {
    pub setup_path: PathBuf,
    pub contract: String,
    pub output_path: PathBuf,
    pub receipt_path: Option<PathBuf>,
    pub markov_bin: Option<PathBuf>,
    pub argv: Vec<String>,
}

pub fn run_analyze(req: &AnalyzeRequest) -> Result<JsonValue, String> {
    let raw_bytes = fs::read(&req.setup_path)
        .map_err(|e| format!("failed to read setup {}: {}", req.setup_path.display(), e))?;
    let raw_text = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("setup {} is not valid UTF-8", req.setup_path.display()))?;
    let setup_sha256 = sha256_hex(&raw_bytes);

    // Delegate to standalone external Markov reference binary if configured.
    let explicit_bin = req.markov_bin.clone().or_else(|| {
        std::env::var("AOD_MARKOV_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });

    let (payload, producer_id) = if let Some(bin_path) = explicit_bin {
        if !bin_path.is_file() {
            return Err(format!(
                "configured Markov reference binary does not exist: {}",
                bin_path.display()
            ));
        }
        let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_out = std::env::temp_dir().join(format!(
            "cicode-markov-ext-{}-{}.json",
            std::process::id(),
            seq
        ));
        let mut cmd = Command::new(&bin_path);
        if req.contract == "aod.markov.empirical.v1" {
            cmd.arg("estimate")
                .arg("--setup")
                .arg(&req.setup_path)
                .arg("--output")
                .arg(&tmp_out);
        } else {
            cmd.arg("exact")
                .arg("--setup")
                .arg(&req.setup_path)
                .arg("--contract")
                .arg(&req.contract)
                .arg("--output")
                .arg(&tmp_out);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to launch {}: {}", bin_path.display(), e))?;
        if !out.status.success() {
            let _ = fs::remove_file(&tmp_out);
            return Err(format!(
                "external Markov reference {} failed (exit {:?}): {}",
                bin_path.display(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let ext_bytes = fs::read(&tmp_out).map_err(|e| {
            format!(
                "external Markov reference {} produced no output: {}",
                bin_path.display(),
                e
            )
        })?;
        let _ = fs::remove_file(&tmp_out);
        let ext_text = std::str::from_utf8(&ext_bytes)
            .map_err(|_| "external Markov output is not UTF-8".to_string())?;
        let parsed = parse_json(ext_text)?;
        validate_emitted_contract(&parsed, &req.contract, &setup_sha256)?;
        let bin_sha = fs::read(&bin_path)
            .map(|b| sha256_hex(&b))
            .unwrap_or_default();
        (
            parsed,
            format!("external:{}:sha256:{}", bin_path.display(), bin_sha),
        )
    } else {
        match req.contract.as_str() {
            "aod.markov.fixture.v1" => (
                evaluate_fixture_v1(raw_text, &setup_sha256)?,
                "cicode.builtin.exact_rational_reference.v1".to_string(),
            ),
            "aod.markov.full_state.v1" => (
                evaluate_full_state_v1(raw_text, &setup_sha256, &req.argv)?,
                "cicode.builtin.exact_rational_reference.v1".to_string(),
            ),
            "aod.markov.empirical.v1" => (
                evaluate_empirical_v1(raw_text, &setup_sha256, &req.argv)?,
                "cicode.builtin.empirical_history_estimator.v1".to_string(),
            ),
            other => {
                return Err(format!(
                    "unsupported analysis contract '{}'; expected aod.markov.fixture.v1, aod.markov.full_state.v1, or aod.markov.empirical.v1",
                    other
                ));
            }
        }
    };

    let out_bytes = format!("{}\n", payload.to_pretty_string()).into_bytes();
    let out_sha256 = sha256_hex(&out_bytes);
    let mut files_to_publish = vec![(req.output_path.clone(), out_bytes)];

    let receipt = JsonValue::from_entries(vec![
        (
            "argv",
            JsonValue::Array(req.argv.iter().cloned().map(JsonValue::Str).collect()),
        ),
        ("contract", JsonValue::Str(req.contract.clone())),
        ("exit", JsonValue::Int(0)),
        ("output_sha256", JsonValue::Str(out_sha256)),
        ("producer", JsonValue::Str(producer_id)),
        ("setup_sha256", JsonValue::Str(setup_sha256)),
        ("status", JsonValue::Str("ok".to_string())),
    ]);
    if let Some(rp) = &req.receipt_path {
        files_to_publish.push((
            rp.clone(),
            format!("{}\n", receipt.to_pretty_string()).into_bytes(),
        ));
    }

    atomic_publish_files(Some(&req.setup_path), &files_to_publish)?;
    Ok(receipt)
}

fn validate_emitted_contract(
    doc: &JsonValue,
    expected_contract: &str,
    expected_setup_sha: &str,
) -> Result<(), String> {
    let actual_contract = if expected_contract == "aod.markov.empirical.v1" {
        doc.get("contract")
            .or_else(|| doc.get("schema_version"))
            .and_then(JsonValue::as_str)
    } else {
        doc.get("contract").and_then(JsonValue::as_str)
    };
    if actual_contract != Some(expected_contract) {
        return Err(format!(
            "output contract mismatch (expected '{}')",
            expected_contract
        ));
    }
    if expected_contract == "aod.markov.empirical.v1" {
        if let Some(actual_sha) = doc.get("setup_sha256").and_then(JsonValue::as_str) {
            if actual_sha != expected_setup_sha {
                return Err("output setup_sha256 does not match input setup bytes".to_string());
            }
        }
        let has_kernel_rows = doc
            .get("state_rows")
            .and_then(JsonValue::as_object)
            .is_some_and(|m| !m.is_empty())
            || doc
                .get("rows")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty())
            || doc.get("estimated_kernel").is_some();
        let has_empirical_meta = doc.get("train_summary").is_some()
            || doc.get("summary").is_some()
            || doc.get("run_id").is_some()
            || doc.get("trajectories").is_some()
            || doc.get("held_out_evaluation").is_some();
        if !has_kernel_rows || !has_empirical_meta {
            return Err(
                "empirical v1 output missing required kernel rows or summary/trajectory metadata"
                    .to_string(),
            );
        }
    } else {
        if doc.get("setup_sha256").and_then(JsonValue::as_str) != Some(expected_setup_sha) {
            return Err("output setup_sha256 does not match input setup bytes".to_string());
        }
        if expected_contract == "aod.markov.fixture.v1"
            && doc.get("evidence_kind").and_then(JsonValue::as_str) != Some("declared_finite_exact")
        {
            return Err("fixture v1 requires evidence_kind='declared_finite_exact'".to_string());
        }
    }
    Ok(())
}

// ============================================================================
// Exact Independent `aod.markov.fixture.v1` & `aod.markov.full_state.v1`
// ============================================================================

#[derive(Clone, Debug)]
struct Q4SetupSpec {
    axes: Vec<usize>,
    origin_vertex: usize,
    start_step: usize,
    stop_step: usize,
    shells: Vec<usize>,
    cases_ordered: Vec<(String, bool)>, // (name, exclude_reversal)
}

fn parse_strict_canonical_rational(s: &str) -> Result<BigRational, String> {
    BigRational::parse_canonical_strict(s)
}

fn validate_exact_root_keys(root: &JsonValue, strict_fixture_v1: bool) -> Result<(), String> {
    let root_obj = root.as_object().ok_or("setup root must be a JSON object")?;
    let keys: BTreeSet<&str> = root_obj.keys().map(String::as_str).collect();
    let expected_both = BTreeSet::from(["r05_q4", "r07_current"]);
    let expected_q4_only = BTreeSet::from(["r05_q4"]);
    if strict_fixture_v1 {
        if keys != expected_both {
            return Err(
                "v1 setup root must contain exactly 'r05_q4' and 'r07_current'".to_string(),
            );
        }
    } else if keys != expected_both && keys != expected_q4_only {
        return Err(
            "setup root must contain 'r05_q4' and optional 'r07_current' with no extra fields"
                .to_string(),
        );
    }
    Ok(())
}

fn parse_q4_setup(root: &JsonValue, strict_fixture_v1: bool) -> Result<Q4SetupSpec, String> {
    let q4 = root
        .get("r05_q4")
        .ok_or("setup JSON missing 'r05_q4' object")?;
    let q4_obj = q4.as_object().ok_or("'r05_q4' must be a JSON object")?;
    let expected_keys: BTreeSet<&str> = [
        "axes",
        "cases",
        "initial_incoming_axis",
        "model",
        "observable",
        "origin_vertex",
        "path_law",
        "shell_order",
        "window_steps",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = q4_obj.keys().map(String::as_str).collect();
    if actual_keys != expected_keys {
        return Err("r05_q4 has missing or unexpected fields".to_string());
    }
    if q4.get("model").and_then(JsonValue::as_str) != Some("four-bit cube with single-axis flips") {
        return Err("unsupported r05_q4.model".to_string());
    }
    if q4.get("initial_incoming_axis") != Some(&JsonValue::Null) {
        return Err("r05_q4.initial_incoming_axis must be null".to_string());
    }
    if q4.get("path_law").and_then(JsonValue::as_str)
        != Some("uniform over admissible axes at every step")
    {
        return Err("unsupported r05_q4.path_law".to_string());
    }
    if q4.get("observable").and_then(JsonValue::as_str)
        != Some("Hamming weight of the final vertex")
    {
        return Err("unsupported r05_q4.observable".to_string());
    }
    let origin = q4
        .get("origin_vertex")
        .and_then(JsonValue::as_int)
        .ok_or("r05_q4.origin_vertex must be integer")?;
    if !(0..=15).contains(&origin) {
        return Err(format!("r05_q4.origin_vertex {} outside 0..15", origin));
    }
    let axes_json = q4
        .get("axes")
        .and_then(JsonValue::as_array)
        .ok_or("r05_q4.axes must be array")?;
    let mut axes = Vec::with_capacity(axes_json.len());
    for a in axes_json {
        let v = a.as_int().ok_or("r05_q4 axis must be integer")?;
        if !(0..=3).contains(&v) || axes.contains(&(v as usize)) {
            return Err("r05_q4.axes must contain distinct bit-axis labels in 0..=3".to_string());
        }
        axes.push(v as usize);
    }
    if strict_fixture_v1 && axes != vec![0, 1, 2, 3] {
        return Err(format!(
            "$.r05_q4.axes: expected [0, 1, 2, 3], got {:?}",
            axes
        ));
    }
    if axes.len() < 2 {
        return Err("$.r05_q4.axes: at least 2 distinct axes are required".to_string());
    }

    let shells_json = q4
        .get("shell_order")
        .and_then(JsonValue::as_array)
        .ok_or("r05_q4.shell_order must be array")?;
    if shells_json.len() != 5 {
        return Err("$.r05_q4.shell_order: expected 5 shell labels".to_string());
    }
    let mut shells = Vec::with_capacity(5);
    let mut seen_shells = BTreeSet::new();
    for s in shells_json {
        let v = s.as_int().ok_or("shell label must be integer")?;
        if !(0..=4).contains(&v) {
            return Err("shell label outside 0..=4".to_string());
        }
        let su = v as usize;
        if !seen_shells.insert(su) {
            return Err(format!("$.r05_q4.shell_order: duplicate shell {}", su));
        }
        shells.push(su);
    }
    if strict_fixture_v1 && shells != vec![0, 1, 2, 3, 4] {
        return Err(format!(
            "$.r05_q4.shell_order: expected [0, 1, 2, 3, 4], got {:?}",
            shells
        ));
    }

    let win = q4
        .get("window_steps")
        .and_then(JsonValue::as_array)
        .ok_or("r05_q4.window_steps must be [start, stop]")?;
    if win.len() != 2 {
        return Err("r05_q4.window_steps must have 2 elements".to_string());
    }
    let start = win[0].as_int().ok_or("window start must be integer")?;
    let stop = win[1].as_int().ok_or("window stop must be integer")?;
    if start < 0 || stop < start || (stop - start) > 10_000 {
        return Err("invalid r05_q4.window_steps".to_string());
    }
    if strict_fixture_v1 && (start != 0 || stop != 4) {
        return Err(format!(
            "$.r05_q4.window_steps: contract aod.markov.fixture.v1 requires [0, 4], got [{}, {}]",
            start, stop
        ));
    }

    let cases_map = q4
        .get("cases")
        .and_then(JsonValue::as_object)
        .ok_or("r05_q4.cases must be object")?;
    if strict_fixture_v1 {
        let case_keys: BTreeSet<&str> = cases_map.keys().map(String::as_str).collect();
        if case_keys != BTreeSet::from(["incoming_axis_memory", "immediate_reversal_control"]) {
            return Err(
                "$.r05_q4.cases: expected exact keys ['incoming_axis_memory', 'immediate_reversal_control']"
                    .to_string(),
            );
        }
    }
    let mut ordered_keys: Vec<String> = Vec::new();
    for canonical in ["incoming_axis_memory", "immediate_reversal_control"] {
        if cases_map.contains_key(canonical) {
            ordered_keys.push(canonical.to_string());
        }
    }
    for k in cases_map.keys() {
        if !ordered_keys.contains(k) {
            return Err(format!("$.r05_q4.cases: unsupported case '{}'", k));
        }
    }
    if ordered_keys.is_empty() {
        return Err("r05_q4.cases must be non-empty".to_string());
    }

    let mut cases_ordered = Vec::with_capacity(ordered_keys.len());
    for cname in ordered_keys {
        let law = cases_map
            .get(&cname)
            .and_then(JsonValue::as_str)
            .ok_or("Q4 case law must be string")?;
        let excl = match (cname.as_str(), law) {
            ("incoming_axis_memory", "exclude immediate reversal") => true,
            ("immediate_reversal_control", "allow immediate reversal") => false,
            _ => {
                return Err(format!(
                    "$.r05_q4.cases.{}: unsupported Q4 law '{}'",
                    cname, law
                ));
            }
        };
        cases_ordered.push((cname, excl));
    }

    let start_usize =
        usize::try_from(start).map_err(|_| "r05_q4.window_steps start overflow".to_string())?;
    let stop_usize =
        usize::try_from(stop).map_err(|_| "r05_q4.window_steps stop overflow".to_string())?;

    Ok(Q4SetupSpec {
        axes,
        origin_vertex: origin as usize,
        start_step: start_usize,
        stop_step: stop_usize,
        shells,
        cases_ordered,
    })
}

/// Propagates exact path counts and exact rational masses over all 80 `(vertex, prev_axis)` states.
pub fn propagate_q4_exact_states(
    origin_vertex: usize,
    axes: &[usize],
    steps: usize,
    exclude_reversal: bool,
) -> Result<
    (
        Vec<(usize, Option<usize>, BigUint, BigRational)>,
        [BigUint; 5],
        [BigRational; 5],
        BigUint,
    ),
    String,
> {
    if steps == 0 {
        let mut labelled = Vec::with_capacity(16);
        let mut shell_counts: [BigUint; 5] = std::array::from_fn(|_| BigUint::zero());
        let mut shell_masses: [BigRational; 5] = std::array::from_fn(|_| BigRational::zero());
        for v in 0usize..16 {
            let h = v.count_ones() as usize;
            let (c, m) = if v == origin_vertex {
                (BigUint::one(), BigRational::one())
            } else {
                (BigUint::zero(), BigRational::zero())
            };
            shell_counts[h] = shell_counts[h].add_ref(&c);
            shell_masses[h] = shell_masses[h].add_ref(&m);
            labelled.push((v, None, c, m));
        }
        return Ok((labelled, shell_counts, shell_masses, BigUint::one()));
    }

    if axes.is_empty() {
        return Err("empty admissible move set".to_string());
    }
    let init_prob = BigRational::from_u64_ratio(1, axes.len() as u64)?;
    let mut dir_counts = vec![BigUint::zero(); 64];
    let mut dir_mass = vec![BigRational::zero(); 64];
    for &a in axes {
        let nv = origin_vertex ^ (1 << a);
        let dst = nv * 4 + a;
        dir_counts[dst] = dir_counts[dst].add_u32(1);
        dir_mass[dst] = dir_mass[dst].add_ref(&init_prob);
    }

    if steps > 1 {
        let mut transitions: Vec<Option<(Vec<usize>, BigRational)>> = vec![None; 64];
        for v in 0..16 {
            for prev_a in 0..4 {
                if !axes.contains(&prev_a) {
                    continue;
                }
                let elig: Vec<usize> = axes
                    .iter()
                    .copied()
                    .filter(|&a| !(exclude_reversal && a == prev_a))
                    .collect();
                if !elig.is_empty() {
                    let bp = BigRational::from_u64_ratio(1, elig.len() as u64)?;
                    let dsts: Vec<usize> =
                        elig.into_iter().map(|a| (v ^ (1 << a)) * 4 + a).collect();
                    transitions[v * 4 + prev_a] = Some((dsts, bp));
                }
            }
        }

        for _ in 1..steps {
            let mut next_counts = vec![BigUint::zero(); 64];
            let mut next_mass = vec![BigRational::zero(); 64];
            for src in 0..64 {
                if dir_counts[src].is_zero() {
                    continue;
                }
                let (dsts, bp) = transitions[src]
                    .as_ref()
                    .ok_or_else(|| "empty admissible move set".to_string())?;
                let dm = dir_mass[src].mul_ref(bp);
                for &dst in dsts {
                    next_counts[dst] = next_counts[dst].add_ref(&dir_counts[src]);
                    next_mass[dst] = next_mass[dst].add_ref(&dm);
                }
            }
            dir_counts = next_counts;
            dir_mass = next_mass;
        }
    }

    let mut labelled = Vec::with_capacity(64);
    let mut shell_counts: [BigUint; 5] = std::array::from_fn(|_| BigUint::zero());
    let mut shell_masses: [BigRational; 5] = std::array::from_fn(|_| BigRational::zero());
    let mut total_paths = BigUint::zero();

    for v in 0usize..16 {
        let h = v.count_ones() as usize;
        for a in 0usize..4 {
            let idx = v * 4 + a;
            let c = dir_counts[idx].clone();
            let m = dir_mass[idx].clone();
            if !c.is_zero() {
                shell_counts[h] = shell_counts[h].add_ref(&c);
                shell_masses[h] = shell_masses[h].add_ref(&m);
                total_paths = total_paths.add_ref(&c);
            }
            labelled.push((v, Some(a), c, m));
        }
    }

    Ok((labelled, shell_counts, shell_masses, total_paths))
}

fn q4_adjacent_step_tv(
    origin_vertex: usize,
    axes: &[usize],
    shell_order: &[usize],
    step_t: usize,
) -> Result<BigRational, String> {
    let next_t = step_t.checked_add(1).ok_or("TV step overflow")?;
    let (_, _, mu_t, _) = propagate_q4_exact_states(origin_vertex, axes, step_t, true)?;
    let (_, _, mu_next, _) = propagate_q4_exact_states(origin_vertex, axes, next_t, true)?;
    let binom = [1_u64, 4, 6, 4, 1];
    let half = BigRational::from_u64_ratio(1, 2)?;
    let mut l1 = BigRational::zero();
    for &sh in shell_order {
        let stat = BigRational::from_u64_ratio(binom[sh], 16)?;
        let avg = mu_t[sh].add_ref(&mu_next[sh]).mul_ref(&half);
        let diff = avg.sub_ref(&stat).abs();
        l1 = l1.add_ref(&diff);
    }
    Ok(l1.mul_ref(&half))
}

fn evaluate_current_cases(
    root: &JsonValue,
    strict_fixture_v1: bool,
) -> Result<Vec<JsonValue>, String> {
    let cur = root
        .get("r07_current")
        .ok_or("setup JSON missing 'r07_current' object")?;
    let cur_obj = cur
        .as_object()
        .ok_or("'r07_current' must be a JSON object")?;
    let expected_keys: BTreeSet<&str> = [
        "boundary",
        "commit_offset",
        "duration_by_carrier",
        "initial_orientation_response",
        "initial_reflection_memory",
        "model",
        "observable",
        "orientation_law",
        "rings",
        "sign_masses",
        "support",
        "window",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = cur_obj.keys().map(String::as_str).collect();
    if actual_keys != expected_keys {
        return Err("r07_current has missing or unexpected fields".to_string());
    }
    if cur.get("model").and_then(JsonValue::as_str)
        != Some("conditional coupled-preparation first round")
        || cur.get("support").and_then(JsonValue::as_str) != Some("ordered cyclic ring")
        || cur
            .get("initial_orientation_response")
            .and_then(JsonValue::as_int)
            != Some(0)
        || cur
            .get("initial_reflection_memory")
            .and_then(JsonValue::as_int)
            != Some(0)
        || cur.get("orientation_law").and_then(JsonValue::as_str)
            != Some("independent signs on the carriers")
        || cur.get("commit_offset").and_then(JsonValue::as_str)
            != Some("r[i] * (r[i] + r[previous])")
        || cur.get("boundary").and_then(JsonValue::as_str)
            != Some("post-formation oriented contacts at the prepared outer closure")
        || cur.get("window").and_then(JsonValue::as_str)
            != Some("end of formation through the first outer commit")
        || cur.get("observable").and_then(JsonValue::as_str)
            != Some("sum -sign[i] * r[i] where offset[i] < offset[next]")
    {
        return Err("unsupported r07_current law or observable specification".to_string());
    }

    let dur_map = cur
        .get("duration_by_carrier")
        .and_then(JsonValue::as_object)
        .ok_or("r07_current.duration_by_carrier must be object")?;
    if dur_map.is_empty() {
        return Err("$.r07_current.duration_by_carrier: must be non-empty".to_string());
    }
    if strict_fixture_v1 {
        let dur_keys: BTreeSet<&str> = dur_map.keys().map(String::as_str).collect();
        if dur_keys != BTreeSet::from(["proton", "neutron", "electron"]) {
            return Err(
                "$.r07_current.duration_by_carrier: expected exact keys ['proton', 'neutron', 'electron']"
                    .to_string(),
            );
        }
    }
    let mut durations: BTreeMap<String, BigInt> = BTreeMap::new();
    for (k, v) in dur_map {
        let d = v
            .as_bigint()
            .ok_or_else(|| format!("carrier '{}' duration must be a positive integer", k))?;
        if !d.is_positive() {
            return Err(format!("carrier '{}' duration must be > 0, got {}", k, d));
        }
        durations.insert(k.clone(), d);
    }

    let sign_map = cur
        .get("sign_masses")
        .and_then(JsonValue::as_object)
        .ok_or("r07_current.sign_masses must be object")?;
    let sign_keys: BTreeSet<&str> = sign_map.keys().map(String::as_str).collect();
    if sign_keys != BTreeSet::from(["-1", "+1"]) {
        return Err("$.r07_current.sign_masses: expected exact keys ['-1', '+1']".to_string());
    }
    let p_minus = parse_strict_canonical_rational(
        sign_map
            .get("-1")
            .and_then(JsonValue::as_str)
            .ok_or("sign_masses missing '-1'")?,
    )?;
    let p_plus = parse_strict_canonical_rational(
        sign_map
            .get("+1")
            .and_then(JsonValue::as_str)
            .ok_or("sign_masses missing '+1'")?,
    )?;
    if p_minus.is_negative()
        || p_plus.is_negative()
        || p_minus.add_ref(&p_plus) != BigRational::one()
    {
        return Err("sign_masses must be nonnegative and sum to 1".to_string());
    }
    let half = BigRational::from_u64_ratio(1, 2)?;
    if strict_fixture_v1 && (p_minus != half || p_plus != half) {
        return Err(
            "$.r07_current.sign_masses: contract aod.markov.fixture.v1 requires ('1/2', '1/2')"
                .to_string(),
        );
    }

    let rings_map = cur
        .get("rings")
        .and_then(JsonValue::as_object)
        .ok_or("r07_current.rings must be object")?;
    if rings_map.is_empty() {
        return Err("$.r07_current.rings: must be non-empty".to_string());
    }

    let mut validated_rings: Vec<(String, Vec<String>)> = Vec::new();
    if strict_fixture_v1 {
        let ring_key_set: BTreeSet<&str> = rings_map.keys().map(String::as_str).collect();
        if ring_key_set != BTreeSet::from(["1H", "2H", "3H"]) {
            return Err("$.r07_current.rings: expected exact keys ['1H', '2H', '3H']".to_string());
        }
        let expected_rings: [(&str, &[&str]); 3] = [
            ("1H", &["proton", "electron"]),
            ("2H", &["proton", "neutron", "electron"]),
            ("3H", &["proton", "neutron", "neutron", "electron"]),
        ];
        for (iso, exp_carriers) in expected_rings {
            let carriers_arr = rings_map
                .get(iso)
                .and_then(JsonValue::as_array)
                .ok_or_else(|| format!("$.r07_current.rings.{}: expected array", iso))?;
            let mut clist = Vec::with_capacity(carriers_arr.len());
            for c in carriers_arr {
                let cname = c.as_str().ok_or("carrier name must be string")?;
                if !durations.contains_key(cname) {
                    return Err(format!("undeclared carrier '{}' in ring '{}'", cname, iso));
                }
                clist.push(cname.to_string());
            }
            let exp_vec: Vec<String> = exp_carriers.iter().map(|s| (*s).to_string()).collect();
            if clist != exp_vec {
                return Err(format!(
                    "$.r07_current.rings.{}: expected neutral carrier order {:?}, got {:?}",
                    iso, exp_vec, clist
                ));
            }
            validated_rings.push((iso.to_string(), clist));
        }
    } else {
        let key_set: BTreeSet<&str> = rings_map.keys().map(String::as_str).collect();
        let ordered_keys: Vec<String> = if key_set == BTreeSet::from(["1H", "2H", "3H"]) {
            vec!["1H".to_string(), "2H".to_string(), "3H".to_string()]
        } else {
            key_set.into_iter().map(str::to_string).collect()
        };
        for iso in ordered_keys {
            let carriers_arr = rings_map
                .get(&iso)
                .and_then(JsonValue::as_array)
                .ok_or("ring entry must be carrier array")?;
            if !(2..=20).contains(&carriers_arr.len()) {
                return Err(format!(
                    "$.r07_current.rings.{}: ring carrier count {} outside 2..=20",
                    iso,
                    carriers_arr.len()
                ));
            }
            let mut clist = Vec::with_capacity(carriers_arr.len());
            for c in carriers_arr {
                let cname = c.as_str().ok_or("carrier name must be string")?;
                if !durations.contains_key(cname) {
                    return Err(format!("undeclared carrier '{}' in ring '{}'", cname, iso));
                }
                clist.push(cname.to_string());
            }
            validated_rings.push((iso, clist));
        }
    }

    let mut out_cases = Vec::with_capacity(validated_rings.len());
    for (isotope, clist) in validated_rings {
        let r_vec: Vec<BigInt> = clist.iter().map(|c| durations[c].clone()).collect();
        let n = r_vec.len();
        let mut offsets = Vec::with_capacity(n);
        for i in 0..n {
            let prev = &r_vec[(i + n - 1) % n];
            let sum_r = r_vec[i].add_ref(prev);
            let off = r_vec[i].mul_ref(&sum_r);
            offsets.push(off);
        }
        let active_indices: Vec<usize> = (0..n)
            .filter(|&i| offsets[i] < offsets[(i + 1) % n])
            .collect();

        let total_paths_u64 = 1_u64
            .checked_shl(n as u32)
            .ok_or("ring path count shift overflow")?;
        let total_paths = BigUint::from_u64(total_paths_u64);
        let mut bin_counts: BTreeMap<BigInt, BigUint> = BTreeMap::new();
        let mut bin_masses: BTreeMap<BigInt, BigRational> = BTreeMap::new();

        for mask in 0..(1_usize << n) {
            let mut path_mass = BigRational::one();
            let mut signs = vec![0_i8; n];
            for (bit, sign_slot) in signs.iter_mut().enumerate() {
                if ((mask >> bit) & 1) == 0 {
                    *sign_slot = -1;
                    path_mass = path_mass.mul_ref(&p_minus);
                } else {
                    *sign_slot = 1;
                    path_mass = path_mass.mul_ref(&p_plus);
                }
            }
            let mut j_sum = BigInt::zero();
            for &idx in &active_indices {
                // observable: sum -sign[i] * r[i]
                if signs[idx] > 0 {
                    j_sum = j_sum.sub_ref(&r_vec[idx]);
                } else {
                    j_sum = j_sum.add_ref(&r_vec[idx]);
                }
            }
            let cnt_entry = bin_counts
                .entry(j_sum.clone())
                .or_insert_with(BigUint::zero);
            *cnt_entry = cnt_entry.add_u32(1);
            let mass_entry = bin_masses.entry(j_sum).or_insert_with(BigRational::zero);
            *mass_entry = mass_entry.add_ref(&path_mass);
        }

        let mut mean = BigRational::zero();
        let mut mass_sum = BigRational::zero();
        for (j, m) in &bin_masses {
            mass_sum = mass_sum.add_ref(m);
            let j_rat = BigRational::from_bigint(j.clone());
            mean = mean.add_ref(&j_rat.mul_ref(m));
        }
        if mass_sum != BigRational::one() {
            return Err(format!(
                "current/{}: probability mass does not sum to 1",
                isotope
            ));
        }
        let mut variance = BigRational::zero();
        for (j, m) in &bin_masses {
            let j_rat = BigRational::from_bigint(j.clone());
            let diff = j_rat.sub_ref(&mean);
            let sq = diff.mul_ref(&diff);
            variance = variance.add_ref(&sq.mul_ref(m));
        }

        let bins_json: Vec<JsonValue> = bin_counts
            .iter()
            .map(|(label, cnt)| {
                let m = &bin_masses[label];
                JsonValue::from_entries(vec![
                    ("count", JsonValue::from_biguint(cnt.clone())),
                    ("label", JsonValue::from_bigint(label.clone())),
                    ("mass", JsonValue::Str(m.to_canonical_string())),
                ])
            })
            .collect();

        out_cases.push(JsonValue::from_entries(vec![
            ("bins", JsonValue::Array(bins_json)),
            ("case", JsonValue::Str(format!("current/{}", isotope))),
            ("mean", JsonValue::Str(mean.to_canonical_string())),
            ("total_paths", JsonValue::from_biguint(total_paths)),
            ("variance", JsonValue::Str(variance.to_canonical_string())),
        ]));
    }

    Ok(out_cases)
}

pub fn evaluate_fixture_v1(raw_text: &str, setup_sha256: &str) -> Result<JsonValue, String> {
    let root = parse_json(raw_text)?;
    validate_exact_root_keys(&root, true)?;
    let q4_spec = parse_q4_setup(&root, true)?;
    let horizon = q4_spec.stop_step - q4_spec.start_step;

    let mut cases_out = Vec::new();
    for (cname, excl) in &q4_spec.cases_ordered {
        let (_, shell_counts, shell_masses, total_paths) =
            propagate_q4_exact_states(q4_spec.origin_vertex, &q4_spec.axes, horizon, *excl)?;
        let bins: Vec<JsonValue> = q4_spec
            .shells
            .iter()
            .map(|&sh| {
                JsonValue::from_entries(vec![
                    ("count", JsonValue::from_biguint(shell_counts[sh].clone())),
                    ("label", JsonValue::Int(sh as i128)),
                    (
                        "mass",
                        JsonValue::Str(shell_masses[sh].to_canonical_string()),
                    ),
                ])
            })
            .collect();
        cases_out.push(JsonValue::from_entries(vec![
            ("bins", JsonValue::Array(bins)),
            ("case", JsonValue::Str(format!("q4/{}", cname))),
            ("total_paths", JsonValue::from_biguint(total_paths)),
        ]));
    }

    cases_out.extend(evaluate_current_cases(&root, true)?);

    let tv4 = q4_adjacent_step_tv(q4_spec.origin_vertex, &q4_spec.axes, &q4_spec.shells, 4)?;
    let tv10 = q4_adjacent_step_tv(q4_spec.origin_vertex, &q4_spec.axes, &q4_spec.shells, 10)?;

    Ok(JsonValue::from_entries(vec![
        ("cases", JsonValue::Array(cases_out)),
        (
            "contract",
            JsonValue::Str("aod.markov.fixture.v1".to_string()),
        ),
        (
            "evidence_kind",
            JsonValue::Str("declared_finite_exact".to_string()),
        ),
        (
            "q4_memory_adjacent_step_tv",
            JsonValue::Array(vec![
                JsonValue::from_entries(vec![
                    ("step", JsonValue::Int(4)),
                    ("value", JsonValue::Str(tv4.to_canonical_string())),
                ]),
                JsonValue::from_entries(vec![
                    ("step", JsonValue::Int(10)),
                    ("value", JsonValue::Str(tv10.to_canonical_string())),
                ]),
            ]),
        ),
        ("setup_sha256", JsonValue::Str(setup_sha256.to_string())),
    ]))
}

pub fn evaluate_full_state_v1(
    raw_text: &str,
    setup_sha256: &str,
    argv: &[String],
) -> Result<JsonValue, String> {
    let _ = argv;
    let root = parse_json(raw_text)?;
    validate_exact_root_keys(&root, false)?;
    let q4_spec = parse_q4_setup(&root, false)?;
    if q4_spec.start_step != 0 || q4_spec.stop_step < 1 {
        return Err(format!(
            "$.r05_q4.window_steps: invalid window [{}, {}] for aod.markov.full_state.v1 (require [0, stop] with stop >= 1)",
            q4_spec.start_step, q4_spec.stop_step
        ));
    }
    let horizon = q4_spec.stop_step - q4_spec.start_step;

    let mut cases_out = Vec::new();
    for (cname, excl) in &q4_spec.cases_ordered {
        let (labelled, shell_counts, shell_masses, total_paths) =
            propagate_q4_exact_states(q4_spec.origin_vertex, &q4_spec.axes, horizon, *excl)?;
        let mut reachable_states = 0_i128;
        let full_states_json: Vec<JsonValue> = labelled
            .into_iter()
            .map(|(v, prev_a, cnt, m)| {
                if !cnt.is_zero() {
                    reachable_states += 1;
                }
                let axis_val = match prev_a {
                    Some(a) => JsonValue::Int(a as i128),
                    None => JsonValue::Null,
                };
                JsonValue::from_entries(vec![
                    ("count", JsonValue::from_biguint(cnt)),
                    ("incoming_axis", axis_val),
                    ("mass", JsonValue::Str(m.to_canonical_string())),
                    ("shell", JsonValue::Int(v.count_ones() as i128)),
                    ("vertex", JsonValue::Int(v as i128)),
                ])
            })
            .collect();
        let bins_json: Vec<JsonValue> = q4_spec
            .shells
            .iter()
            .map(|&sh| {
                JsonValue::from_entries(vec![
                    ("count", JsonValue::from_biguint(shell_counts[sh].clone())),
                    ("label", JsonValue::Int(sh as i128)),
                    (
                        "mass",
                        JsonValue::Str(shell_masses[sh].to_canonical_string()),
                    ),
                ])
            })
            .collect();
        cases_out.push(JsonValue::from_entries(vec![
            ("bins", JsonValue::Array(bins_json)),
            ("case", JsonValue::Str(format!("q4/{}", cname))),
            ("full_states", JsonValue::Array(full_states_json)),
            ("reachable_states", JsonValue::Int(reachable_states)),
            ("total_paths", JsonValue::from_biguint(total_paths)),
        ]));
    }

    if root.get("r07_current").is_some() {
        cases_out.extend(evaluate_current_cases(&root, false)?);
    }

    let tv4 = q4_adjacent_step_tv(q4_spec.origin_vertex, &q4_spec.axes, &q4_spec.shells, 4)?;
    let tv10 = q4_adjacent_step_tv(q4_spec.origin_vertex, &q4_spec.axes, &q4_spec.shells, 10)?;

    Ok(JsonValue::from_entries(vec![
        ("cases", JsonValue::Array(cases_out)),
        (
            "contract",
            JsonValue::Str("aod.markov.full_state.v1".to_string()),
        ),
        (
            "evidence_kind",
            JsonValue::Str("declared_finite_exact".to_string()),
        ),
        (
            "q4_memory_adjacent_step_tv",
            JsonValue::Array(vec![
                JsonValue::from_entries(vec![
                    ("step", JsonValue::Int(4)),
                    ("value", JsonValue::Str(tv4.to_canonical_string())),
                ]),
                JsonValue::from_entries(vec![
                    ("step", JsonValue::Int(10)),
                    ("value", JsonValue::Str(tv10.to_canonical_string())),
                ]),
            ]),
        ),
        ("setup_sha256", JsonValue::Str(setup_sha256.to_string())),
    ]))
}

// ============================================================================
// Type-Preserving Empirical Kernel Estimator (`aod.markov.empirical.v1`)
// ============================================================================

fn escape_json_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) <= 0x7e => {
                out.push(c);
            }
            c if (c as u32) <= 0xffff => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => {
                let v = (c as u32) - 0x10000;
                let hi = 0xd800 | ((v >> 10) & 0x3ff);
                let lo = 0xdc00 | (v & 0x3ff);
                out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
            }
        }
    }
    out.push('"');
    out
}

fn dumps_compact_ascii(val: &JsonValue) -> String {
    fn write_into(v: &JsonValue, out: &mut String) {
        match v {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(true) => out.push_str("true"),
            JsonValue::Bool(false) => out.push_str("false"),
            JsonValue::Int(n) => out.push_str(&n.to_string()),
            JsonValue::BigInt(b) => out.push_str(&b.to_string()),
            JsonValue::Str(s) => out.push_str(&escape_json_ascii(s)),
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_into(item, out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, child)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&escape_json_ascii(k));
                    out.push(':');
                    write_into(child, out);
                }
                out.push('}');
            }
        }
    }
    let mut s = String::new();
    write_into(val, &mut s);
    s
}

fn emp_contains_bool(val: &JsonValue) -> bool {
    match val {
        JsonValue::Bool(_) => true,
        JsonValue::Array(items) => items.iter().any(emp_contains_bool),
        _ => false,
    }
}

fn validate_emp_state_json_value(
    val: &JsonValue,
    path: &str,
    allow_bool: bool,
) -> Result<(), String> {
    match val {
        JsonValue::Int(_) | JsonValue::BigInt(_) => Ok(()),
        JsonValue::Bool(b) => {
            if !allow_bool {
                Err(format!(
                    "{}: boolean state {} is not permitted unless bool is declared in state_space",
                    path, b
                ))
            } else {
                Ok(())
            }
        }
        JsonValue::Str(s) => {
            if s.is_empty() {
                Err(format!("{}: state string must be non-empty", path))
            } else {
                Ok(())
            }
        }
        JsonValue::Array(items) if !items.is_empty() => {
            for (idx, item) in items.iter().enumerate() {
                validate_emp_state_json_value(item, &format!("{}[{}]", path, idx), allow_bool)?;
            }
            Ok(())
        }
        _ => Err(format!("{}: unsupported state representation", path)),
    }
}

fn canonical_emp_state_key(
    val: &JsonValue,
    path: &str,
    allow_bool: bool,
) -> Result<String, String> {
    validate_emp_state_json_value(val, path, allow_bool)?;
    Ok(dumps_compact_ascii(val))
}

#[derive(Clone, Debug)]
struct NormalizedEmpHistory {
    history_id: String,
    lineage_id: String,
    run_id: String,
    states: Vec<String>,
    record_sha256: String,
}

fn validate_emp_history_list(
    histories_val: &JsonValue,
    split_name: &str,
    declared_set: Option<&BTreeSet<String>>,
    allow_bool: bool,
) -> Result<Vec<NormalizedEmpHistory>, String> {
    let arr = histories_val
        .as_array()
        .ok_or_else(|| format!("{}: expected JSON array", split_name))?;
    if arr.is_empty() {
        return Err(format!(
            "{}: expected non-empty list of trajectory records",
            split_name
        ));
    }
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for (idx, raw) in arr.iter().enumerate() {
        let path = format!("{}[{}]", split_name, idx);
        let obj = raw
            .as_object()
            .ok_or_else(|| format!("{}: expected JSON object", path))?;
        let hid = obj
            .get("history_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("{}.history_id: expected string", path))?
            .to_string();
        if hid.is_empty() {
            return Err(format!("{}.history_id: expected non-empty string", path));
        }
        if !seen_ids.insert(hid.clone()) {
            return Err(format!("{}: duplicate history_id {:?}", split_name, hid));
        }

        let lineage_id = match obj.get("lineage_id") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("{}.lineage_id: expected string", path))?;
                if s.is_empty() {
                    return Err(format!("{}.lineage_id: expected non-empty string", path));
                }
                s.to_string()
            }
            None => hid.clone(),
        };

        let run_id = match obj.get("run_id") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("{}.run_id: expected string", path))?;
                if s.is_empty() {
                    return Err(format!("{}.run_id: expected non-empty string", path));
                }
                s.to_string()
            }
            None => lineage_id.clone(),
        };

        let window_json = match obj.get("window") {
            None | Some(JsonValue::Null) => JsonValue::Null,
            Some(w) => {
                let w_arr = w
                    .as_array()
                    .ok_or_else(|| format!("{}.window: expected [start_cut, end_cut]", path))?;
                if w_arr.len() != 2 {
                    return Err(format!("{}.window: expected [start_cut, end_cut]", path));
                }
                let w0 = w_arr[0]
                    .as_bigint()
                    .ok_or_else(|| format!("{}.window[0]: expected integer", path))?;
                let w1 = w_arr[1]
                    .as_bigint()
                    .ok_or_else(|| format!("{}.window[1]: expected integer", path))?;
                if w0 > w1 {
                    return Err(format!("{}.window: start_cut > end_cut", path));
                }
                JsonValue::Array(vec![JsonValue::from_bigint(w0), JsonValue::from_bigint(w1)])
            }
        };

        let states_arr = obj
            .get("states")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("{}.states: expected JSON array", path))?;
        if states_arr.len() < 2 {
            return Err(format!(
                "{}.states: expected ordered state sequence of length >= 2",
                path
            ));
        }
        let mut states = Vec::with_capacity(states_arr.len());
        for (s_idx, st_val) in states_arr.iter().enumerate() {
            let key = canonical_emp_state_key(
                st_val,
                &format!("{}.states[{}]", path, s_idx),
                allow_bool,
            )?;
            if let Some(dset) = declared_set {
                if !dset.contains(&key) {
                    return Err(format!(
                        "{}.states[{}]: state {:?} is outside declared state_space",
                        path, s_idx, key
                    ));
                }
            }
            states.push(key);
        }

        let canon_obj = JsonValue::from_entries(vec![
            ("history_id", JsonValue::Str(hid.clone())),
            ("lineage_id", JsonValue::Str(lineage_id.clone())),
            ("run_id", JsonValue::Str(run_id.clone())),
            (
                "states",
                JsonValue::Array(states.iter().cloned().map(JsonValue::Str).collect()),
            ),
            ("window", window_json),
        ]);
        let canon_bytes = dumps_compact_ascii(&canon_obj);
        let record_sha256 = sha256_hex(canon_bytes.as_bytes());

        out.push(NormalizedEmpHistory {
            history_id: hid,
            lineage_id,
            run_id,
            states,
            record_sha256,
        });
    }
    Ok(out)
}

fn evaluate_empirical_v1_canonical(doc: &JsonValue) -> Result<JsonValue, String> {
    let entries = doc
        .as_object()
        .ok_or("$: expected JSON object for empirical setup")?;
    let allowed: BTreeSet<&str> = BTreeSet::from([
        "train_histories",
        "held_out_histories",
        "state_space",
        "projection",
        "smoothing",
        "manufactured_rows",
    ]);
    let extra: Vec<&str> = entries
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if !extra.is_empty() {
        return Err(format!("unexpected empirical setup fields: {:?}", extra));
    }

    let projection = match entries.get("projection") {
        Some(v) => {
            let s = v.as_str().ok_or("$.projection: expected string")?;
            if s.is_empty() {
                return Err("projection must be a non-empty string".to_string());
            }
            s.to_string()
        }
        None => "identity".to_string(),
    };

    let smoothing = match entries.get("smoothing") {
        Some(v) => v.as_str().ok_or("$.smoothing: expected string")?,
        None => "none",
    };
    if smoothing != "none" {
        return Err(format!(
            "smoothing={:?} is not permitted: unvisited rows must remain 'undefined'",
            smoothing
        ));
    }

    if let Some(mrows) = entries.get("manufactured_rows") {
        match mrows {
            JsonValue::Null => {}
            JsonValue::Object(m) if m.is_empty() => {}
            _ => {
                return Err(
                    "manufactured_rows is not permitted: cannot manufacture unobserved state rows"
                        .to_string(),
                );
            }
        }
    }

    let mut ordered_states: Vec<String> = Vec::new();
    let mut declared_set: Option<BTreeSet<String>> = None;
    let mut allow_bool = false;

    if let Some(ss_val) = entries.get("state_space") {
        if *ss_val != JsonValue::Null {
            let ss_arr = ss_val.as_array().ok_or("$.state_space: expected array")?;
            if ss_arr.is_empty() {
                return Err("state_space must be a non-empty sequence when provided".to_string());
            }
            allow_bool = ss_arr.iter().any(emp_contains_bool);
            let mut dset = BTreeSet::new();
            for (idx, item) in ss_arr.iter().enumerate() {
                let key = canonical_emp_state_key(item, &format!("state_space[{}]", idx), true)?;
                if !dset.insert(key.clone()) {
                    return Err(format!(
                        "state_space: duplicate canonical state key {:?}",
                        key
                    ));
                }
                ordered_states.push(key);
            }
            declared_set = Some(dset);
        }
    }

    let train_val = entries
        .get("train_histories")
        .ok_or("$: missing required field 'train_histories'")?;
    let held_val = entries
        .get("held_out_histories")
        .ok_or("$: missing required field 'held_out_histories'")?;
    let train_norm = validate_emp_history_list(
        train_val,
        "train_histories",
        declared_set.as_ref(),
        allow_bool,
    )?;
    let held_norm = validate_emp_history_list(
        held_val,
        "held_out_histories",
        declared_set.as_ref(),
        allow_bool,
    )?;

    let train_hids: BTreeSet<String> = train_norm.iter().map(|h| h.history_id.clone()).collect();
    let held_hids: BTreeSet<String> = held_norm.iter().map(|h| h.history_id.clone()).collect();
    let shared_hids: Vec<String> = train_hids.intersection(&held_hids).cloned().collect();
    if !shared_hids.is_empty() {
        return Err(format!(
            "train/held-out history_id leakage detected: {:?}",
            shared_hids
        ));
    }

    let train_lins: BTreeSet<String> = train_norm.iter().map(|h| h.lineage_id.clone()).collect();
    let held_lins: BTreeSet<String> = held_norm.iter().map(|h| h.lineage_id.clone()).collect();
    let shared_lins: Vec<String> = train_lins.intersection(&held_lins).cloned().collect();
    if !shared_lins.is_empty() {
        return Err(format!(
            "train/held-out lineage_id leakage detected: {:?}",
            shared_lins
        ));
    }

    let train_runs: BTreeSet<String> = train_norm.iter().map(|h| h.run_id.clone()).collect();
    let held_runs: BTreeSet<String> = held_norm.iter().map(|h| h.run_id.clone()).collect();
    let shared_runs: Vec<String> = train_runs.intersection(&held_runs).cloned().collect();
    if !shared_runs.is_empty() {
        return Err(format!(
            "train/held-out run_id leakage detected: {:?}",
            shared_runs
        ));
    }

    if declared_set.is_none() {
        let mut seen = BTreeSet::new();
        for rec in train_norm.iter().chain(held_norm.iter()) {
            for st in &rec.states {
                if seen.insert(st.clone()) {
                    ordered_states.push(st.clone());
                }
            }
        }
    }

    let n_states = ordered_states.len();
    let state_idx: BTreeMap<String, usize> = ordered_states
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i))
        .collect();

    let mut train_exp = vec![0_i128; n_states];
    let mut train_trans = vec![vec![0_i128; n_states]; n_states];
    let mut total_train_transitions = 0_i128;

    for rec in &train_norm {
        for pair in rec.states.windows(2) {
            let si = state_idx[&pair[0]];
            let di = state_idx[&pair[1]];
            train_exp[si] = train_exp[si]
                .checked_add(1)
                .ok_or("empirical train exposure overflow")?;
            train_trans[si][di] = train_trans[si][di]
                .checked_add(1)
                .ok_or("empirical train transition overflow")?;
            total_train_transitions = total_train_transitions
                .checked_add(1)
                .ok_or("empirical total_train_transitions overflow")?;
        }
    }

    let mut state_rows_obj = JsonValue::obj();
    let mut train_probs: Vec<Option<Vec<BigRational>>> = vec![None; n_states];

    for (si, st) in ordered_states.iter().enumerate() {
        let exp_n = train_exp[si];
        let mut unobs = Vec::new();
        for (di, dst) in ordered_states.iter().enumerate() {
            if train_trans[si][di] == 0 {
                unobs.push(JsonValue::Str(dst.clone()));
            }
        }
        if exp_n == 0 {
            state_rows_obj.insert(
                st.clone(),
                JsonValue::from_entries(vec![
                    ("exposure_count", JsonValue::Int(0)),
                    ("state", JsonValue::Str(st.clone())),
                    ("status", JsonValue::Str("undefined".to_string())),
                    ("transition_counts", JsonValue::Object(JsonValue::obj())),
                    ("transition_masses", JsonValue::Object(JsonValue::obj())),
                    ("unobserved_transitions", JsonValue::Array(unobs)),
                ]),
            );
        } else {
            let mut probs = Vec::with_capacity(n_states);
            let mut tc_obj = JsonValue::obj();
            let mut tm_obj = JsonValue::obj();
            let exp_bu = BigUint::from_u128(exp_n as u128);
            for (di, dst) in ordered_states.iter().enumerate() {
                let cnt = train_trans[si][di];
                let p = BigRational::new(BigInt::from_i128(cnt), exp_bu.clone())?;
                if cnt > 0 {
                    tc_obj.insert(dst.clone(), JsonValue::Int(cnt));
                    tm_obj.insert(dst.clone(), JsonValue::Str(p.to_canonical_string()));
                }
                probs.push(p);
            }
            train_probs[si] = Some(probs);
            state_rows_obj.insert(
                st.clone(),
                JsonValue::from_entries(vec![
                    ("exposure_count", JsonValue::Int(exp_n)),
                    ("state", JsonValue::Str(st.clone())),
                    ("status", JsonValue::Str("supported".to_string())),
                    ("transition_counts", JsonValue::Object(tc_obj)),
                    ("transition_masses", JsonValue::Object(tm_obj)),
                    ("unobserved_transitions", JsonValue::Array(unobs)),
                ]),
            );
        }
    }

    let mut held_exp = vec![0_i128; n_states];
    let mut held_trans = vec![vec![0_i128; n_states]; n_states];
    let mut total_held_transitions = 0_i128;
    let mut supported_held_transitions = 0_i128;
    let mut undefined_held_transitions = 0_i128;
    let mut brier_losses: Vec<BigRational> = Vec::new();
    let mut encountered_undefined: BTreeSet<String> = BTreeSet::new();

    for rec in &held_norm {
        for pair in rec.states.windows(2) {
            let si = state_idx[&pair[0]];
            let di = state_idx[&pair[1]];
            held_exp[si] = held_exp[si]
                .checked_add(1)
                .ok_or("empirical held-out exposure overflow")?;
            held_trans[si][di] = held_trans[si][di]
                .checked_add(1)
                .ok_or("empirical held-out transition overflow")?;
            total_held_transitions = total_held_transitions
                .checked_add(1)
                .ok_or("empirical total_held_transitions overflow")?;
            match &train_probs[si] {
                None => {
                    undefined_held_transitions = undefined_held_transitions
                        .checked_add(1)
                        .ok_or("undefined_held_transitions overflow")?;
                    encountered_undefined.insert(pair[0].clone());
                }
                Some(row_p) => {
                    supported_held_transitions = supported_held_transitions
                        .checked_add(1)
                        .ok_or("supported_held_transitions overflow")?;
                    let mut step_loss = BigRational::zero();
                    for (k, pk) in row_p.iter().enumerate() {
                        let ind = if k == di {
                            BigRational::one()
                        } else {
                            BigRational::zero()
                        };
                        let diff = ind.sub_ref(pk);
                        step_loss = step_loss.add_ref(&diff.mul_ref(&diff));
                    }
                    brier_losses.push(step_loss);
                }
            }
        }
    }

    let half = BigRational::from_u64_ratio(1, 2)?;
    let mut per_state_obj = JsonValue::obj();
    for (si, st) in ordered_states.iter().enumerate() {
        let n_tr = train_exp[si];
        let n_ho = held_exp[si];
        let mut ho_counts = JsonValue::obj();
        for (di, dst) in ordered_states.iter().enumerate() {
            let cnt = held_trans[si][di];
            if cnt > 0 {
                ho_counts.insert(dst.clone(), JsonValue::Int(cnt));
            }
        }
        if n_tr == 0 {
            per_state_obj.insert(
                st.clone(),
                JsonValue::from_entries(vec![
                    ("held_out_exposure_count", JsonValue::Int(n_ho)),
                    ("held_out_transition_counts", JsonValue::Object(ho_counts)),
                    (
                        "max_sampling_variance_bound",
                        JsonValue::Str("undefined".to_string()),
                    ),
                    ("row_status", JsonValue::Str("undefined".to_string())),
                    ("state", JsonValue::Str(st.clone())),
                    ("train_exposure_count", JsonValue::Int(0)),
                    ("tv_residual", JsonValue::Str("undefined".to_string())),
                ]),
            );
        } else if n_ho == 0 {
            let denom = BigUint::from_u128(n_tr as u128).mul_u32(4);
            let var_b = BigRational::new(BigInt::one(), denom)?;
            per_state_obj.insert(
                st.clone(),
                JsonValue::from_entries(vec![
                    ("held_out_exposure_count", JsonValue::Int(0)),
                    (
                        "held_out_transition_counts",
                        JsonValue::Object(JsonValue::obj()),
                    ),
                    (
                        "max_sampling_variance_bound",
                        JsonValue::Str(var_b.to_canonical_string()),
                    ),
                    ("row_status", JsonValue::Str("supported".to_string())),
                    ("state", JsonValue::Str(st.clone())),
                    ("train_exposure_count", JsonValue::Int(n_tr)),
                    ("tv_residual", JsonValue::Str("undefined".to_string())),
                ]),
            );
        } else {
            let row_p = train_probs[si].as_ref().unwrap();
            let mut l1 = BigRational::zero();
            let ho_bu = BigUint::from_u128(n_ho as u128);
            for (di, pk) in row_p.iter().enumerate() {
                let ho_p = BigRational::new(BigInt::from_i128(held_trans[si][di]), ho_bu.clone())?;
                let abs_d = ho_p.sub_ref(pk).abs();
                l1 = l1.add_ref(&abs_d);
            }
            let tv_res = l1.mul_ref(&half);
            let tr_vb =
                BigRational::new(BigInt::one(), BigUint::from_u128(n_tr as u128).mul_u32(4))?;
            let ho_vb = BigRational::new(BigInt::one(), ho_bu.mul_u32(4))?;
            let var_b = tr_vb.add_ref(&ho_vb);
            per_state_obj.insert(
                st.clone(),
                JsonValue::from_entries(vec![
                    ("held_out_exposure_count", JsonValue::Int(n_ho)),
                    ("held_out_transition_counts", JsonValue::Object(ho_counts)),
                    (
                        "max_sampling_variance_bound",
                        JsonValue::Str(var_b.to_canonical_string()),
                    ),
                    ("row_status", JsonValue::Str("supported".to_string())),
                    ("state", JsonValue::Str(st.clone())),
                    ("train_exposure_count", JsonValue::Int(n_tr)),
                    ("tv_residual", JsonValue::Str(tv_res.to_canonical_string())),
                ]),
            );
        }
    }

    let (mean_brier_str, brier_var_str) = if supported_held_transitions > 0 {
        let mut sum_b = BigRational::zero();
        for b in &brier_losses {
            sum_b = sum_b.add_ref(b);
        }
        let mean_b = sum_b.checked_div(&BigRational::from_i128(supported_held_transitions))?;
        let var_s = if supported_held_transitions > 1 {
            let mut sq_sum = BigRational::zero();
            for b in &brier_losses {
                let d = b.sub_ref(&mean_b);
                sq_sum = sq_sum.add_ref(&d.mul_ref(&d));
            }
            let n_bi = BigInt::from_i128(supported_held_transitions);
            let denom = n_bi.mul_ref(&BigInt::from_i128(supported_held_transitions - 1));
            sq_sum
                .checked_div(&BigRational::from_bigint(denom))?
                .to_canonical_string()
        } else {
            "undefined".to_string()
        };
        (mean_b.to_canonical_string(), var_s)
    } else {
        ("undefined".to_string(), "undefined".to_string())
    };

    let mut train_sha_obj = JsonValue::obj();
    for h in &train_norm {
        train_sha_obj.insert(
            h.history_id.clone(),
            JsonValue::Str(h.record_sha256.clone()),
        );
    }
    let mut held_sha_obj = JsonValue::obj();
    for h in &held_norm {
        held_sha_obj.insert(
            h.history_id.clone(),
            JsonValue::Str(h.record_sha256.clone()),
        );
    }

    Ok(JsonValue::from_entries(vec![
        (
            "contract",
            JsonValue::Str("aod.markov.empirical.v1".to_string()),
        ),
        (
            "evidence_kind",
            JsonValue::Str("trace_estimated_kernel".to_string()),
        ),
        (
            "held_out_evaluation",
            JsonValue::from_entries(vec![
                ("brier_mean_variance_estimate", JsonValue::Str(brier_var_str)),
                (
                    "encountered_undefined_states",
                    JsonValue::Array(
                        encountered_undefined.into_iter().map(JsonValue::Str).collect(),
                    ),
                ),
                ("mean_brier_loss_supported", JsonValue::Str(mean_brier_str)),
                ("per_state", JsonValue::Object(per_state_obj)),
                (
                    "supported_transitions",
                    JsonValue::Int(supported_held_transitions),
                ),
                (
                    "undefined_row_transitions",
                    JsonValue::Int(undefined_held_transitions),
                ),
            ]),
        ),
        (
            "held_out_summary",
            JsonValue::from_entries(vec![
                (
                    "history_ids",
                    JsonValue::Array(
                        held_norm
                            .iter()
                            .map(|h| JsonValue::Str(h.history_id.clone()))
                            .collect(),
                    ),
                ),
                ("history_sha256", JsonValue::Object(held_sha_obj)),
                (
                    "lineage_ids",
                    JsonValue::Array(held_lins.into_iter().map(JsonValue::Str).collect()),
                ),
                (
                    "total_transitions",
                    JsonValue::Int(total_held_transitions),
                ),
            ]),
        ),
        ("projection", JsonValue::Str(projection)),
        ("smoothing", JsonValue::Str("none".to_string())),
        ("state_rows", JsonValue::Object(state_rows_obj)),
        (
            "state_space",
            JsonValue::Array(ordered_states.into_iter().map(JsonValue::Str).collect()),
        ),
        (
            "train_summary",
            JsonValue::from_entries(vec![
                (
                    "history_ids",
                    JsonValue::Array(
                        train_norm
                            .iter()
                            .map(|h| JsonValue::Str(h.history_id.clone()))
                            .collect(),
                    ),
                ),
                ("history_sha256", JsonValue::Object(train_sha_obj)),
                (
                    "lineage_ids",
                    JsonValue::Array(train_lins.into_iter().map(JsonValue::Str).collect()),
                ),
                (
                    "total_transitions",
                    JsonValue::Int(total_train_transitions),
                ),
            ]),
        ),
        (
            "uncertainty_assumptions",
            JsonValue::Str(
                "Conditional independent multinomial transitions per supported state row; unsmoothed counts preserved; zero-exposure rows remain undefined.".to_string(),
            ),
        ),
    ]))
}

/// Encodes a memory-depth history window into a collision-free, type-preserving key
/// (preventing `["a,b", "c"]` vs `["a", "b,c"]` delimiter collisions and `"1"` vs `1` type aliasing).
fn encode_typed_state_token(v: &JsonValue, support_kind: &str) -> Result<String, String> {
    match (support_kind, v) {
        ("int", JsonValue::Int(n)) => Ok(format!("i:{}", n)),
        ("int", JsonValue::BigInt(b)) => Ok(format!("i:{}", b)),
        ("str", JsonValue::Str(s)) => Ok(format!("s:{}:{}", s.len(), s)),
        (expected, actual) => Err(format!(
            "state token {:?} violates declared support type '{}'",
            actual, expected
        )),
    }
}

fn encode_history_key(tokens: &[String]) -> String {
    let mut out = format!("k={}|", tokens.len());
    for t in tokens {
        out.push_str(&format!("{}#{}|", t.len(), t));
    }
    out
}

fn evaluate_empirical_v1_legacy_support_type(
    root: &JsonValue,
    setup_sha256: &str,
    argv: &[String],
) -> Result<JsonValue, String> {
    let support_type = root
        .get("support_type")
        .and_then(JsonValue::as_str)
        .ok_or("empirical setup missing 'support_type' ('int' or 'str')")?;
    if !matches!(support_type, "int" | "str") {
        return Err(format!(
            "unsupported empirical support_type '{}'",
            support_type
        ));
    }
    let support_arr = root
        .get("support")
        .and_then(JsonValue::as_array)
        .ok_or("empirical setup missing 'support' array")?;
    if support_arr.is_empty() {
        return Err("empirical support must be non-empty".to_string());
    }
    let mut allowed_tokens = BTreeSet::new();
    let mut ordered_support = Vec::new();
    for item in support_arr {
        let tok = encode_typed_state_token(item, support_type)?;
        if !allowed_tokens.insert(tok.clone()) {
            return Err("duplicate element in empirical support".to_string());
        }
        ordered_support.push((tok, item.clone()));
    }

    let memory_depth = root
        .get("memory_depth")
        .and_then(JsonValue::as_int)
        .unwrap_or(1);
    if !(1..=8).contains(&memory_depth) {
        return Err("empirical memory_depth must be in 1..=8".to_string());
    }
    let depth = memory_depth as usize;

    let train_arr = root
        .get("train_histories")
        .and_then(JsonValue::as_array)
        .ok_or("empirical setup missing 'train_histories'")?;
    let held_arr = root
        .get("held_out_histories")
        .and_then(JsonValue::as_array)
        .ok_or("empirical setup missing 'held_out_histories'")?;

    let mut train_ids = BTreeSet::new();
    let mut row_counts: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    let mut row_exposure: BTreeMap<String, i128> = BTreeMap::new();

    for h in train_arr {
        let hid = h
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or("train history missing string 'id'")?;
        if !train_ids.insert(hid.to_string()) {
            return Err(format!("duplicate train history ID '{}'", hid));
        }
        let evs = h
            .get("events")
            .and_then(JsonValue::as_array)
            .ok_or("train history missing 'events' array")?;
        let mut encoded = Vec::with_capacity(evs.len());
        for ev in evs {
            let t = encode_typed_state_token(ev, support_type)?;
            if !allowed_tokens.contains(&t) {
                return Err(format!(
                    "train history '{}' contains out-of-support state",
                    hid
                ));
            }
            encoded.push(t);
        }
        if encoded.len() > depth {
            for i in depth..encoded.len() {
                let key = encode_history_key(&encoded[i - depth..i]);
                let nxt = encoded[i].clone();
                let exp_e = row_exposure.entry(key.clone()).or_insert(0);
                *exp_e = exp_e
                    .checked_add(1)
                    .ok_or("empirical row exposure overflow")?;
                let cnt_e = row_counts.entry(key).or_default().entry(nxt).or_insert(0);
                *cnt_e = cnt_e
                    .checked_add(1)
                    .ok_or("empirical transition count overflow")?;
            }
        }
    }

    let mut held_ids = BTreeSet::new();
    let mut held_evaluated = 0_i128;
    let mut held_unvisited = 0_i128;
    for h in held_arr {
        let hid = h
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or("held-out history missing string 'id'")?;
        if train_ids.contains(hid) {
            return Err(format!(
                "train/held-out leakage detected: history '{}' appears in both sets",
                hid
            ));
        }
        if !held_ids.insert(hid.to_string()) {
            return Err(format!("duplicate held-out history ID '{}'", hid));
        }
        let evs = h
            .get("events")
            .and_then(JsonValue::as_array)
            .ok_or("held-out history missing 'events' array")?;
        let mut encoded = Vec::with_capacity(evs.len());
        for ev in evs {
            let t = encode_typed_state_token(ev, support_type)?;
            if !allowed_tokens.contains(&t) {
                return Err(format!(
                    "held-out history '{}' contains out-of-support state",
                    hid
                ));
            }
            encoded.push(t);
        }
        if encoded.len() > depth {
            for i in depth..encoded.len() {
                let key = encode_history_key(&encoded[i - depth..i]);
                if row_exposure.get(&key).copied().unwrap_or(0) > 0 {
                    held_evaluated = held_evaluated
                        .checked_add(1)
                        .ok_or("held_evaluated count overflow")?;
                } else {
                    held_unvisited = held_unvisited
                        .checked_add(1)
                        .ok_or("held_unvisited count overflow")?;
                }
            }
        }
    }

    // Also include candidate conditioning rows explicitly listed in `query_states` so unobserved rows are reported `"undefined"`.
    if let Some(q_arr) = root.get("query_states").and_then(JsonValue::as_array) {
        for q in q_arr {
            let seq = q.as_array().ok_or("query_state must be array of states")?;
            if seq.len() != depth {
                return Err("query_state length must equal memory_depth".to_string());
            }
            let mut enc = Vec::new();
            for s in seq {
                let t = encode_typed_state_token(s, support_type)?;
                if !allowed_tokens.contains(&t) {
                    return Err("query_state contains out-of-support token".to_string());
                }
                enc.push(t);
            }
            let key = encode_history_key(&enc);
            row_exposure.entry(key).or_insert(0);
        }
    }

    let mut rows_json = Vec::new();
    for (state_key, &exposure) in &row_exposure {
        if exposure == 0 {
            rows_json.push(JsonValue::from_entries(vec![
                ("exposure", JsonValue::Int(0)),
                ("row_status", JsonValue::Str("undefined".to_string())),
                ("state_key", JsonValue::Str(state_key.clone())),
                ("transitions", JsonValue::Null),
            ]));
        } else {
            let counts = &row_counts[state_key];
            let mut sum_m = BigRational::zero();
            let mut trans_list = Vec::new();
            let exp_bu = BigUint::from_u128(exposure as u128);
            for (tok_key, raw_val) in &ordered_support {
                let cnt = counts.get(tok_key).copied().unwrap_or(0);
                let mass = BigRational::new(BigInt::from_i128(cnt), exp_bu.clone())?;
                sum_m = sum_m.add_ref(&mass);
                trans_list.push(JsonValue::from_entries(vec![
                    ("count", JsonValue::Int(cnt)),
                    ("mass", JsonValue::Str(mass.to_canonical_string())),
                    ("target", raw_val.clone()),
                ]));
            }
            if sum_m != BigRational::one() {
                return Err("internal empirical row normalization failure".to_string());
            }
            rows_json.push(JsonValue::from_entries(vec![
                ("exposure", JsonValue::Int(exposure)),
                ("row_status", JsonValue::Str("observed".to_string())),
                ("state_key", JsonValue::Str(state_key.clone())),
                ("transitions", JsonValue::Array(trans_list)),
            ]));
        }
    }

    Ok(JsonValue::from_entries(vec![
        (
            "argv",
            JsonValue::Array(argv.iter().cloned().map(JsonValue::Str).collect()),
        ),
        (
            "contract",
            JsonValue::Str("aod.markov.empirical.v1".to_string()),
        ),
        (
            "evidence_kind",
            JsonValue::Str("trace_empirical_unsmoothed".to_string()),
        ),
        (
            "held_out_evaluated_transitions",
            JsonValue::Int(held_evaluated),
        ),
        (
            "held_out_unvisited_transitions",
            JsonValue::Int(held_unvisited),
        ),
        ("memory_depth", JsonValue::Int(memory_depth)),
        (
            "producer",
            JsonValue::Str("cicode.builtin.empirical_history_estimator.v1".to_string()),
        ),
        ("rows", JsonValue::Array(rows_json)),
        ("setup_sha256", JsonValue::Str(setup_sha256.to_string())),
        ("status", JsonValue::Str("ok".to_string())),
    ]))
}

pub fn evaluate_empirical_v1(
    raw_text: &str,
    setup_sha256: &str,
    argv: &[String],
) -> Result<JsonValue, String> {
    let root = parse_json(raw_text)?;
    if root.get("support_type").is_some() {
        evaluate_empirical_v1_legacy_support_type(&root, setup_sha256, argv)
    } else {
        evaluate_empirical_v1_canonical(&root)
    }
}

// ============================================================================
// Full-Labelled-State Comparator (`cicode compare`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct CompareRequest {
    pub setup_path: PathBuf,
    pub left_path: PathBuf,
    pub right_path: PathBuf,
    pub ci_path: Option<PathBuf>,
    pub case_name: String,
    pub output_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ProducerLaw {
    pub producer: String,
    /// Ordered map `"(<vertex>,<axis_or_null>)" -> exact BigRational mass`
    pub full_states: BTreeMap<(usize, Option<usize>), BigRational>,
    /// 5-bin Hamming shell masses `[s0, s1, s2, s3, s4]`
    pub shells: [BigRational; 5],
    /// True ONLY when the artifact explicitly declares a shell-only observable/contract with zero full-state maps.
    pub declares_shell_only: bool,
}

pub fn run_compare(req: &CompareRequest) -> Result<JsonValue, String> {
    let setup_bytes = fs::read(&req.setup_path)
        .map_err(|e| format!("failed to read setup {}: {}", req.setup_path.display(), e))?;
    let setup_text =
        std::str::from_utf8(&setup_bytes).map_err(|_| "setup file is not UTF-8".to_string())?;
    let setup_sha256 = sha256_hex(&setup_bytes);
    let setup_json = parse_json(setup_text)?;
    validate_exact_root_keys(&setup_json, false)?;
    let q4_spec = parse_q4_setup(&setup_json, false)?;
    if setup_json.get("r07_current").is_some() {
        let _ = evaluate_current_cases(&setup_json, false)?;
    }
    let setup_steps = q4_spec
        .stop_step
        .checked_sub(q4_spec.start_step)
        .ok_or("setup window_steps underflow")?;
    let setup_horizon = i128::try_from(setup_steps).map_err(|_| "setup horizon overflow")?;

    // Cross-check optional `.ci` source declaration against `--setup` before comparing producers!
    let mut source_span_info = JsonValue::Null;
    if let Some(ci_file) = &req.ci_path {
        let ci_src = fs::read_to_string(ci_file)
            .map_err(|e| format!("failed to read {}: {}", ci_file.display(), e))?;
        let reg = LexiconRegistry::with_builtins()?;
        let checked = check_source(&ci_file.to_string_lossy(), &ci_src, &reg, true);
        if !checked.rubric.is_converged() {
            return Err(format!(
                "CICode source {} failed strict check before comparison",
                ci_file.display()
            ));
        }
        let sc = checked
            .program
            .scopes
            .first()
            .ok_or("CICode source has no scope")?;
        let mut prop_line = sc.line;
        let mut prop_over_expr: Option<&Expr> = None;
        for st in &sc.steps {
            for stmt in &st.body {
                if let cicode_front::ast::Stmt::ActionChain { clauses, .. } = stmt {
                    for (_, cl) in clauses {
                        if cl.verb == "propagate" {
                            prop_line = cl.line;
                            if let Some((_, ov_e)) =
                                cl.prepositions.iter().find(|(p, _)| p == "over")
                            {
                                prop_over_expr = Some(ov_e);
                            }
                        }
                    }
                }
            }
        }
        let check_window_against_setup = |lo: i128, hi: i128, line: usize| -> Result<(), String> {
            if lo < 0 || hi < lo {
                return Err(format!(
                    "{}:{}:1: invalid source propagation window ({}, {}]: require 0 <= lo <= hi",
                    ci_file.display(),
                    line,
                    lo,
                    hi
                ));
            }
            let span = hi.checked_sub(lo).ok_or("source window span overflow")?;
            if span != setup_horizon {
                return Err(format!(
                    "{}:{}:1: source window ({}, {}] disagrees with setup window_steps [{}, {}]",
                    ci_file.display(),
                    line,
                    lo,
                    hi,
                    q4_spec.start_step,
                    q4_spec.stop_step
                ));
            }
            Ok(())
        };
        if let Some(ov_e) = prop_over_expr {
            let is_open_given = matches!(ov_e, Expr::Ident(name) if sc.givens.iter().any(|g| g.name == *name && g.default_expr.is_none()));
            if !is_open_given {
                let (lo, hi) = crate::eval_const_window_in_scope(ov_e, Some(sc), 0)
                    .map_err(|e| format!("{}:{}:1: {}", ci_file.display(), prop_line, e))?;
                check_window_against_setup(lo, hi, prop_line)?;
            }
        }
        for g in &sc.givens {
            if g.noun_type == "window" {
                if let Some(def) = &g.default_expr {
                    let (lo, hi) = crate::eval_const_window_in_scope(def, Some(sc), 0)
                        .map_err(|e| format!("{}:{}:1: {}", ci_file.display(), g.line, e))?;
                    check_window_against_setup(lo, hi, g.line)?;
                }
            } else if g.name == "origin_vertex" {
                if let Some(def) = &g.default_expr {
                    let ov = crate::eval_const_i128_in_scope(def, Some(sc), 0)
                        .map_err(|e| format!("{}:{}:1: {}", ci_file.display(), g.line, e))?;
                    if !(0..=15).contains(&ov) {
                        return Err(format!(
                            "{}:{}:1: origin_vertex {} out of Q4 range 0..=15",
                            ci_file.display(),
                            g.line,
                            ov
                        ));
                    }
                    if ov as usize != q4_spec.origin_vertex {
                        return Err(format!(
                            "{}:{}:1: source origin_vertex {} disagrees with setup origin_vertex {}",
                            ci_file.display(),
                            g.line,
                            ov,
                            q4_spec.origin_vertex
                        ));
                    }
                }
            } else if g.noun_type == "finite_model" {
                if let Some(def) = &g.default_expr {
                    let Expr::Str(tag) = def else {
                        return Err(format!(
                            "{}:{}:1: finite_model premise '{}' default must be string literal",
                            ci_file.display(),
                            g.line,
                            g.name
                        ));
                    };
                    if let Some(ov) = crate::dec_markov::parse_model_tag_origin(tag)
                        .map_err(|e| format!("{}:{}:1: {}", ci_file.display(), g.line, e))?
                    {
                        if ov as usize != q4_spec.origin_vertex {
                            return Err(format!(
                                "{}:{}:1: source model origin={} disagrees with setup origin_vertex {}",
                                ci_file.display(),
                                g.line,
                                ov,
                                q4_spec.origin_vertex
                            ));
                        }
                    }
                }
            } else if g.name == "legal_axes" || g.name == "axes" {
                if let Some(def) = &g.default_expr {
                    let xs = crate::eval_const_int_list_in_scope(def, Some(sc), 0)
                        .map_err(|e| format!("{}:{}:1: {}", ci_file.display(), g.line, e))?;
                    if xs.is_empty() {
                        return Err(format!(
                            "{}:{}:1: source '{}' must be non-empty",
                            ci_file.display(),
                            g.line,
                            g.name
                        ));
                    }
                    let mut parsed = Vec::with_capacity(xs.len());
                    for a in xs {
                        if !(0..=3).contains(&a) {
                            return Err(format!(
                                "{}:{}:1: axis {} out of 0..=3",
                                ci_file.display(),
                                g.line,
                                a
                            ));
                        }
                        if parsed.contains(&(a as usize)) {
                            return Err(format!(
                                "{}:{}:1: duplicate axis {} in '{}'",
                                ci_file.display(),
                                g.line,
                                a,
                                g.name
                            ));
                        }
                        parsed.push(a as usize);
                    }
                    if parsed != q4_spec.axes {
                        return Err(format!(
                            "{}:{}:1: source axes {:?} disagree with setup axes {:?}",
                            ci_file.display(),
                            g.line,
                            parsed,
                            q4_spec.axes
                        ));
                    }
                }
            }
        }
        source_span_info = JsonValue::from_entries(vec![
            ("column", JsonValue::Int(9)),
            (
                "file",
                JsonValue::Str(ci_file.to_string_lossy().to_string()),
            ),
            ("line", JsonValue::Int(prop_line as i128)),
            ("scope", JsonValue::Str(sc.name.clone())),
        ]);
    }

    let left = load_producer_law(
        &req.left_path,
        &req.case_name,
        &setup_sha256,
        Some(setup_steps),
    )?;
    let right = load_producer_law(
        &req.right_path,
        &req.case_name,
        &setup_sha256,
        Some(setup_steps),
    )?;

    if left.producer == right.producer {
        // Still allow comparing distinct files, while recording producer identities explicitly.
    }

    // 1. MANDATORY FULL-LABELLED-STATE COMPARISON BEFORE SHELL PROJECTION!
    // Fail closed unless BOTH inputs carry complete full-state distributions OR BOTH explicitly declare a shell-only observable with zero full-state maps!
    let mut first_state_diff: Option<JsonValue> = None;
    let full_state_checked = if !left.full_states.is_empty() && !right.full_states.is_empty() {
        if left.full_states.len() != right.full_states.len() {
            return Err(format!(
                "full-state cardinality mismatch between producers ({} vs {})",
                left.full_states.len(),
                right.full_states.len()
            ));
        }
        let mut all_keys: BTreeSet<(usize, Option<usize>)> = BTreeSet::new();
        all_keys.extend(left.full_states.keys().copied());
        all_keys.extend(right.full_states.keys().copied());
        if all_keys.len() != left.full_states.len() || all_keys.len() != right.full_states.len() {
            return Err("full-state key domain mismatch between producers".to_string());
        }
        for key in all_keys {
            let lv = &left.full_states[&key];
            let rv = &right.full_states[&key];
            if lv != rv {
                let label = match key.1 {
                    Some(a) => format!("({},{})", key.0, a),
                    None => format!("({},null)", key.0),
                };
                first_state_diff = Some(JsonValue::from_entries(vec![
                    (
                        "comparison_stage",
                        JsonValue::Str("full_labelled_state".to_string()),
                    ),
                    ("hamming_shell", JsonValue::Int(key.0.count_ones() as i128)),
                    ("label", JsonValue::Str(label)),
                    ("left_mass", JsonValue::Str(lv.to_canonical_string())),
                    ("right_mass", JsonValue::Str(rv.to_canonical_string())),
                    ("source_span", source_span_info.clone()),
                ]));
                break;
            }
        }
        true
    } else if left.declares_shell_only
        && right.declares_shell_only
        && left.full_states.is_empty()
        && right.full_states.is_empty()
    {
        false
    } else {
        return Err(
            "cannot satisfy full-state comparison: missing full-state distribution (both producers must emit complete labelled states unless both explicitly declare a shell-only contract with zero full-state maps)"
                .to_string(),
        );
    };

    // 2. Shell projection comparison (after full-state check).
    let mut first_shell_diff: Option<JsonValue> = None;
    for &sh in &q4_spec.shells {
        if left.shells[sh] != right.shells[sh] {
            first_shell_diff = Some(JsonValue::from_entries(vec![
                (
                    "comparison_stage",
                    JsonValue::Str("hamming_shell_projection".to_string()),
                ),
                ("label", JsonValue::Int(sh as i128)),
                (
                    "left_mass",
                    JsonValue::Str(left.shells[sh].to_canonical_string()),
                ),
                (
                    "right_mass",
                    JsonValue::Str(right.shells[sh].to_canonical_string()),
                ),
                ("source_span", source_span_info.clone()),
            ]));
            break;
        }
    }

    let shells_equal = first_shell_diff.is_none();
    let passed = first_state_diff.is_none() && first_shell_diff.is_none();
    let first_diff = first_state_diff.or(first_shell_diff);

    let report = JsonValue::from_entries(vec![
        ("case", JsonValue::Str(req.case_name.clone())),
        (
            "first_difference",
            first_diff.clone().unwrap_or(JsonValue::Null),
        ),
        ("full_state_checked", JsonValue::Bool(full_state_checked)),
        ("left_producer", JsonValue::Str(left.producer)),
        ("passed", JsonValue::Bool(passed)),
        ("right_producer", JsonValue::Str(right.producer)),
        ("setup_sha256", JsonValue::Str(setup_sha256)),
        ("shells_equal", JsonValue::Bool(shells_equal)),
        ("source_declaration", source_span_info),
    ]);

    if let Some(out) = &req.output_path {
        atomic_publish_files(
            Some(&req.setup_path),
            &[(
                out.clone(),
                format!("{}\n", report.to_pretty_string()).into_bytes(),
            )],
        )?;
    }

    if !passed {
        return Err(format!(
            "producer comparison failed: {}",
            first_diff.unwrap_or(JsonValue::Null).to_canonical_string()
        ));
    }
    Ok(report)
}

fn parse_state_label_str(raw: &str) -> Result<(usize, Option<usize>), String> {
    let inner = raw
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or_else(|| raw.trim());
    let (v_str, a_str) = inner
        .split_once(',')
        .ok_or_else(|| format!("malformed state key '{}'", raw))?;
    let v: usize = v_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid state vertex '{}'", v_str))?;
    if v > 15 {
        return Err(format!("state vertex {} out of 0..=15", v));
    }
    let a_trim = a_str.trim();
    let prev_a = if a_trim == "null" || a_trim == "None" {
        None
    } else {
        let a: usize = a_trim
            .parse()
            .map_err(|_| format!("invalid state incoming_axis '{}'", a_trim))?;
        if a > 3 {
            return Err(format!("state incoming_axis {} out of 0..=3", a));
        }
        Some(a)
    };
    Ok((v, prev_a))
}

fn parse_json_state_entry(s: &JsonValue) -> Result<((usize, Option<usize>), BigRational), String> {
    let key = if let Some(v_val) = s.get("vertex") {
        let v = v_val.as_int().ok_or("state 'vertex' must be integer")?;
        if !(0..=15).contains(&v) {
            return Err(format!("state vertex {} out of 0..=15", v));
        }
        if !s
            .as_object()
            .is_some_and(|m| m.contains_key("incoming_axis"))
        {
            return Err("state object with 'vertex' must include 'incoming_axis'".to_string());
        }
        let prev_a = match s.get("incoming_axis") {
            Some(JsonValue::Null) => None,
            Some(JsonValue::Int(a)) if (0..=3).contains(a) => Some(*a as usize),
            _ => return Err("state incoming_axis must be null or 0..=3".to_string()),
        };
        let parsed_key = (v as usize, prev_a);
        if let Some(st_val) = s.get("state").or_else(|| s.get("label")) {
            if let Some(st_str) = st_val.as_str() {
                if parse_state_label_str(st_str)? != parsed_key {
                    return Err(format!(
                        "state label '{}' disagrees with (vertex={}, incoming_axis={:?})",
                        st_str, v, prev_a
                    ));
                }
            }
        }
        parsed_key
    } else if let Some(st_val) = s.get("state") {
        if let Some(st_str) = st_val.as_str() {
            parse_state_label_str(st_str)?
        } else if let Some(arr) = st_val.as_array() {
            if arr.len() != 2 {
                return Err("state tuple array must have length 2".to_string());
            }
            let v = arr[0]
                .as_int()
                .ok_or("state tuple vertex must be integer")?;
            if !(0..=15).contains(&v) {
                return Err(format!("state vertex {} out of 0..=15", v));
            }
            let prev_a = match &arr[1] {
                JsonValue::Null => None,
                JsonValue::Int(a) if (0..=3).contains(a) => Some(*a as usize),
                _ => return Err("state tuple incoming_axis must be null or 0..=3".to_string()),
            };
            (v as usize, prev_a)
        } else {
            return Err("state field 'state' must be string or [vertex, axis]".to_string());
        }
    } else {
        return Err("state entry missing 'vertex' or 'state' key".to_string());
    };

    if let Some(sh_val) = s.get("shell") {
        let sh = sh_val.as_int().ok_or("state 'shell' must be integer")?;
        if sh != key.0.count_ones() as i128 {
            return Err(format!(
                "state ({}, {:?}) declares shell {}, expected Hamming weight {}",
                key.0,
                key.1,
                sh,
                key.0.count_ones()
            ));
        }
    }

    let m = BigRational::parse_relaxed(
        s.get("mass")
            .and_then(JsonValue::as_str)
            .ok_or("state missing rational mass string")?,
    )?;
    if m.is_negative() {
        return Err("negative state probability mass rejected".to_string());
    }
    Ok((key, m))
}

fn extract_shell_index_from_bin(b: &JsonValue) -> Result<usize, String> {
    let mut found: Option<i128> = None;
    for key in ["label", "shell", "bin"] {
        if let Some(val) = b.get(key) {
            let v = val
                .as_int()
                .ok_or_else(|| format!("shell bin '{}' must be integer", key))?;
            if let Some(prev) = found {
                if prev != v {
                    return Err(format!(
                        "conflicting shell index keys on bin object ({} vs {})",
                        prev, v
                    ));
                }
            }
            found = Some(v);
        }
    }
    let sh = found.ok_or("shell bin missing integer 'label', 'shell', or 'bin'")?;
    if !(0..=4).contains(&sh) {
        return Err(format!("Q4 shell index {} out of 0..=4", sh));
    }
    Ok(sh as usize)
}

fn validate_probability_law(
    full_states: &BTreeMap<(usize, Option<usize>), BigRational>,
    shells: &[BigRational; 5],
    seen_shells: &[bool; 5],
    expected_steps: Option<usize>,
    declares_shell_only: bool,
    source_desc: &str,
) -> Result<(), String> {
    if !seen_shells.iter().all(|&b| b) {
        return Err(format!(
            "{} must report all 5 Q4 Hamming shells (0..=4)",
            source_desc
        ));
    }
    let mut sum_shells = BigRational::zero();
    for (sh, m) in shells.iter().enumerate() {
        if m.is_negative() {
            return Err(format!("{} has negative mass at shell {}", source_desc, sh));
        }
        sum_shells = sum_shells.add_ref(m);
    }
    if sum_shells != BigRational::one() {
        return Err(format!(
            "{} shell masses sum to {}, expected 1",
            source_desc, sum_shells
        ));
    }

    if full_states.is_empty() {
        if !declares_shell_only {
            return Err(format!(
                "{} is missing full labelled-state distribution",
                source_desc
            ));
        }
        return Ok(());
    }

    // Enforce exact state cardinality & domain (`16` `(v, None)` states for `steps == 0`, `64` `(v, Some(a))` states for `steps > 0`).
    match expected_steps {
        Some(0) => {
            if full_states.len() != 16 {
                return Err(format!(
                    "{} has {} states for steps == 0, expected 16 (vertex, null) states",
                    source_desc,
                    full_states.len()
                ));
            }
            for v in 0..16 {
                if !full_states.contains_key(&(v, None)) {
                    return Err(format!(
                        "{} missing initial state ({}, null) for steps == 0",
                        source_desc, v
                    ));
                }
            }
        }
        Some(steps) => {
            let _ = steps;
            if full_states.len() != 64 {
                return Err(format!(
                    "{} has {} states for steps > 0, expected 64 (vertex, incoming_axis) states",
                    source_desc,
                    full_states.len()
                ));
            }
            for v in 0..16 {
                for a in 0..4 {
                    if !full_states.contains_key(&(v, Some(a))) {
                        return Err(format!(
                            "{} missing state ({}, {}) for steps > 0",
                            source_desc, v, a
                        ));
                    }
                }
            }
        }
        None => {
            let all_none =
                full_states.len() == 16 && (0..16).all(|v| full_states.contains_key(&(v, None)));
            let all_dir = full_states.len() == 64
                && (0..16).all(|v| (0..4).all(|a| full_states.contains_key(&(v, Some(a)))));
            if !all_none && !all_dir {
                return Err(format!(
                    "{} has invalid state domain/cardinality {} (expected complete 16 initial or 64 directed Q4 states)",
                    source_desc,
                    full_states.len()
                ));
            }
        }
    }

    // Enforce state non-negativity, unit sum, and exact state-to-shell projection consistency!
    let mut sum_states = BigRational::zero();
    let mut projected_shells: [BigRational; 5] = std::array::from_fn(|_| BigRational::zero());
    for (&(v, _), m) in full_states {
        if m.is_negative() {
            return Err(format!(
                "{} contains negative state probability mass",
                source_desc
            ));
        }
        sum_states = sum_states.add_ref(m);
        let h = v.count_ones() as usize;
        projected_shells[h] = projected_shells[h].add_ref(m);
    }
    if sum_states != BigRational::one() {
        return Err(format!(
            "{} full-state distribution sums to {}, expected 1",
            source_desc, sum_states
        ));
    }
    for h in 0..5 {
        if projected_shells[h] != shells[h] {
            return Err(format!(
                "{} state-to-shell projection mismatch at Hamming shell {}: states sum to {}, shell reports {}",
                source_desc, h, projected_shells[h], shells[h]
            ));
        }
    }
    Ok(())
}

fn load_producer_law(
    path: &Path,
    case_name: &str,
    expected_setup_sha: &str,
    expected_steps: Option<usize>,
) -> Result<ProducerLaw, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read producer artifact {}: {}", path.display(), e))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        let doc = parse_json(&text)?;
        if let Some(sha) = doc.get("setup_sha256").and_then(JsonValue::as_str) {
            if sha != expected_setup_sha {
                return Err(format!(
                    "producer artifact {} setup_sha256 '{}' mismatches setup '{}'",
                    path.display(),
                    sha,
                    expected_setup_sha
                ));
            }
        }
        let contract_opt = doc.get("contract").and_then(JsonValue::as_str);
        let producer = doc
            .get("producer")
            .and_then(JsonValue::as_str)
            .or(contract_opt)
            .unwrap_or("json_artifact")
            .to_string();
        let cases = doc
            .get("cases")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("{} missing 'cases' array", path.display()))?;
        let matching_cases: Vec<&JsonValue> = cases
            .iter()
            .filter(|c| c.get("case").and_then(JsonValue::as_str) == Some(case_name))
            .collect();
        if matching_cases.is_empty() {
            return Err(format!("{} missing case '{}'", path.display(), case_name));
        }
        if matching_cases.len() > 1 {
            return Err(format!(
                "{} contains duplicate case '{}'",
                path.display(),
                case_name
            ));
        }
        let target_case = matching_cases[0];

        let has_states_key = target_case.get("states").is_some();
        let has_full_states_key = target_case.get("full_states").is_some();
        if has_states_key && has_full_states_key {
            return Err(format!(
                "{} case '{}' must not specify both 'states' and 'full_states'",
                path.display(),
                case_name
            ));
        }
        let states_val_opt = target_case
            .get("states")
            .or_else(|| target_case.get("full_states"));

        let declares_shell_only = states_val_opt.is_none()
            && (contract_opt == Some("aod.markov.fixture.v1")
                || doc.get("observable_kind").and_then(JsonValue::as_str) == Some("shell_only")
                || target_case
                    .get("observable_kind")
                    .and_then(JsonValue::as_str)
                    == Some("shell_only")
                || target_case.get("shell_only").and_then(JsonValue::as_bool) == Some(true));

        let eff_steps = match target_case.get("horizon").and_then(JsonValue::as_int) {
            Some(h) => {
                if h < 0 {
                    return Err("negative case horizon".to_string());
                }
                let hu = usize::try_from(h).map_err(|_| "case horizon overflow".to_string())?;
                if let Some(exp) = expected_steps {
                    if hu != exp {
                        return Err(format!(
                            "{} case '{}' horizon {} disagrees with setup horizon {}",
                            path.display(),
                            case_name,
                            hu,
                            exp
                        ));
                    }
                }
                Some(hu)
            }
            None => expected_steps,
        };

        let mut full_states = BTreeMap::new();
        if let Some(states_val) = states_val_opt {
            if let Some(st_arr) = states_val.as_array() {
                for s in st_arr {
                    let (key, m) = parse_json_state_entry(s)?;
                    if full_states.insert(key, m).is_some() {
                        return Err(format!(
                            "duplicate state key ({}, {:?}) in {}",
                            key.0,
                            key.1,
                            path.display()
                        ));
                    }
                }
            } else if let Some(st_map) = states_val.as_object() {
                for (k_str, v_val) in st_map {
                    let key = parse_state_label_str(k_str)?;
                    let m_str = v_val
                        .as_str()
                        .ok_or("state map value must be rational mass string")?;
                    let m = BigRational::parse_relaxed(m_str)?;
                    if m.is_negative() {
                        return Err("negative state probability mass rejected".to_string());
                    }
                    if full_states.insert(key, m).is_some() {
                        return Err(format!(
                            "duplicate state key ({}, {:?}) in {}",
                            key.0,
                            key.1,
                            path.display()
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "{} case '{}' full-state field must be array or object",
                    path.display(),
                    case_name
                ));
            }
        }

        let has_shells_key = target_case.get("shells").is_some();
        let has_bins_key = target_case.get("bins").is_some();
        if has_shells_key && has_bins_key {
            return Err(format!(
                "{} case '{}' must not specify both 'shells' and 'bins'",
                path.display(),
                case_name
            ));
        }
        let bins_val = target_case
            .get("shells")
            .or_else(|| target_case.get("bins"))
            .ok_or_else(|| {
                format!(
                    "{} case '{}' missing 'shells' / 'bins' distribution",
                    path.display(),
                    case_name
                )
            })?;

        let mut shells: [BigRational; 5] = std::array::from_fn(|_| BigRational::zero());
        let mut seen_shells = [false; 5];
        if let Some(b_arr) = bins_val.as_array() {
            for b in b_arr {
                let sh = extract_shell_index_from_bin(b)?;
                if seen_shells[sh] {
                    return Err(format!(
                        "duplicate Q4 shell/bin key {} in {}",
                        sh,
                        path.display()
                    ));
                }
                let m = BigRational::parse_relaxed(
                    b.get("mass")
                        .and_then(JsonValue::as_str)
                        .ok_or("shell bin missing rational mass string")?,
                )?;
                if m.is_negative() {
                    return Err("negative shell mass rejected".to_string());
                }
                shells[sh] = m;
                seen_shells[sh] = true;
            }
            if b_arr.len() != 5 {
                return Err(format!(
                    "expected 5 Q4 shell bins in {}, got {}",
                    path.display(),
                    b_arr.len()
                ));
            }
        } else if let Some(b_map) = bins_val.as_object() {
            for (k_str, v_val) in b_map {
                let sh: usize = k_str
                    .parse()
                    .map_err(|_| format!("invalid shell key '{}'", k_str))?;
                if sh >= 5 {
                    return Err(format!("Q4 shell index {} out of 0..=4", sh));
                }
                if seen_shells[sh] {
                    return Err(format!(
                        "duplicate Q4 shell/bin key {} in {}",
                        sh,
                        path.display()
                    ));
                }
                let m = BigRational::parse_relaxed(
                    v_val
                        .as_str()
                        .ok_or("shell map value must be rational mass string")?,
                )?;
                if m.is_negative() {
                    return Err("negative shell mass rejected".to_string());
                }
                shells[sh] = m;
                seen_shells[sh] = true;
            }
        } else {
            return Err(format!(
                "{} case '{}' shells/bins must be array or object",
                path.display(),
                case_name
            ));
        }

        validate_probability_law(
            &full_states,
            &shells,
            &seen_shells,
            eff_steps,
            declares_shell_only,
            &path.display().to_string(),
        )?;

        Ok(ProducerLaw {
            producer,
            full_states,
            shells,
            declares_shell_only,
        })
    } else {
        parse_dec_markov_stdout(&text, &path.display().to_string(), expected_steps)
    }
}

fn parse_dec_markov_stdout(
    text: &str,
    source_desc: &str,
    expected_steps: Option<usize>,
) -> Result<ProducerLaw, String> {
    let mut full_states = BTreeMap::new();
    let mut shells: [BigRational; 5] = std::array::from_fn(|_| BigRational::zero());
    let mut seen_shells = [false; 5];
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("scope ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("state (") {
            let (pair, mass_str) = rest
                .split_once(") ")
                .ok_or_else(|| format!("malformed native state row: {}", line))?;
            let (v_str, a_str) = pair
                .split_once(',')
                .ok_or_else(|| format!("malformed state label: {}", pair))?;
            let v: usize = v_str
                .parse()
                .map_err(|_| format!("invalid vertex '{}'", v_str))?;
            if v > 15 {
                return Err("native vertex out of 0..=15".to_string());
            }
            let prev_a = if a_str == "null" {
                None
            } else {
                let a: usize = a_str
                    .parse()
                    .map_err(|_| format!("invalid axis '{}'", a_str))?;
                if a > 3 {
                    return Err("native axis out of 0..=3".to_string());
                }
                Some(a)
            };
            let m = BigRational::parse_relaxed(mass_str)?;
            if m.is_negative() {
                return Err("negative native state mass".to_string());
            }
            if full_states.insert((v, prev_a), m).is_some() {
                return Err(format!(
                    "duplicate native state key ({}, {:?}) in {}",
                    v, prev_a, source_desc
                ));
            }
        } else if let Some(rest) = line.strip_prefix("shell ") {
            let (h_str, mass_str) = rest
                .split_once(' ')
                .ok_or_else(|| format!("malformed native shell row: {}", line))?;
            let h: usize = h_str
                .parse()
                .map_err(|_| format!("invalid shell '{}'", h_str))?;
            if h >= 5 {
                return Err("native shell out of 0..=4".to_string());
            }
            if seen_shells[h] {
                return Err(format!(
                    "duplicate native shell key {} in {}",
                    h, source_desc
                ));
            }
            let m = BigRational::parse_relaxed(mass_str)?;
            if m.is_negative() {
                return Err("negative native shell mass".to_string());
            }
            shells[h] = m;
            seen_shells[h] = true;
        } else {
            return Err(format!(
                "unrecognized native Markov output row in {}: {}",
                source_desc, line
            ));
        }
    }

    validate_probability_law(
        &full_states,
        &shells,
        &seen_shells,
        expected_steps,
        false,
        source_desc,
    )?;

    Ok(ProducerLaw {
        producer: format!("dec_native_stdout:{}", source_desc),
        full_states,
        shells,
        declares_shell_only: false,
    })
}
