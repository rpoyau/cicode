#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use cicode_backends::{compile_scope, Target};
use cicode_core::json::{parse_json, JsonValue};
use cicode_core::lexicon::LexiconRegistry;
use cicode_engine::eval::{run_checked, RunOptions};
use cicode_engine::explain::explain_trace;
use cicode_engine::value::RuntimeValue;
use cicode_front::checker::check_source;
use cicode_front::compactor::{compact_remarks, CompactOptions};
use cicode_front::decompiler::decompile_prompt;
use cicode_front::fmt::format_program;
use cicode_front::parser::parse_source;
use cicode_graph::digest::{build_manifest, verify_frozen_baseline, CicodeManifest};
use cicode_graph::render::{to_dot, to_mermaid};
use cicode_graph::slice::{parse_unified_diff_files, slice_from_files};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }

    let code = match run_cli(&args) {
        Ok(exit_code) => exit_code,
        Err(msg) => {
            eprintln!("error: {}", msg);
            2
        }
    };
    if code != 0 {
        process::exit(code);
    }
}

fn print_help() {
    println!(
        "\
cicode — Controlled-English Deterministic Instruction Language & CI-DAG Compiler

USAGE:
    cicode <COMMAND> [OPTIONS]

COMMANDS:
    check      <file.ci> [--strict] [--json] [--lexicon-dir <dir>]
    decompile  <prompt.txt> [--json] [--lexicon-dir <dir>]
    inquire    <prompt.txt> [--json] [--lexicon-dir <dir>]
    compact    <prompt.txt> [--remark <text>]* [--answers <ans.json>] [--domain <pack>] [-o <out.ci>] [--json]
    fmt        <file.ci> [--check | --write | -o <out>] [--lexicon-dir <dir>]
    dag        <file.ci> [-o <out.json>] [--lexicon-dir <dir>]
    digest     <root_dir> [--baseline <manifest.json>] [-o <out.json>] [--strict] [--json] [--lexicon-dir <dir>]
    slice      --manifest <m.json> (--diff <p.diff> | --files <f...>) [--hops <N>] [--json]
    graph      <file.ci> [--format mermaid|dot] [-o <out>] [--lexicon-dir <dir>]
    run        <file.ci> [--inputs <in.json>] [--receipts <rec.json>] [--mock-receipts] [--json] [--lexicon-dir <dir>]
    explain    <file.ci> [--inputs <in.json>] [--receipts <rec.json>] [--mock-receipts] [--lexicon-dir <dir>]
    compile    <file.ci> --target <prompt|uow|aod-dec|mermaid|dot|dag> [-o <out>] [--lexicon-dir <dir>]
    test       <dir> [--lexicon-dir <dir>]
"
    );
}

fn load_registry(lex_dir: Option<&Path>) -> Result<LexiconRegistry, String> {
    let mut reg = LexiconRegistry::with_builtins()?;
    if let Some(dir) = lex_dir {
        reg.load_dir(dir)?;
    }
    Ok(reg)
}

fn run_cli(args: &[String]) -> Result<i32, String> {
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "check" => cmd_check(rest),
        "decompile" => cmd_decompile(rest, false),
        "inquire" => cmd_decompile(rest, true),
        "compact" => cmd_compact(rest),
        "fmt" => cmd_fmt(rest),
        "dag" => cmd_dag(rest),
        "digest" => cmd_digest(rest),
        "slice" => cmd_slice(rest),
        "graph" => cmd_graph(rest),
        "run" => cmd_run(rest, false),
        "explain" => cmd_run(rest, true),
        "compile" => cmd_compile(rest),
        "test" => cmd_test(rest),
        other => Err(format!("unknown subcommand '{}'; run `cicode --help`", other)),
    }
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut strict = false;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("check requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let path_str = file.to_string_lossy().to_string();
    let res = check_source(&path_str, &source, &reg, strict);

    if json {
        let obj = JsonValue::from_entries(vec![
            ("converged", JsonValue::Bool(res.rubric.is_converged())),
            (
                "diagnostics",
                JsonValue::Array(res.diagnostics.iter().map(|d| d.to_json()).collect()),
            ),
            (
                "graph_hashes",
                JsonValue::Array(
                    res.dags
                        .iter()
                        .map(|d| JsonValue::Str(d.graph_sha256.clone()))
                        .collect(),
                ),
            ),
            ("rubric", res.rubric.to_json()),
            ("strict", JsonValue::Bool(strict)),
            ("target", JsonValue::Str(path_str)),
        ]);
        println!("{}", obj.to_pretty_string());
    } else {
        println!(
            "CICODE CHECK: {} | mode={} | rubric=[{}] | converged={}",
            path_str,
            if strict { "STRICT" } else { "DIAGNOSTIC" },
            res.rubric.to_bitstring(),
            res.rubric.is_converged()
        );
        for d in &res.diagnostics {
            println!(
                "  [{}] {} ({}) {}:{}: {}",
                d.severity.as_str(),
                d.code,
                d.rule.code(),
                d.file,
                d.line,
                d.message
            );
            if let Some(fix) = &d.suggested_fix {
                println!("    suggestion: {}", fix);
            }
        }
        if res.diagnostics.is_empty() {
            for dag in &res.dags {
                println!(
                    "  OK scope `{}` ({} premises, {} steps, graph_sha256={})",
                    dag.scope,
                    dag.premises.len(),
                    dag.nodes.len(),
                    &dag.graph_sha256[..16]
                );
            }
        }
    }

    Ok(if res.rubric.is_converged() { 0 } else { 1 })
}

fn cmd_decompile(args: &[String], inquiries_only: bool) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("decompile/inquire requires <prompt.txt>")?;
    let prose = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let path_str = file.to_string_lossy().to_string();
    let rep = decompile_prompt(&path_str, &prose, &reg);

    if json {
        if inquiries_only {
            let obj = JsonValue::from_entries(vec![
                (
                    "inquiries",
                    JsonValue::Array(rep.inquiries.iter().map(|t| t.to_json()).collect()),
                ),
                ("rubric", rep.rubric.to_json()),
                ("schema", JsonValue::Str("cicode.inquiries.v1".to_string())),
                ("source_file", JsonValue::Str(path_str)),
            ]);
            println!("{}", obj.to_pretty_string());
        } else {
            println!("{}", rep.to_json().to_pretty_string());
        }
    } else if inquiries_only {
        println!(
            "CICODE INQUIRY GATE: {} | rubric=[{}] | {} ticket(s)",
            path_str,
            rep.rubric.to_bitstring(),
            rep.inquiries.len()
        );
        for t in &rep.inquiries {
            println!(
                "  [{} | {} | {}] line {} trigger='{}': {}",
                t.id,
                t.rung.as_str(),
                t.rule.code(),
                t.line,
                t.trigger,
                t.question
            );
            println!("    required_form: {}", t.required_form);
        }
    } else {
        println!(
            "CICODE DECOMPILER: {} | rubric=[{}] | {} diagnostic(s) | {} liability(ies) | {} inquiry(ies)",
            path_str,
            rep.rubric.to_bitstring(),
            rep.diagnostics.len(),
            rep.liabilities.len(),
            rep.inquiries.len()
        );
        for l in &rep.liabilities {
            println!("  LIABILITY [{}] line {} '{}': {}", l.kind.as_str(), l.line, l.term, l.mitigation);
        }
        for t in &rep.inquiries {
            println!("  INQUIRY [{} | {}]: {}", t.id, t.rung.as_str(), t.question);
        }
        println!("\n--- Suggested Controlled-English Skeleton ---\n{}", rep.suggested_cicode_skeleton);
    }

    Ok(if rep.rubric.is_converged() { 0 } else { 1 })
}

fn cmd_fmt(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut check_only = false;
    let mut write_in_place = false;
    let mut output: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check_only = true,
            "--write" => write_in_place = true,
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("fmt requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let (prog, diags) = parse_source(&file.to_string_lossy(), &source, &reg);
    if diags.iter().any(|d| d.severity.is_blocking()) {
        for d in diags {
            eprintln!("error: {}:{}: {}", d.file, d.line, d.message);
        }
        return Ok(1);
    }
    let formatted = format_program(&prog);
    if check_only {
        if formatted == source {
            return Ok(0);
        }
        eprintln!("fmt --check failed: {} is not canonically formatted", file.display());
        return Ok(1);
    }
    if write_in_place {
        fs::write(&file, &formatted).map_err(|e| format!("failed to write {}: {}", file.display(), e))?;
    } else if let Some(out) = output {
        fs::write(&out, &formatted).map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    } else {
        print!("{}", formatted);
    }
    Ok(0)
}

fn cmd_dag(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("dag requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let res = check_source(&file.to_string_lossy(), &source, &reg, true);
    if !res.rubric.is_converged() {
        for d in &res.diagnostics {
            eprintln!("error [{}]: {}:{}: {}", d.code, d.file, d.line, d.message);
        }
        return Ok(1);
    }
    let dag = res.dags.first().ok_or("no scope found")?;
    let payload = dag.to_json().to_pretty_string();
    if let Some(out) = output {
        fs::write(&out, format!("{}\n", payload))
            .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    } else {
        println!("{}", payload);
    }
    Ok(0)
}

fn cmd_digest(args: &[String]) -> Result<i32, String> {
    let mut root = PathBuf::from(".");
    let mut baseline: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut strict = false;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--baseline" => {
                i += 1;
                baseline = Some(PathBuf::from(args.get(i).ok_or("--baseline requires path")?));
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--strict" => strict = true,
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => root = PathBuf::from(s),
        }
        i += 1;
    }

    let reg = load_registry(lex_dir.as_deref())?;
    let mut manifest = build_manifest(&root, &reg, strict)?;
    if let Some(base_path) = baseline {
        let base_str = fs::read_to_string(&base_path)
            .map_err(|e| format!("failed to read baseline {}: {}", base_path.display(), e))?;
        let base_manifest = CicodeManifest::from_json_str(&base_str)?;
        manifest.frozen_violations = verify_frozen_baseline(&base_manifest, &manifest);
    }

    let rendered = manifest.to_json().to_pretty_string();
    if let Some(out) = output {
        fs::write(&out, format!("{}\n", rendered))
            .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    } else if json {
        println!("{}", rendered);
    } else {
        println!(
            "CICODE-DIGEST: {} file(s), {} edge(s), {} firewall violation(s), {} frozen violation(s)",
            manifest.files.len(),
            manifest.edges.len(),
            manifest.firewall_violations.len(),
            manifest.frozen_violations.len()
        );
        for v in &manifest.firewall_violations {
            println!("  FAIL {}:{} [{}] {}", v.file, v.line, v.code, v.message);
        }
        for v in &manifest.frozen_violations {
            println!("  FROZEN GUARD: {}", v);
        }
    }

    if !manifest.firewall_violations.is_empty() || !manifest.frozen_violations.is_empty() {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn cmd_slice(args: &[String]) -> Result<i32, String> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut diff_path: Option<PathBuf> = None;
    let mut files: Vec<String> = Vec::new();
    let mut hops: usize = 2;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" | "-m" => {
                i += 1;
                manifest_path = Some(PathBuf::from(args.get(i).ok_or("--manifest requires path")?));
            }
            "--diff" | "-d" => {
                i += 1;
                diff_path = Some(PathBuf::from(args.get(i).ok_or("--diff requires path")?));
            }
            "--files" => {
                i += 1;
                while i < args.len() && !args[i].starts_with('-') {
                    files.push(args[i].clone());
                    i += 1;
                }
                continue;
            }
            "--hops" => {
                i += 1;
                hops = args
                    .get(i)
                    .ok_or("--hops requires integer")?
                    .parse()
                    .map_err(|_| "invalid --hops integer")?;
            }
            "--json" => json = true,
            other => return Err(format!("unknown slice flag '{}'", other)),
        }
        i += 1;
    }

    let manifest_path = manifest_path.ok_or("slice requires --manifest <path>")?;
    let mtext = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {}", manifest_path.display(), e))?;
    let manifest = CicodeManifest::from_json_str(&mtext)?;

    let touched = if let Some(dp) = diff_path {
        let dtext = fs::read_to_string(&dp)
            .map_err(|e| format!("failed to read {}: {}", dp.display(), e))?;
        parse_unified_diff_files(&dtext)
    } else if !files.is_empty() {
        files
    } else {
        return Err("slice requires either --diff <file> or --files <path...>".to_string());
    };

    let bundle = slice_from_files(&manifest, &touched, hops);
    if json {
        println!("{}", bundle.to_json().to_pretty_string());
    } else {
        println!(
            "CICODE-SLICE (hops={}): {} touched, {} impacted file(s), {} frozen violation(s)",
            bundle.hops,
            bundle.touched_files.len(),
            bundle.impacted_files.len(),
            bundle.frozen_violations.len()
        );
        for ex in &bundle.excerpts {
            println!(
                "  - {} ({}, lines {}-{}, {})",
                ex.file, ex.kind, ex.start_line, ex.end_line, ex.reason
            );
        }
    }
    Ok(if bundle.frozen_violations.is_empty() { 0 } else { 1 })
}

fn cmd_graph(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut format = "mermaid".to_string();
    let mut output: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                format = args.get(i).ok_or("--format requires mermaid|dot")?.clone();
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("graph requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let res = check_source(&file.to_string_lossy(), &source, &reg, true);
    if !res.rubric.is_converged() {
        return Err(format!("unconverged graph: rubric={}", res.rubric.to_bitstring()));
    }
    let dag = res.dags.first().ok_or("no scope found")?;
    let rendered = match format.as_str() {
        "mermaid" => to_mermaid(dag),
        "dot" => to_dot(dag),
        other => return Err(format!("unknown graph format '{}'", other)),
    };
    if let Some(out) = output {
        fs::write(&out, &rendered).map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    } else {
        print!("{}", rendered);
    }
    Ok(0)
}

fn load_kv_json(path: &Path) -> Result<BTreeMap<String, RuntimeValue>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    let parsed = parse_json(&text)?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        map.insert(k.clone(), RuntimeValue::from_json(v));
    }
    Ok(map)
}

fn cmd_run(args: &[String], explain_mode: bool) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut inputs_path: Option<PathBuf> = None;
    let mut receipts_path: Option<PathBuf> = None;
    let mut mock_receipts = false;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--inputs" => {
                i += 1;
                inputs_path = Some(PathBuf::from(args.get(i).ok_or("--inputs requires path")?));
            }
            "--receipts" => {
                i += 1;
                receipts_path = Some(PathBuf::from(args.get(i).ok_or("--receipts requires path")?));
            }
            "--mock-receipts" => mock_receipts = true,
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("run/explain requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let res = check_source(&file.to_string_lossy(), &source, &reg, true);
    if !res.rubric.is_converged() {
        for d in &res.diagnostics {
            eprintln!("error [{}]: {}:{}: {}", d.code, d.file, d.line, d.message);
        }
        return Ok(1);
    }

    let opts = RunOptions {
        inputs: match inputs_path {
            Some(p) => load_kv_json(&p)?,
            None => BTreeMap::new(),
        },
        receipts: match receipts_path {
            Some(p) => load_kv_json(&p)?,
            None => BTreeMap::new(),
        },
        allow_mock_receipts: mock_receipts,
    };

    let trace = run_checked(&res, &reg, &opts)?;
    let dag = res.dags.first().ok_or("no scope")?;

    if explain_mode {
        print!("{}", explain_trace(dag, &trace));
    } else if json {
        println!("{}", trace.to_json().to_pretty_string());
    } else {
        println!(
            "CICODE RUN: scope={} status={} passive_invariant={} trace_sha256={}",
            trace.scope,
            trace.status,
            trace.passive_invariance_verified,
            &trace.trace_sha256[..16]
        );
        if let Some(h) = &trace.hold_code {
            println!("  HELD: {}", h);
        } else {
            for (k, v) in &trace.emits {
                println!("  emit {} = {}", k, v);
            }
        }
    }

    Ok(if trace.status == "COMPLETED" { 0 } else { 1 })
}

fn cmd_compile(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut target_str: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" | "-t" => {
                i += 1;
                target_str = Some(args.get(i).ok_or("--target requires value")?.clone());
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("compile requires <file.ci>")?;
    let target = Target::parse(target_str.as_deref().ok_or("compile requires --target <prompt|uow|aod-dec|mermaid|dot|dag>")?)?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let res = check_source(&file.to_string_lossy(), &source, &reg, true);
    if !res.rubric.is_converged() {
        for d in &res.diagnostics {
            eprintln!("error [{}]: {}:{}: {}", d.code, d.file, d.line, d.message);
        }
        return Ok(1);
    }
    let dag = res.dags.first().ok_or("no scope")?;
    let compiled = compile_scope(dag, res.program.scopes.first(), target)?;
    if let Some(out) = output {
        fs::write(&out, &compiled)
            .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    } else {
        print!("{}", compiled);
    }
    Ok(0)
}

fn cmd_compact(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut remarks: Vec<String> = Vec::new();
    let mut answers_path: Option<PathBuf> = None;
    let mut domain: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--remark" => {
                i += 1;
                remarks.push(args.get(i).ok_or("--remark requires text")?.clone());
            }
            "--answers" => {
                i += 1;
                answers_path = Some(PathBuf::from(args.get(i).ok_or("--answers requires path")?));
            }
            "--domain" => {
                i += 1;
                domain = Some(args.get(i).ok_or("--domain requires pack name")?.clone());
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let base_prose = match &file {
        Some(p) => fs::read_to_string(p)
            .map_err(|e| format!("failed to read {}: {}", p.display(), e))?,
        None if !remarks.is_empty() => String::new(),
        None => return Err("compact requires <prompt.txt> or at least one --remark".to_string()),
    };
    let file_label = file
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "<remarks>".to_string());

    let mut answers = BTreeMap::new();
    if let Some(ap) = answers_path {
        let text = fs::read_to_string(&ap)
            .map_err(|e| format!("failed to read {}: {}", ap.display(), e))?;
        let parsed = parse_json(&text)?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| format!("{} must contain a JSON object", ap.display()))?;
        for (k, v) in obj {
            let val_str = match v {
                JsonValue::Str(s) => s.clone(),
                JsonValue::Int(n) => n.to_string(),
                JsonValue::Bool(b) => b.to_string(),
                other => other.to_canonical_string(),
            };
            answers.insert(k.clone(), val_str);
        }
    }

    let reg = load_registry(lex_dir.as_deref())?;
    let rep = compact_remarks(
        &file_label,
        &base_prose,
        &CompactOptions {
            domain,
            remarks,
            answers,
        },
        &reg,
    );

    if let (Some(out), Some(src)) = (&output, &rep.cicode_source) {
        fs::write(out, src).map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
    }

    if json {
        println!("{}", rep.to_json().to_pretty_string());
    } else if rep.is_converged() {
        println!(
            "CICODE COMPACT: CONVERGED [0xFF] domain={} graph_sha256={}",
            rep.domain,
            rep.graph_sha256.as_deref().unwrap_or("")
        );
        if output.is_none() {
            if let Some(src) = &rep.cicode_source {
                println!("\n{}", src);
            }
        }
    } else {
        println!(
            "CICODE COMPACT: {} (domain={}, rubric=[{}], {} inquiry ticket(s))",
            rep.status,
            rep.domain,
            rep.rubric.to_bitstring(),
            rep.remaining_inquiries.len()
        );
        for t in &rep.remaining_inquiries {
            println!("  [{} | {} | {}] {}: {}", t.id, t.rung.as_str(), t.rule.code(), t.trigger, t.question);
            println!("    answer_slot: {}", t.required_form);
        }
    }

    Ok(if rep.is_converged() { 0 } else { 1 })
}

fn cmd_test(args: &[String]) -> Result<i32, String> {
    let mut dir: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(args.get(i).ok_or("--lexicon-dir requires path")?));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => dir = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let dir = dir.ok_or("test requires <directory>")?;
    let reg = load_registry(lex_dir.as_deref())?;
    let mut ci_files = Vec::new();
    collect_ci_files(&dir, &mut ci_files)?;
    ci_files.sort();

    let mut passed = 0usize;
    let mut failed = 0usize;
    for path in ci_files {
        let src = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
        let expect_err = path.with_extension("expect_error");
        let res = check_source(&path.to_string_lossy(), &src, &reg, true);
        if expect_err.exists() {
            let expected_code = fs::read_to_string(&expect_err)
                .map_err(|e| format!("failed to read {}: {}", expect_err.display(), e))?
                .trim()
                .to_string();
            let hit = !res.rubric.is_converged()
                && res.diagnostics.iter().any(|d| d.code == expected_code);
            if hit {
                println!("  PASS (negative control {}) {}", expected_code, path.display());
                passed += 1;
            } else {
                println!(
                    "  FAIL (expected error '{}') {} -> rubric={} diags={:?}",
                    expected_code,
                    path.display(),
                    res.rubric.to_bitstring(),
                    res.diagnostics.iter().map(|d| &d.code).collect::<Vec<_>>()
                );
                failed += 1;
            }
        } else if res.rubric.is_converged() {
            println!("  PASS [0xFF] {}", path.display());
            passed += 1;
        } else {
            println!(
                "  FAIL [{}] {} -> {:?}",
                res.rubric.to_bitstring(),
                path.display(),
                res.diagnostics.iter().map(|d| &d.code).collect::<Vec<_>>()
            );
            failed += 1;
        }
    }

    println!("CICODE TEST SUMMARY: {} passed; {} failed", passed, failed);
    Ok(if failed == 0 { 0 } else { 1 })
}

fn collect_ci_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to read {}: {}", dir.display(), e))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_ci_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("ci") {
            out.push(path);
        }
    }
    Ok(())
}
