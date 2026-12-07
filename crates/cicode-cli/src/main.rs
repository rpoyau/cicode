#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use cicode_backends::dec_markov::MarkovLoweringParams;
use cicode_backends::jit::{
    DecAotRequest, JitAdmitRequest, JitConfig, JitSession, emit_pre_session_failure_evidence,
    paths_collide, run_dec_aot, validate_evidence_destination, validate_output_destination,
};
use cicode_backends::markov_analysis::{
    AnalyzeRequest, CompareRequest, atomic_publish_files, run_analyze, run_compare,
};
use cicode_backends::{CompileContext, Target, compile_scope_with_context};
use cicode_core::json::{JsonValue, parse_json};
use cicode_core::lexicon::LexiconRegistry;
use cicode_engine::eval::{RunOptions, run_checked};
use cicode_engine::explain::explain_trace;
use cicode_engine::value::RuntimeValue;
use cicode_front::checker::{check_source, check_source_with_base};
use cicode_front::compact_manual::{
    CompactCatalog, CompactProfileKind, attach_manual_backend_provenance, decode_utf8_located,
    expand_compact_bytes, is_compact_source,
};
use cicode_front::compactor::{CompactOptions, compact_remarks};
use cicode_front::decompiler::decompile_prompt;
use cicode_front::fmt::format_program_with_registry;
use cicode_front::parser::parse_source;
use cicode_graph::digest::{CicodeManifest, build_manifest, verify_frozen_baseline};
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
    check          <file.ci> [--strict] [--json] [--catalog <cat.json>] [--lexicon-dir <dir>]
    declare-export <file.ci> [-o <out.json>] [--lexicon-dir <dir>]
    decompile      <prompt.txt> [--json] [--lexicon-dir <dir>]
    inquire        <prompt.txt> [--json] [--lexicon-dir <dir>]
    compact        <prompt.txt> [--remark <text>]* [--answers <ans.json>] [--domain <pack>] [-o <out.ci>] [--json]
    fmt            <file.ci> [--check | --write | -o <out>] [--lexicon-dir <dir>]
    dag            <file.ci> [-o <out.json>] [--lexicon-dir <dir>]
    digest         <root_dir> [--baseline <manifest.json>] [-o <out.json>] [--strict] [--json] [--lexicon-dir <dir>]
    slice          --manifest <m.json> (--diff <p.diff> | --files <f...>) [--hops <N>] [--json]
    graph          <file.ci> [--format mermaid|dot] [-o <out>] [--lexicon-dir <dir>]
    run            <file.ci> [--backend ci-dag|dec-aot] [--dec-bin <bin>] [-I <root>] [--stage-dir <dir>] [--inputs <in.json>] [--receipts <rec.json>] [--mock-receipts] [--json] [-- <args>...]
    jit            <file.ci> [--target <t>] [--evidence <ev.jsonl>] [--cache-dir <dir>] [--dec-bin <bin>] [-I <root>] [--stage-dir <dir>] [-- <args>...]
    jit session    --plan <plan.json> [--evidence <ev.jsonl>] [--cache-dir <dir>] [--dec-bin <bin>] [-I <root>] [-o <report.json>]
    analyze        --setup <file> --contract <id> --output <file> [--markov-bin <bin>] [--receipt <file>]
    compare        --setup <file> --left <file> --right <file> [--ci <file.ci>] [--case <name>] [-o <report.json>]
    explain        <file.ci> [--inputs <in.json>] [--receipts <rec.json>] [--mock-receipts] [--lexicon-dir <dir>]
    compile        <file.ci> [--target <t>] [-o <out>] [--compact] [--catalog <cat.json>] [--source-map <map.json>] [--expanded-out <exp.ci>] [--emit-dag <dag.json>] [--setup <setup.json>] [--lexicon-dir <dir>]
    test           <dir> [--lexicon-dir <dir>]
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

fn load_catalog(cat_path: Option<&Path>) -> Result<CompactCatalog, String> {
    if let Some(p) = cat_path {
        let text = fs::read_to_string(p)
            .map_err(|e| format!("failed to read catalog {}: {}", p.display(), e))?;
        CompactCatalog::from_json_str(&text)
    } else {
        Ok(CompactCatalog::builtin_manuals())
    }
}

fn run_cli(args: &[String]) -> Result<i32, String> {
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "check" => cmd_check(rest),
        "declare-export" => cmd_declare_export(rest),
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
        "jit" => cmd_jit(rest),
        "analyze" => cmd_analyze(rest),
        "compare" => cmd_compare(rest),
        "test" => cmd_test(rest),
        other => Err(format!(
            "unknown subcommand '{}'; run `cicode --help`",
            other
        )),
    }
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut strict = false;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;
    let mut cat_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--json" => json = true,
            "--catalog" => {
                i += 1;
                cat_path = Some(PathBuf::from(args.get(i).ok_or("--catalog requires path")?));
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("check requires <file.ci>")?;
    let raw_bytes =
        fs::read(&file).map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let path_str = file.to_string_lossy().to_string();
    let decoded = match decode_utf8_located(&raw_bytes) {
        Ok(s) => s,
        Err(enc_err) => {
            eprintln!("{}:{}", path_str, enc_err);
            return Ok(1);
        }
    };

    let source_for_check = if cat_path.is_some() && is_compact_source(&decoded) {
        let catalog = load_catalog(cat_path.as_deref())?;
        match expand_compact_bytes(&raw_bytes, &catalog) {
            Ok(exp) => exp.expanded_source,
            Err(err) => {
                eprintln!("{}:{}", path_str, err);
                return Ok(1);
            }
        }
    } else {
        decoded.to_string()
    };

    let reg = load_registry(lex_dir.as_deref())?;
    let base_dir = file.parent().filter(|p| !p.as_os_str().is_empty());
    let res = check_source_with_base(&path_str, &source_for_check, base_dir, &reg, strict);

    if json {
        let decl_exports = JsonValue::Object(res.exported_declarations.clone());
        let decl_imports = JsonValue::Object(res.imported_declarations.clone());
        let obj = JsonValue::from_entries(vec![
            ("converged", JsonValue::Bool(res.rubric.is_converged())),
            (
                "diagnostics",
                JsonValue::Array(res.diagnostics.iter().map(|d| d.to_json()).collect()),
            ),
            ("exported_declarations", decl_exports),
            (
                "graph_hashes",
                JsonValue::Array(
                    res.dags
                        .iter()
                        .map(|d| JsonValue::Str(d.graph_sha256.clone()))
                        .collect(),
                ),
            ),
            ("imported_declarations", decl_imports),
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
            for (decl_id, decl_json) in &res.exported_declarations {
                let sha = decl_json
                    .get("declaration_sha256")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                println!(
                    "  OK declaration `{}` (declaration_sha256={})",
                    decl_id,
                    &sha[..sha.len().min(16)]
                );
            }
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

fn cmd_declare_export(args: &[String]) -> Result<i32, String> {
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("declare-export requires <file.ci>")?;
    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let base_dir = file.parent().filter(|p| !p.as_os_str().is_empty());
    let res = check_source_with_base(&file.to_string_lossy(), &source, base_dir, &reg, true);
    if !res.rubric.is_converged() {
        for d in &res.diagnostics {
            eprintln!("error [{}]: {}:{}: {}", d.code, d.file, d.line, d.message);
        }
        return Ok(1);
    }
    if res.exported_declarations.is_empty() {
        eprintln!(
            "error: {} contains no top-level `declaration <id> version <n>:` export",
            file.display()
        );
        return Ok(1);
    }

    let payload_val = if res.exported_declarations.len() == 1 {
        res.exported_declarations
            .values()
            .next()
            .cloned()
            .unwrap_or(JsonValue::Null)
    } else {
        JsonValue::Object(res.exported_declarations)
    };
    let rendered = format!("{}\n", payload_val.to_pretty_string());
    if let Some(out) = output {
        atomic_publish_files(Some(&file), &[(out, rendered.into_bytes())])?;
    } else {
        print!("{}", rendered);
    }
    Ok(0)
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
            println!(
                "  LIABILITY [{}] line {} '{}': {}",
                l.kind.as_str(),
                l.line,
                l.term,
                l.mitigation
            );
        }
        for t in &rep.inquiries {
            println!("  INQUIRY [{} | {}]: {}", t.id, t.rung.as_str(), t.question);
        }
        println!(
            "\n--- Suggested Controlled-English Skeleton ---\n{}",
            rep.suggested_cicode_skeleton
        );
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
    let formatted = format_program_with_registry(&prog, &reg);
    if check_only {
        if formatted == source {
            return Ok(0);
        }
        eprintln!(
            "fmt --check failed: {} is not canonically formatted",
            file.display()
        );
        return Ok(1);
    }
    if write_in_place {
        fs::write(&file, &formatted)
            .map_err(|e| format!("failed to write {}: {}", file.display(), e))?;
    } else if let Some(out) = output {
        fs::write(&out, &formatted)
            .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
                baseline = Some(PathBuf::from(
                    args.get(i).ok_or("--baseline requires path")?,
                ));
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--strict" => strict = true,
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
                manifest_path = Some(PathBuf::from(
                    args.get(i).ok_or("--manifest requires path")?,
                ));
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
    Ok(if bundle.frozen_violations.is_empty() {
        0
    } else {
        1
    })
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
        return Err(format!(
            "unconverged graph: rubric={}",
            res.rubric.to_bitstring()
        ));
    }
    let dag = res.dags.first().ok_or("no scope found")?;
    let rendered = match format.as_str() {
        "mermaid" => to_mermaid(dag),
        "dot" => to_dot(dag),
        other => return Err(format!("unknown graph format '{}'", other)),
    };
    if let Some(out) = output {
        fs::write(&out, &rendered)
            .map_err(|e| format!("failed to write {}: {}", out.display(), e))?;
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
    let mut backend = "ci-dag".to_string();
    let mut target_str: Option<String> = None;
    let mut dec_bin: Option<PathBuf> = None;
    let mut aod_root: Option<PathBuf> = None;
    let mut stage_dir: Option<PathBuf> = None;
    let mut cat_path: Option<PathBuf> = None;
    let mut setup_path: Option<PathBuf> = None;
    let mut receipt_out: Option<PathBuf> = None;
    let mut inputs_path: Option<PathBuf> = None;
    let mut receipts_path: Option<PathBuf> = None;
    let mut mock_receipts = false;
    let mut json = false;
    let mut lex_dir: Option<PathBuf> = None;
    let mut forwarded_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                forwarded_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--backend" => {
                i += 1;
                backend = args
                    .get(i)
                    .ok_or("--backend requires ci-dag|dec-aot")?
                    .clone();
            }
            "--target" | "-t" => {
                i += 1;
                target_str = Some(args.get(i).ok_or("--target requires value")?.clone());
            }
            "--dec-bin" => {
                i += 1;
                dec_bin = Some(PathBuf::from(args.get(i).ok_or("--dec-bin requires path")?));
            }
            "-I" | "--aod-root" => {
                i += 1;
                aod_root = Some(PathBuf::from(
                    args.get(i).ok_or("-I/--aod-root requires path")?,
                ));
            }
            "--stage-dir" => {
                i += 1;
                stage_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--stage-dir requires path")?,
                ));
            }
            "--catalog" => {
                i += 1;
                cat_path = Some(PathBuf::from(args.get(i).ok_or("--catalog requires path")?));
            }
            "--setup" => {
                i += 1;
                setup_path = Some(PathBuf::from(args.get(i).ok_or("--setup requires path")?));
            }
            "--receipt-out" => {
                i += 1;
                receipt_out = Some(PathBuf::from(
                    args.get(i).ok_or("--receipt-out requires path")?,
                ));
            }
            "--inputs" => {
                i += 1;
                inputs_path = Some(PathBuf::from(args.get(i).ok_or("--inputs requires path")?));
            }
            "--receipts" => {
                i += 1;
                receipts_path = Some(PathBuf::from(
                    args.get(i).ok_or("--receipts requires path")?,
                ));
            }
            "--mock-receipts" => mock_receipts = true,
            "--json" => json = true,
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("run/explain requires <file.ci>")?;

    if backend == "dec-aot" {
        if explain_mode {
            return Err("explain is only supported with --backend ci-dag".to_string());
        }
        let target = match target_str.as_deref() {
            Some(ts) => Some(Target::parse(ts)?),
            None => None,
        };
        let catalog = load_catalog(cat_path.as_deref())?;
        let res = run_dec_aot(&DecAotRequest {
            ci_path: file,
            target,
            dec_bin,
            aod_root,
            stage_dir,
            lex_dir,
            catalog,
            setup_path,
            args: forwarded_args,
            receipt_out,
        })?;
        if json {
            let out_obj = JsonValue::from_entries(vec![
                ("receipt", res.receipt),
                (
                    "stderr",
                    JsonValue::Str(String::from_utf8_lossy(&res.stderr).to_string()),
                ),
                (
                    "stdout",
                    JsonValue::Str(String::from_utf8_lossy(&res.stdout).to_string()),
                ),
            ]);
            println!("{}", out_obj.to_pretty_string());
        } else {
            use std::io::Write;
            std::io::stdout()
                .write_all(&res.stdout)
                .map_err(|e| e.to_string())?;
            if !res.stderr.is_empty() && res.exit_code != 0 {
                std::io::stderr()
                    .write_all(&res.stderr)
                    .map_err(|e| e.to_string())?;
            }
        }
        return Ok(res.exit_code);
    } else if backend != "ci-dag" {
        return Err(format!(
            "unknown --backend '{}'; expected 'ci-dag' or 'dec-aot'",
            backend
        ));
    }

    let source = fs::read_to_string(&file)
        .map_err(|e| format!("failed to read {}: {}", file.display(), e))?;
    let reg = load_registry(lex_dir.as_deref())?;
    let base_dir = file.parent().filter(|p| !p.as_os_str().is_empty());
    let res = check_source_with_base(&file.to_string_lossy(), &source, base_dir, &reg, true);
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

fn check_separate_compile_paths(input: &Path, outputs: &[Option<&Path>]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    seen.insert(resolve_key_path(input)?);
    for opt in outputs.iter().flatten() {
        let key = resolve_key_path(opt)?;
        if !seen.insert(key) {
            return Err(
                "input, D.E.C. output, source map, expanded CI and DAG need separate paths"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn resolve_key_path(p: &Path) -> Result<PathBuf, String> {
    if p.exists() {
        return fs::canonicalize(p).map_err(|e| format!("cannot resolve {}: {}", p.display(), e));
    }
    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = if parent.exists() {
        fs::canonicalize(parent)
            .map_err(|e| format!("cannot resolve {}: {}", parent.display(), e))?
    } else {
        parent.to_path_buf()
    };
    let name = p
        .file_name()
        .ok_or_else(|| format!("invalid path {}", p.display()))?;
    Ok(canon_parent.join(name))
}

fn cmd_compile(args: &[String]) -> Result<i32, String> {
    let mut file: Option<PathBuf> = None;
    let mut target_str: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;
    let mut compact_flag = false;
    let mut cat_path: Option<PathBuf> = None;
    let mut source_map_out: Option<PathBuf> = None;
    let mut expanded_out: Option<PathBuf> = None;
    let mut dag_out: Option<PathBuf> = None;
    let mut setup_path: Option<PathBuf> = None;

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
            "--compact" => compact_flag = true,
            "--catalog" => {
                i += 1;
                cat_path = Some(PathBuf::from(args.get(i).ok_or("--catalog requires path")?));
            }
            "--source-map" => {
                i += 1;
                source_map_out = Some(PathBuf::from(
                    args.get(i).ok_or("--source-map requires path")?,
                ));
            }
            "--expanded-out" | "--emit-ci" => {
                i += 1;
                expanded_out = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--expanded-out/--emit-ci requires path")?,
                ));
            }
            "--emit-dag" => {
                i += 1;
                dag_out = Some(PathBuf::from(
                    args.get(i).ok_or("--emit-dag requires path")?,
                ));
            }
            "--setup" => {
                i += 1;
                setup_path = Some(PathBuf::from(args.get(i).ok_or("--setup requires path")?));
            }
            "--cicode-cli" => {
                // Accepted for drop-in CLI compatibility with former cicode.py wrapper.
                i += 1;
                let _ = args.get(i).ok_or("--cicode-cli requires path")?;
            }
            "--lexicon-dir" => {
                i += 1;
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let file = file.ok_or("compile requires <file.ci>")?;
    if let Err(col_err) = check_separate_compile_paths(
        &file,
        &[
            output.as_deref(),
            source_map_out.as_deref(),
            expanded_out.as_deref(),
            dag_out.as_deref(),
        ],
    ) {
        eprintln!("{}: {}", file.display(), col_err);
        return Ok(1);
    }

    let raw_bytes = match fs::read(&file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}: {}", file.display(), e);
            return Ok(1);
        }
    };

    let catalog = match load_catalog(cat_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: {}", file.display(), e);
            return Ok(1);
        }
    };

    let treat_as_compact = compact_flag
        || source_map_out.is_some()
        || expanded_out.is_some()
        || match std::str::from_utf8(&raw_bytes) {
            Ok(s) => is_compact_source(s),
            Err(_) => true,
        };

    let mut maybe_expansion = None;
    let effective_source = if treat_as_compact {
        match expand_compact_bytes(&raw_bytes, &catalog) {
            Ok(exp) => {
                let s = exp.expanded_source.clone();
                maybe_expansion = Some(exp);
                s
            }
            Err(err) => {
                eprintln!("{}:{}", file.display(), err);
                return Ok(1);
            }
        }
    } else {
        match decode_utf8_located(&raw_bytes) {
            Ok(s) => s.to_string(),
            Err(err) => {
                eprintln!("{}:{}", file.display(), err);
                return Ok(1);
            }
        }
    };

    let target = match &target_str {
        Some(ts) => Target::parse(ts)?,
        None => match &maybe_expansion {
            Some(exp) => match exp.kind {
                CompactProfileKind::Manual { .. } => Target::DecNativeManual,
                CompactProfileKind::Timeline { .. } => Target::DecTimeline,
            },
            None => {
                return Err(
                    "compile requires --target <prompt|uow|aod-dec|dec-native-manual|dec-markov|dec-cadence|dec-timeline|dec-pure|mermaid|dot|dag>"
                        .to_string(),
                );
            }
        },
    };

    let reg = load_registry(lex_dir.as_deref())?;
    let base_dir = file.parent().filter(|p| !p.as_os_str().is_empty());
    let res = check_source_with_base(
        &file.to_string_lossy(),
        &effective_source,
        base_dir,
        &reg,
        true,
    );
    if !res.rubric.is_converged() {
        for d in &res.diagnostics {
            eprintln!("error [{}]: {}:{}: {}", d.code, d.file, d.line, d.message);
        }
        return Ok(1);
    }

    let dag = match res.dags.first() {
        Some(d) => d,
        None => {
            eprintln!("{}: no scope found", file.display());
            return Ok(1);
        }
    };

    if target == Target::DecNativeManual
        && (res.program.scopes.len() != 1
            || !res.program.use_scopes.is_empty()
            || !res.program.noun_defs.is_empty()
            || !matches!(res.program.use_lexicons.as_slice(), [(name, _)] if name == "core"))
    {
        eprintln!(
            "{}: dec-native-manual requires one bound manual scope and one core lexicon",
            file.display()
        );
        return Ok(1);
    }

    let markov_params = if let Some(sp) = &setup_path {
        let st = fs::read_to_string(sp)
            .map_err(|e| format!("failed to read setup {}: {}", sp.display(), e))?;
        Some(MarkovLoweringParams::from_setup_json(&st, None)?)
    } else {
        None
    };

    let ctx = CompileContext {
        catalog: Some(&catalog),
        markov_params: markov_params.as_ref(),
        imported_declarations: &res.imported_declarations,
    };

    let compiled = match compile_scope_with_context(dag, res.program.scopes.first(), target, &ctx) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{}: {}", file.display(), err);
            return Ok(1);
        }
    };

    let dag_pretty = dag.to_json().to_pretty_string();
    let dag_bytes = dag_pretty.into_bytes();

    if let Some(exp) = &mut maybe_expansion {
        if matches!(exp.kind, CompactProfileKind::Manual { .. })
            && target == Target::DecNativeManual
        {
            if let Err(err) = attach_manual_backend_provenance(
                &mut exp.source_map,
                &dag.graph_sha256,
                &dag_bytes,
                &compiled,
            ) {
                eprintln!("{}: {}", file.display(), err);
                return Ok(1);
            }
        }
    }

    let mut pending_writes: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    if let Some(sm_path) = &source_map_out {
        let Some(exp) = &maybe_expansion else {
            eprintln!(
                "{}: --source-map requires a compact source unit",
                file.display()
            );
            return Ok(1);
        };
        pending_writes.push((
            sm_path.clone(),
            format!("{}\n", exp.source_map.to_pretty_string()).into_bytes(),
        ));
    }
    if let Some(exp_path) = &expanded_out {
        pending_writes.push((exp_path.clone(), effective_source.into_bytes()));
    }
    if let Some(d_path) = &dag_out {
        pending_writes.push((d_path.clone(), dag_bytes));
    }
    if let Some(out_path) = &output {
        pending_writes.push((out_path.clone(), compiled.clone().into_bytes()));
    }

    if !pending_writes.is_empty() {
        if let Err(err) = atomic_publish_files(Some(&file), &pending_writes) {
            eprintln!("{}: {}", file.display(), err);
            return Ok(1);
        }
    }
    if output.is_none() {
        print!("{}", compiled);
    }
    Ok(0)
}

struct PrescannedJitHints {
    evidence_path: Option<PathBuf>,
    evidence_count: usize,
    dec_bin_hint: Option<PathBuf>,
    other_paths: Vec<(&'static str, PathBuf)>,
}

fn prescan_jit_cli_hints(args: &[String], allow_double_dash: bool) -> PrescannedJitHints {
    let mut evidence_path: Option<PathBuf> = None;
    let mut evidence_count: usize = 0;
    let mut dec_bin_hint: Option<PathBuf> = None;
    let mut other_paths: Vec<(&'static str, PathBuf)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if allow_double_dash && tok == "--" {
            break;
        }
        if tok == "--evidence" {
            evidence_count += 1;
            if let Some(val) = args.get(i + 1) {
                if !(allow_double_dash && val == "--") {
                    if evidence_count == 1 {
                        evidence_path = Some(PathBuf::from(val));
                    } else {
                        evidence_path = None;
                    }
                    i += 2;
                    continue;
                }
            }
            evidence_path = None;
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--evidence=") {
            evidence_count += 1;
            if evidence_count == 1 {
                evidence_path = Some(PathBuf::from(val));
            } else {
                evidence_path = None;
            }
            i += 1;
            continue;
        }
        if tok == "--dec-bin" {
            if let Some(val) = args.get(i + 1) {
                if !(allow_double_dash && val == "--") {
                    if !val.is_empty() {
                        dec_bin_hint = Some(PathBuf::from(val));
                    }
                    other_paths.push(("--dec-bin", PathBuf::from(val)));
                    i += 2;
                    continue;
                }
            }
        } else if let Some(val) = tok.strip_prefix("--dec-bin=") {
            if !val.is_empty() {
                dec_bin_hint = Some(PathBuf::from(val));
            }
            other_paths.push(("--dec-bin", PathBuf::from(val)));
        } else if allow_double_dash && tok == "--catalog" {
            if let Some(val) = args.get(i + 1) {
                if val != "--" {
                    other_paths.push(("--catalog", PathBuf::from(val)));
                    i += 2;
                    continue;
                }
            }
        } else if let Some(val) = tok.strip_prefix("--catalog=").filter(|_| allow_double_dash) {
            other_paths.push(("--catalog", PathBuf::from(val)));
        } else if allow_double_dash && tok == "--setup" {
            if let Some(val) = args.get(i + 1) {
                if val != "--" {
                    other_paths.push(("--setup", PathBuf::from(val)));
                    i += 2;
                    continue;
                }
            }
        } else if let Some(val) = tok.strip_prefix("--setup=").filter(|_| allow_double_dash) {
            other_paths.push(("--setup", PathBuf::from(val)));
        } else if !allow_double_dash && tok == "--plan" {
            if let Some(val) = args.get(i + 1) {
                other_paths.push(("--plan", PathBuf::from(val)));
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--plan=").filter(|_| !allow_double_dash) {
            other_paths.push(("--plan", PathBuf::from(val)));
        } else if !allow_double_dash && (tok == "-o" || tok == "--output") {
            if let Some(val) = args.get(i + 1) {
                other_paths.push(("--output", PathBuf::from(val)));
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--output=").filter(|_| !allow_double_dash) {
            other_paths.push(("--output", PathBuf::from(val)));
        } else if matches!(tok, "--cache-dir" | "-I" | "--aod-root")
            || (allow_double_dash
                && matches!(
                    tok,
                    "--target" | "-t" | "--stage-dir" | "--lexicon-dir" | "--operand" | "--repeat"
                ))
        {
            if let Some(val) = args.get(i + 1) {
                if !(allow_double_dash && val == "--") {
                    i += 2;
                    continue;
                }
            }
        } else if allow_double_dash && !tok.starts_with('-') {
            other_paths.push(("<file.ci>", PathBuf::from(tok)));
        }
        i += 1;
    }
    PrescannedJitHints {
        evidence_path,
        evidence_count,
        dec_bin_hint,
        other_paths,
    }
}

fn check_prescan_evidence_guards(cmd_label: &str, hints: &PrescannedJitHints) -> Option<i32> {
    if hints.evidence_count > 1 {
        eprintln!(
            "{}: error [usage / invalid_arguments]: duplicate --evidence option is not allowed",
            cmd_label
        );
        return Some(64);
    }
    if let Some(ep) = &hints.evidence_path {
        if let Err(ev_err) = validate_evidence_destination(ep) {
            eprintln!("{}: error {}", cmd_label, ev_err);
            return Some(ev_err.exit_code);
        }
        for (role, other) in &hints.other_paths {
            if paths_collide(ep, other) {
                eprintln!(
                    "{}: error [evidence / evidence_io] (exit 73): evidence path '{}' collides with {} '{}'",
                    cmd_label,
                    ep.display(),
                    role,
                    other.display()
                );
                return Some(73);
            }
        }
    }
    None
}

fn take_flag_arg<'a>(
    args: &'a [String],
    idx: &mut usize,
    tok: &'a str,
    long_eq_prefix: Option<&str>,
    allow_double_dash: bool,
) -> Option<&'a str> {
    if let Some(pref) = long_eq_prefix {
        if let Some(rest) = tok.strip_prefix(pref) {
            return Some(rest);
        }
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .filter(|v| !(allow_double_dash && *v == "--"))
}

fn parse_jit_target(raw: &str) -> Result<Target, String> {
    let t = Target::parse(raw)?;
    if !t.is_jit_executable() {
        return Err(format!(
            "target '{}' is not a native JIT executable target",
            t.as_str()
        ));
    }
    Ok(t)
}

fn finish_pre_session_jit_error(
    cmd_label: &str,
    evidence_path: Option<&Path>,
    dec_bin_hint: Option<&Path>,
    phase: &str,
    code: &str,
    exit_code: i32,
    message: impl Into<String>,
) -> Result<i32, String> {
    let msg = message.into();
    if let Some(ep) = evidence_path {
        if let Err(ev_err) =
            emit_pre_session_failure_evidence(ep, dec_bin_hint, phase, code, exit_code, &msg)
        {
            eprintln!("{}: error {}", cmd_label, ev_err);
            return Ok(ev_err.exit_code);
        }
    }
    eprintln!("{}: error [{} / {}]: {}", cmd_label, phase, code, msg);
    Ok(exit_code)
}

fn cmd_jit(args: &[String]) -> Result<i32, String> {
    if args.first().map(String::as_str) == Some("session") {
        return cmd_jit_session(&args[1..]);
    }

    let hints = prescan_jit_cli_hints(args, true);
    if let Some(early_exit) = check_prescan_evidence_guards("cicode jit", &hints) {
        return Ok(early_exit);
    }
    let mut evidence_path = hints.evidence_path;
    let mut dec_bin = hints.dec_bin_hint;

    let mut file: Option<PathBuf> = None;
    let mut target_str: Option<String> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut aod_root: Option<PathBuf> = None;
    let mut stage_dir: Option<PathBuf> = None;
    let mut cat_path: Option<PathBuf> = None;
    let mut setup_path: Option<PathBuf> = None;
    let mut lex_dir: Option<PathBuf> = None;
    let mut operands: BTreeMap<String, String> = BTreeMap::new();
    let mut repeat_calls: usize = 1;
    let mut json = false;
    let mut forwarded_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        match tok {
            "--" => {
                forwarded_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--target" | "-t" => {
                let Some(val) = take_flag_arg(args, &mut i, tok, None, true) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--target requires value",
                    );
                };
                target_str = Some(val.to_string());
            }
            s if s.starts_with("--target=") => {
                let val = take_flag_arg(args, &mut i, tok, Some("--target="), true).unwrap_or("");
                target_str = Some(val.to_string());
            }
            "--evidence" => {
                let Some(val) = take_flag_arg(args, &mut i, tok, None, true) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--evidence requires path",
                    );
                };
                evidence_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--evidence=") => {
                let val = take_flag_arg(args, &mut i, tok, Some("--evidence="), true).unwrap_or("");
                evidence_path = Some(PathBuf::from(val));
            }
            "--cache-dir" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--cache-dir requires non-empty path",
                    );
                };
                cache_dir = Some(PathBuf::from(val));
            }
            s if s.starts_with("--cache-dir=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--cache-dir="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--cache-dir requires non-empty path",
                    );
                };
                cache_dir = Some(PathBuf::from(val));
            }
            "--dec-bin" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--dec-bin requires non-empty path",
                    );
                };
                dec_bin = Some(PathBuf::from(val));
            }
            s if s.starts_with("--dec-bin=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--dec-bin="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--dec-bin requires non-empty path",
                    );
                };
                dec_bin = Some(PathBuf::from(val));
            }
            "-I" | "--aod-root" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "-I/--aod-root requires non-empty path",
                    );
                };
                aod_root = Some(PathBuf::from(val));
            }
            s if s.starts_with("--aod-root=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--aod-root="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "-I/--aod-root requires non-empty path",
                    );
                };
                aod_root = Some(PathBuf::from(val));
            }
            "--stage-dir" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--stage-dir requires non-empty path",
                    );
                };
                stage_dir = Some(PathBuf::from(val));
            }
            s if s.starts_with("--stage-dir=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--stage-dir="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--stage-dir requires non-empty path",
                    );
                };
                stage_dir = Some(PathBuf::from(val));
            }
            "--catalog" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--catalog requires non-empty path",
                    );
                };
                cat_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--catalog=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--catalog="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--catalog requires non-empty path",
                    );
                };
                cat_path = Some(PathBuf::from(val));
            }
            "--setup" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--setup requires non-empty path",
                    );
                };
                setup_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--setup=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--setup="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--setup requires non-empty path",
                    );
                };
                setup_path = Some(PathBuf::from(val));
            }
            "--lexicon-dir" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, true).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--lexicon-dir requires non-empty path",
                    );
                };
                lex_dir = Some(PathBuf::from(val));
            }
            s if s.starts_with("--lexicon-dir=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--lexicon-dir="), true)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--lexicon-dir requires non-empty path",
                    );
                };
                lex_dir = Some(PathBuf::from(val));
            }
            "--operand" => {
                let Some(kv) = take_flag_arg(args, &mut i, tok, None, true) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--operand requires key=value",
                    );
                };
                let Some((k, v)) = kv.split_once('=').filter(|(k, _)| !k.trim().is_empty()) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        format!("invalid --operand '{}'; expected key=value", kv),
                    );
                };
                operands.insert(k.to_string(), v.to_string());
            }
            s if s.starts_with("--operand=") => {
                let kv = take_flag_arg(args, &mut i, tok, Some("--operand="), true).unwrap_or("");
                let Some((k, v)) = kv.split_once('=').filter(|(k, _)| !k.trim().is_empty()) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        format!("invalid --operand '{}'; expected key=value", kv),
                    );
                };
                operands.insert(k.to_string(), v.to_string());
            }
            "--repeat" => {
                let Some(raw_rep) = take_flag_arg(args, &mut i, tok, None, true) else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--repeat requires positive integer",
                    );
                };
                let Ok(parsed_rep) = raw_rep.parse::<usize>() else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        format!("invalid --repeat integer '{}'", raw_rep),
                    );
                };
                if parsed_rep == 0 {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--repeat must be >= 1",
                    );
                }
                repeat_calls = parsed_rep;
            }
            s if s.starts_with("--repeat=") => {
                let raw_rep =
                    take_flag_arg(args, &mut i, tok, Some("--repeat="), true).unwrap_or("");
                let Ok(parsed_rep) = raw_rep.parse::<usize>() else {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        format!("invalid --repeat integer '{}'", raw_rep),
                    );
                };
                if parsed_rep == 0 {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--repeat must be >= 1",
                    );
                }
                repeat_calls = parsed_rep;
            }
            "--json" => json = true,
            s if s.starts_with('-') => {
                return finish_pre_session_jit_error(
                    "cicode jit",
                    evidence_path.as_deref(),
                    dec_bin.as_deref(),
                    "usage",
                    "invalid_arguments",
                    64,
                    format!("unknown option '{}'", s),
                );
            }
            s => {
                if file.is_some() {
                    return finish_pre_session_jit_error(
                        "cicode jit",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        format!(
                            "unexpected extra argument '{}' (pass '--' before guest args)",
                            s
                        ),
                    );
                }
                file = Some(PathBuf::from(s));
            }
        }
        i += 1;
    }

    let Some(file) = file else {
        return finish_pre_session_jit_error(
            "cicode jit",
            evidence_path.as_deref(),
            dec_bin.as_deref(),
            "usage",
            "invalid_arguments",
            64,
            "missing <file.ci>",
        );
    };

    if let Some(ep) = &evidence_path {
        for (role, other) in [
            ("<file.ci>", Some(file.as_path())),
            ("--catalog", cat_path.as_deref()),
            ("--setup", setup_path.as_deref()),
            ("--dec-bin", dec_bin.as_deref()),
        ] {
            if let Some(op) = other {
                if paths_collide(ep, op) {
                    eprintln!(
                        "cicode jit: error [evidence / evidence_io] (exit 73): evidence path '{}' collides with {} '{}'",
                        ep.display(),
                        role,
                        op.display()
                    );
                    return Ok(73);
                }
            }
        }
    }

    let target = match target_str.as_deref() {
        Some(ts) => match parse_jit_target(ts) {
            Ok(t) => Some(t),
            Err(msg) => {
                return finish_pre_session_jit_error(
                    "cicode jit",
                    evidence_path.as_deref(),
                    dec_bin.as_deref(),
                    "admit",
                    "unsupported_target",
                    66,
                    msg,
                );
            }
        },
        None => None,
    };

    let catalog = match load_catalog(cat_path.as_deref()) {
        Ok(c) => c,
        Err(msg) => {
            return finish_pre_session_jit_error(
                "cicode jit",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                msg,
            );
        }
    };

    let mut cfg = JitConfig {
        dec_bin,
        aod_root,
        evidence_path,
        lex_dir,
        catalog,
        default_target: target,
        ..JitConfig::default()
    };
    if let Some(cd) = cache_dir {
        cfg.cache_dir = cd;
    }

    let mut session = match JitSession::open(cfg) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cicode jit: error {}", err);
            return Ok(err.exit_code);
        }
    };

    let mut admit_req = JitAdmitRequest::new(&file);
    admit_req.target = target;
    admit_req.stage_dir = stage_dir;
    admit_req.setup_path = setup_path;
    admit_req.operands = operands;

    let handle = match session.admit_with_options(&admit_req) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("cicode jit: error {}", err);
            return Ok(err.exit_code);
        }
    };

    let mut results = Vec::new();
    for _ in 0..repeat_calls {
        match session.invoke(&handle, &forwarded_args) {
            Ok(inv) => results.push(inv),
            Err(err) => {
                eprintln!("cicode jit: error {}", err);
                return Ok(err.exit_code);
            }
        }
    }

    if let Err(err) = session.close() {
        eprintln!("cicode jit: error {}", err);
        return Ok(err.exit_code);
    }

    if json {
        let calls_json: Vec<JsonValue> = results
            .iter()
            .map(|r| {
                JsonValue::from_entries(vec![
                    ("cache_status", JsonValue::Str(r.cache_status.clone())),
                    ("call_id", JsonValue::Int(r.call_id as i128)),
                    ("code_sha256", JsonValue::Str(r.code_sha256.clone())),
                    ("entry_count", JsonValue::Int(r.entry_count as i128)),
                    ("entry_symbol", JsonValue::Str(r.entry_symbol.clone())),
                    ("return_count", JsonValue::Int(r.return_count as i128)),
                    ("return_value", r.return_value.clone()),
                    (
                        "stdout",
                        JsonValue::Str(String::from_utf8_lossy(&r.stdout).to_string()),
                    ),
                    ("unit_id", JsonValue::Str(r.unit_id.clone())),
                ])
            })
            .collect();
        let summary = JsonValue::from_entries(vec![
            ("calls", JsonValue::Array(calls_json)),
            ("schema", JsonValue::Str("cicode.jit.result.v1".to_string())),
            (
                "session_id",
                JsonValue::Str(session.session_id().to_string()),
            ),
        ]);
        println!("{}", summary.to_pretty_string());
    } else {
        use std::io::Write;
        for r in &results {
            let _ = std::io::stdout().write_all(&r.stdout);
        }
    }

    Ok(0)
}

fn cmd_jit_session(args: &[String]) -> Result<i32, String> {
    let hints = prescan_jit_cli_hints(args, false);
    if let Some(early_exit) = check_prescan_evidence_guards("cicode jit session", &hints) {
        return Ok(early_exit);
    }
    let mut evidence_path = hints.evidence_path;
    let mut dec_bin = hints.dec_bin_hint;

    let mut plan_path: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut aod_root: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        match tok {
            "--plan" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, false).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--plan requires non-empty path",
                    );
                };
                plan_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--plan=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--plan="), false)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--plan requires non-empty path",
                    );
                };
                plan_path = Some(PathBuf::from(val));
            }
            "--evidence" => {
                let Some(val) = take_flag_arg(args, &mut i, tok, None, false) else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--evidence requires path",
                    );
                };
                evidence_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--evidence=") => {
                let val =
                    take_flag_arg(args, &mut i, tok, Some("--evidence="), false).unwrap_or("");
                evidence_path = Some(PathBuf::from(val));
            }
            "--cache-dir" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, false).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--cache-dir requires non-empty path",
                    );
                };
                cache_dir = Some(PathBuf::from(val));
            }
            s if s.starts_with("--cache-dir=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--cache-dir="), false)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--cache-dir requires non-empty path",
                    );
                };
                cache_dir = Some(PathBuf::from(val));
            }
            "--dec-bin" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, false).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--dec-bin requires non-empty path",
                    );
                };
                dec_bin = Some(PathBuf::from(val));
            }
            s if s.starts_with("--dec-bin=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--dec-bin="), false)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "--dec-bin requires non-empty path",
                    );
                };
                dec_bin = Some(PathBuf::from(val));
            }
            "-I" | "--aod-root" => {
                let Some(val) =
                    take_flag_arg(args, &mut i, tok, None, false).filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "-I/--aod-root requires non-empty path",
                    );
                };
                aod_root = Some(PathBuf::from(val));
            }
            s if s.starts_with("--aod-root=") => {
                let Some(val) = take_flag_arg(args, &mut i, tok, Some("--aod-root="), false)
                    .filter(|v| !v.is_empty())
                else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "-I/--aod-root requires non-empty path",
                    );
                };
                aod_root = Some(PathBuf::from(val));
            }
            "-o" | "--output" => {
                let Some(val) = take_flag_arg(args, &mut i, tok, None, false) else {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "usage",
                        "invalid_arguments",
                        64,
                        "-o requires path",
                    );
                };
                output_path = Some(PathBuf::from(val));
            }
            s if s.starts_with("--output=") => {
                let val = take_flag_arg(args, &mut i, tok, Some("--output="), false).unwrap_or("");
                output_path = Some(PathBuf::from(val));
            }
            s => {
                return finish_pre_session_jit_error(
                    "cicode jit session",
                    evidence_path.as_deref(),
                    dec_bin.as_deref(),
                    "usage",
                    "invalid_arguments",
                    64,
                    format!("unknown option '{}'", s),
                );
            }
        }
        i += 1;
    }

    let Some(plan_path) = plan_path else {
        return finish_pre_session_jit_error(
            "cicode jit session",
            evidence_path.as_deref(),
            dec_bin.as_deref(),
            "usage",
            "invalid_arguments",
            64,
            "jit session requires --plan <plan.json>",
        );
    };

    if let Some(ep) = &evidence_path {
        if paths_collide(ep, &plan_path)
            || output_path
                .as_deref()
                .is_some_and(|op| paths_collide(ep, op))
            || dec_bin.as_deref().is_some_and(|db| paths_collide(ep, db))
        {
            eprintln!(
                "cicode jit session: error [evidence / evidence_io] (exit 73): evidence path '{}' collides with another CLI path",
                ep.display()
            );
            return Ok(73);
        }
    }

    // Pre-validate `-o <output_path>` BEFORE reading/opening session so invalid `-o` emits pre-session failure!
    if let Some(out) = &output_path {
        if paths_collide(out, &plan_path) {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                format!(
                    "output report path '{}' collides with --plan '{}'",
                    out.display(),
                    plan_path.display()
                ),
            );
        }
        if let Err(msg) = validate_output_destination(out, "output report") {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                msg,
            );
        }
    }

    let plan_text = match fs::read_to_string(&plan_path) {
        Ok(t) => t,
        Err(e) => {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                format!("failed to read {}: {}", plan_path.display(), e),
            );
        }
    };
    let plan = match parse_json(&plan_text) {
        Ok(p) => p,
        Err(msg) => {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                format!("invalid plan JSON {}: {}", plan_path.display(), msg),
            );
        }
    };
    let plan_base = plan_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let Some(units_arr) = plan.get("units").and_then(JsonValue::as_array) else {
        return finish_pre_session_jit_error(
            "cicode jit session",
            evidence_path.as_deref(),
            dec_bin.as_deref(),
            "usage",
            "invalid_arguments",
            64,
            "session plan missing 'units' array",
        );
    };
    let Some(calls_arr) = plan.get("calls").and_then(JsonValue::as_array) else {
        return finish_pre_session_jit_error(
            "cicode jit session",
            evidence_path.as_deref(),
            dec_bin.as_deref(),
            "usage",
            "invalid_arguments",
            64,
            "session plan missing 'calls' array",
        );
    };
    if calls_arr.is_empty() {
        return finish_pre_session_jit_error(
            "cicode jit session",
            evidence_path.as_deref(),
            dec_bin.as_deref(),
            "usage",
            "invalid_arguments",
            64,
            "session plan 'calls' array must be non-empty",
        );
    }

    let plan_catalog_path = plan
        .get("catalog")
        .and_then(JsonValue::as_str)
        .map(|rel| resolve_plan_rel(plan_base, rel));
    if let (Some(ep), Some(cp)) = (&evidence_path, &plan_catalog_path) {
        if paths_collide(ep, cp) {
            eprintln!(
                "cicode jit session: error [evidence / evidence_io] (exit 73): evidence path '{}' collides with plan catalog '{}'",
                ep.display(),
                cp.display()
            );
            return Ok(73);
        }
    }

    let mut parsed_units: Vec<(String, JitAdmitRequest)> = Vec::with_capacity(units_arr.len());
    for u in units_arr {
        let Some(alias) = u.get("id").and_then(JsonValue::as_str) else {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                "session unit missing 'id'",
            );
        };
        let Some(file_str) = u.get("file").and_then(JsonValue::as_str) else {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                "session unit missing 'file'",
            );
        };
        let mut req = JitAdmitRequest::new(resolve_plan_rel(plan_base, file_str));
        if let Some(sd) = u.get("stage_dir").and_then(JsonValue::as_str) {
            req.stage_dir = Some(resolve_plan_rel(plan_base, sd));
        }
        if let Some(sp) = u.get("setup").and_then(JsonValue::as_str) {
            req.setup_path = Some(resolve_plan_rel(plan_base, sp));
        }
        if let Some(ep) = &evidence_path {
            if paths_collide(ep, &req.ci_path)
                || req
                    .setup_path
                    .as_deref()
                    .is_some_and(|sp| paths_collide(ep, sp))
            {
                eprintln!(
                    "cicode jit session: error [evidence / evidence_io] (exit 73): evidence path '{}' collides with plan unit input",
                    ep.display()
                );
                return Ok(73);
            }
        }
        if let Some(out) = &output_path {
            if paths_collide(out, &req.ci_path)
                || req
                    .setup_path
                    .as_deref()
                    .is_some_and(|sp| paths_collide(out, sp))
                || plan_catalog_path
                    .as_deref()
                    .is_some_and(|cp| paths_collide(out, cp))
            {
                return finish_pre_session_jit_error(
                    "cicode jit session",
                    evidence_path.as_deref(),
                    dec_bin.as_deref(),
                    "usage",
                    "invalid_arguments",
                    64,
                    format!(
                        "output report path '{}' collides with plan input file",
                        out.display()
                    ),
                );
            }
        }
        if let Some(ts) = u.get("target").and_then(JsonValue::as_str) {
            match parse_jit_target(ts) {
                Ok(t) => req.target = Some(t),
                Err(msg) => {
                    return finish_pre_session_jit_error(
                        "cicode jit session",
                        evidence_path.as_deref(),
                        dec_bin.as_deref(),
                        "admit",
                        "unsupported_target",
                        66,
                        msg,
                    );
                }
            }
        }
        if let Some(ops) = u.get("operands").and_then(JsonValue::as_object) {
            for (k, v) in ops {
                let s = match v {
                    JsonValue::Str(st) => st.clone(),
                    JsonValue::Int(n) => n.to_string(),
                    JsonValue::Bool(b) => b.to_string(),
                    other => other.to_canonical_string(),
                };
                req.operands.insert(k.clone(), s);
            }
        }
        parsed_units.push((alias.to_string(), req));
    }

    let mut parsed_calls: Vec<(String, Vec<String>)> = Vec::with_capacity(calls_arr.len());
    for c in calls_arr {
        let Some(alias) = c.get("unit").and_then(JsonValue::as_str) else {
            return finish_pre_session_jit_error(
                "cicode jit session",
                evidence_path.as_deref(),
                dec_bin.as_deref(),
                "usage",
                "invalid_arguments",
                64,
                "session call missing 'unit'",
            );
        };
        let call_args: Vec<String> = c
            .get("args")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|x| match x {
                        JsonValue::Str(s) => s.clone(),
                        JsonValue::Int(n) => n.to_string(),
                        other => other.to_canonical_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        parsed_calls.push((alias.to_string(), call_args));
    }

    let catalog = if let Some(cp) = &plan_catalog_path {
        match load_catalog(Some(cp)) {
            Ok(c) => c,
            Err(msg) => {
                return finish_pre_session_jit_error(
                    "cicode jit session",
                    evidence_path.as_deref(),
                    dec_bin.as_deref(),
                    "usage",
                    "invalid_arguments",
                    64,
                    msg,
                );
            }
        }
    } else {
        CompactCatalog::builtin_manuals()
    };

    let mut cfg = JitConfig {
        dec_bin,
        aod_root,
        evidence_path,
        catalog,
        ..JitConfig::default()
    };
    if let Some(cd) = cache_dir {
        cfg.cache_dir = cd;
    }

    let mut session = match JitSession::open(cfg) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cicode jit session: error {}", err);
            return Ok(err.exit_code);
        }
    };

    let mut handles = BTreeMap::new();
    for (alias, req) in parsed_units {
        match session.admit_with_options(&req) {
            Ok(h) => {
                handles.insert(alias, h);
            }
            Err(err) => {
                eprintln!("cicode jit session: error {}", err);
                return Ok(err.exit_code);
            }
        }
    }

    let mut call_records = Vec::new();
    for (alias, call_args) in &parsed_calls {
        let Some(handle) = handles.get(alias) else {
            let err = session.fail_invalid_handle(format!("unknown unit alias '{}'", alias));
            eprintln!("cicode jit session: error {}", err);
            return Ok(err.exit_code);
        };

        match session.invoke(handle, call_args) {
            Ok(res) => {
                call_records.push(JsonValue::from_entries(vec![
                    ("alias", JsonValue::Str(alias.clone())),
                    ("cache_status", JsonValue::Str(res.cache_status)),
                    ("call_id", JsonValue::Int(res.call_id as i128)),
                    ("code_sha256", JsonValue::Str(res.code_sha256)),
                    ("entry_count", JsonValue::Int(res.entry_count as i128)),
                    ("return_count", JsonValue::Int(res.return_count as i128)),
                    ("return_value", res.return_value),
                    (
                        "stdout",
                        JsonValue::Str(String::from_utf8_lossy(&res.stdout).to_string()),
                    ),
                    ("unit_id", JsonValue::Str(res.unit_id)),
                ]));
            }
            Err(err) => {
                eprintln!("cicode jit session: error {}", err);
                return Ok(err.exit_code);
            }
        }
    }

    let report = JsonValue::from_entries(vec![
        ("calls", JsonValue::Array(call_records)),
        (
            "schema",
            JsonValue::Str("cicode.jit.session_report.v1".to_string()),
        ),
        (
            "session_id",
            JsonValue::Str(session.session_id().to_string()),
        ),
        ("unit_count", JsonValue::Int(handles.len() as i128)),
    ]);

    if let Some(out) = &output_path {
        if let Err(write_err) = atomic_publish_files(
            Some(&plan_path),
            &[(
                out.clone(),
                format!("{}\n", report.to_pretty_string()).into_bytes(),
            )],
        ) {
            let err = session.fail_evidence_io(format!(
                "failed to publish session report {}: {}",
                out.display(),
                write_err
            ));
            eprintln!("cicode jit session: error {}", err);
            return Ok(err.exit_code);
        }
    }

    if let Err(err) = session.close() {
        eprintln!("cicode jit session: error {}", err);
        return Ok(err.exit_code);
    }

    if output_path.is_none() {
        println!("{}", report.to_pretty_string());
    }
    Ok(0)
}

fn resolve_plan_rel(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

fn cmd_analyze(args: &[String]) -> Result<i32, String> {
    let mut setup_path: Option<PathBuf> = None;
    let mut contract: Option<String> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut receipt_path: Option<PathBuf> = None;
    let mut markov_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--setup" => {
                i += 1;
                setup_path = Some(PathBuf::from(args.get(i).ok_or("--setup requires path")?));
            }
            "--contract" => {
                i += 1;
                contract = Some(args.get(i).ok_or("--contract requires id")?.clone());
            }
            "--output" | "-o" => {
                i += 1;
                output_path = Some(PathBuf::from(args.get(i).ok_or("--output requires path")?));
            }
            "--receipt" => {
                i += 1;
                receipt_path = Some(PathBuf::from(args.get(i).ok_or("--receipt requires path")?));
            }
            "--markov-bin" => {
                i += 1;
                markov_bin = Some(PathBuf::from(
                    args.get(i).ok_or("--markov-bin requires path")?,
                ));
            }
            other => return Err(format!("unknown analyze flag '{}'", other)),
        }
        i += 1;
    }

    let mut argv = vec!["cicode".to_string(), "analyze".to_string()];
    argv.extend(args.iter().cloned());

    let req = AnalyzeRequest {
        setup_path: setup_path.ok_or("analyze requires --setup <file>")?,
        contract: contract.ok_or("analyze requires --contract <id>")?,
        output_path: output_path.ok_or("analyze requires --output <file>")?,
        receipt_path,
        markov_bin,
        argv,
    };

    if let Err(err) = run_analyze(&req) {
        eprintln!("cicode analyze error: {}", err);
        return Ok(1);
    }
    Ok(0)
}

fn cmd_compare(args: &[String]) -> Result<i32, String> {
    let mut setup_path: Option<PathBuf> = None;
    let mut left_path: Option<PathBuf> = None;
    let mut right_path: Option<PathBuf> = None;
    let mut ci_path: Option<PathBuf> = None;
    let mut case_name = "q4/incoming_axis_memory".to_string();
    let mut output_path: Option<PathBuf> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--setup" => {
                i += 1;
                setup_path = Some(PathBuf::from(args.get(i).ok_or("--setup requires path")?));
            }
            "--left" => {
                i += 1;
                left_path = Some(PathBuf::from(args.get(i).ok_or("--left requires path")?));
            }
            "--right" => {
                i += 1;
                right_path = Some(PathBuf::from(args.get(i).ok_or("--right requires path")?));
            }
            "--ci" => {
                i += 1;
                ci_path = Some(PathBuf::from(args.get(i).ok_or("--ci requires path")?));
            }
            "--case" => {
                i += 1;
                case_name = args.get(i).ok_or("--case requires name")?.clone();
            }
            "-o" | "--output" => {
                i += 1;
                output_path = Some(PathBuf::from(args.get(i).ok_or("-o requires path")?));
            }
            "--json" => json = true,
            other => return Err(format!("unknown compare flag '{}'", other)),
        }
        i += 1;
    }

    let req = CompareRequest {
        setup_path: setup_path.ok_or("compare requires --setup <file>")?,
        left_path: left_path.ok_or("compare requires --left <file>")?,
        right_path: right_path.ok_or("compare requires --right <file>")?,
        ci_path,
        case_name,
        output_path,
    };

    match run_compare(&req) {
        Ok(rep) => {
            if json || req.output_path.is_none() {
                println!("{}", rep.to_pretty_string());
            }
            Ok(0)
        }
        Err(err) => {
            eprintln!("cicode compare error: {}", err);
            Ok(1)
        }
    }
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
            }
            s if s.starts_with('-') => return Err(format!("unknown flag '{}'", s)),
            s => file = Some(PathBuf::from(s)),
        }
        i += 1;
    }

    let base_prose = match &file {
        Some(p) => {
            fs::read_to_string(p).map_err(|e| format!("failed to read {}: {}", p.display(), e))?
        }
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
            println!(
                "  [{} | {} | {}] {}: {}",
                t.id,
                t.rung.as_str(),
                t.rule.code(),
                t.trigger,
                t.question
            );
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
                lex_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--lexicon-dir requires path")?,
                ));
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
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let res = check_source_with_base(&path.to_string_lossy(), &src, base_dir, &reg, true);
        if expect_err.exists() {
            let expected_code = fs::read_to_string(&expect_err)
                .map_err(|e| format!("failed to read {}: {}", expect_err.display(), e))?
                .trim()
                .to_string();
            let hit = !res.rubric.is_converged()
                && res.diagnostics.iter().any(|d| d.code == expected_code);
            if hit {
                println!(
                    "  PASS (negative control {}) {}",
                    expected_code,
                    path.display()
                );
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
    for entry in
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {}", dir.display(), e))?
    {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_ci_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("ci") {
            out.push(path);
        }
    }
    Ok(())
}
