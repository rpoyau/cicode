use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use cicode_core::dag::{ActionIr, BindingIr, CiDag, NodeIr, PremiseIr, QuarantineZoneIr, StepMode};
use cicode_core::diagnostics::{Diagnostic, RuleAnchor, Severity};
use cicode_core::json::JsonValue;
use cicode_core::lexicon::{ActiveLexicon, BannedKind, EffectClass, LexiconRegistry};
use cicode_core::rubric::CiRubric;
use cicode_core::sha256::sha256_hex;

use crate::ast::{ActionClause, BinaryOp, Expr, Program, ScopeDecl, StepDecl, Stmt, UnaryOp};
use crate::compact_manual::{CompactCatalog, expand_compact_bytes, is_compact_source};
use crate::parser::parse_source;

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub program: Program,
    pub dags: Vec<CiDag>,
    pub diagnostics: Vec<Diagnostic>,
    pub rubric: CiRubric,
    pub exported_declarations: BTreeMap<String, JsonValue>,
    pub imported_declarations: BTreeMap<String, JsonValue>,
}

#[derive(Clone, Debug)]
struct VarInfo {
    noun_type: String,
    is_foundation_null: bool,
    onto_atom: Option<OntoAtom>,
    producer_step: Option<String>,
    tainted: bool,
    quarantine_zone: Option<String>,
}

/// Parse, run all compile-time firewalls, compute the 8-bit `CiRubric`, and build canonical `CiDag`s.
pub fn check_source(
    file: &str,
    source: &str,
    registry: &LexiconRegistry,
    strict: bool,
) -> CheckResult {
    let inferred_base = Path::new(file)
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists());
    check_source_with_base(file, source, inferred_base, registry, strict)
}

pub fn check_source_with_base(
    file: &str,
    source: &str,
    base_dir: Option<&Path>,
    registry: &LexiconRegistry,
    strict: bool,
) -> CheckResult {
    // Transparently expand compact structured-English (`use manual ...` / `use timeline ...`) when passed directly.
    let mut pre_diagnostics = Vec::new();
    let effective_source_owned: Option<String> = if is_compact_source(source) {
        let cat = CompactCatalog::builtin_manuals();
        match expand_compact_bytes(source.as_bytes(), &cat) {
            Ok(exp) => Some(exp.expanded_source),
            Err(err) => {
                pre_diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: err.code.clone(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: file.to_string(),
                    line: err.line,
                    column: err.column,
                    message: err.message,
                    suggested_fix: None,
                    hoisted: false,
                });
                None
            }
        }
    } else {
        None
    };

    if !pre_diagnostics.is_empty() {
        let mut rubric = CiRubric::new();
        rubric.apply_diagnostics(&pre_diagnostics);
        return CheckResult {
            program: Program::default(),
            dags: Vec::new(),
            diagnostics: pre_diagnostics,
            rubric,
            exported_declarations: BTreeMap::new(),
            imported_declarations: BTreeMap::new(),
        };
    }

    let effective_source = effective_source_owned.as_deref().unwrap_or(source);
    let (program, diagnostics) = parse_source(file, effective_source, registry);
    let source_sha256 = sha256_hex(effective_source.as_bytes());
    check_program_with_base(
        file,
        program,
        &source_sha256,
        diagnostics,
        base_dir,
        registry,
        strict,
    )
}

pub fn check_program_with_base(
    file: &str,
    program: Program,
    source_sha256: &str,
    mut diagnostics: Vec<Diagnostic>,
    base_dir: Option<&Path>,
    registry: &LexiconRegistry,
    strict: bool,
) -> CheckResult {
    let source_sha256 = source_sha256.to_string();

    let mut requested_lex = Vec::new();
    for (name, line) in &program.use_lexicons {
        if registry.get(name).is_none() {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "UnknownLexicon".to_string(),
                rule: RuleAnchor::Ci1PremisesFixed,
                file: file.to_string(),
                line: *line,
                column: 1,
                message: format!("Unknown lexicon '{}'.", name),
                suggested_fix: Some("Use 'core', 'ci_agent', 'ci_causal', 'aod', 'markov', or load a pack via --lexicon-dir.".to_string()),
                hoisted: false,
            });
        } else {
            requested_lex.push(name.clone());
        }
    }

    let mut active = registry
        .build_active(&requested_lex)
        .unwrap_or_else(|_| registry.build_active(&[]).expect("core lexicon"));

    let mut user_nouns = Vec::new();
    for nd in &program.noun_defs {
        active.add_user_noun(nd.name.clone());
        user_nouns.push(nd.name.clone());
    }

    if program.scopes.is_empty() && program.declarations.is_empty() && diagnostics.is_empty() {
        diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: "EmptyProgram".to_string(),
            rule: RuleAnchor::Ci1PremisesFixed,
            file: file.to_string(),
            line: 1,
            column: 1,
            message: "Program declares zero scopes.".to_string(),
            suggested_fix: Some(
                "Declare at least one 'scope <name>:' or 'declaration <id> version <n>:' block."
                    .to_string(),
            ),
            hoisted: false,
        });
    }

    let mut dags = Vec::new();
    let mut exported_declarations = BTreeMap::new();
    let mut imported_declarations = BTreeMap::new();

    // Check exported declarations (`MAIN_DECLARATION`).
    for decl in &program.declarations {
        if decl.owner.repository.trim().is_empty()
            || decl.owner.commit.trim().is_empty()
            || decl.owner.tree.trim().is_empty()
            || decl.source.driver.trim().is_empty()
            || decl.source.unit.trim().is_empty()
            || decl.source.blob.trim().is_empty()
            || decl.source.sha256.trim().is_empty()
            || decl.premises.is_empty()
        {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "IncompleteDeclarationBinding".to_string(),
                rule: RuleAnchor::Ci1PremisesFixed,
                file: file.to_string(),
                line: decl.line,
                column: 1,
                message: format!(
                    "Declaration '{}' must specify non-empty owner, source (driver/unit/blob/sha256), and premises labels.",
                    decl.semantic_id
                ),
                suggested_fix: None,
                hoisted: false,
            });
        }
        let mut decl_diags = Vec::new();
        let mut dag = check_scope(
            file,
            &source_sha256,
            &decl.scope,
            &active,
            &user_nouns,
            strict,
            &mut decl_diags,
        );
        // Include foundation and declaration fingerprint into the declaration's graph identity.
        let desc = decl.to_descriptor_json(&active.pins);
        if exported_declarations.contains_key(&decl.semantic_id) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "DuplicateDeclarationId".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: decl.line,
                column: 1,
                message: format!("Duplicate declaration semantic ID '{}'.", decl.semantic_id),
                suggested_fix: None,
                hoisted: false,
            });
        } else {
            exported_declarations.insert(decl.semantic_id.clone(), desc);
        }
        diagnostics.extend(decl_diags);
        if !program.foundations.is_empty() {
            dag.lexicon_pins.insert(
                "foundation".to_string(),
                program.foundations[0].semantic_id.clone(),
            );
            dag.graph_sha256 = dag.compute_graph_sha256();
        }
        dags.push(dag);
    }

    // Resolve and verify imported declarations (`use declaration <id> from "<path>" sha256 "<hex>"`).
    let mut required_open_roles: Vec<(String, String, String)> = Vec::new();
    for ud in &program.use_declarations {
        let resolved_path = match base_dir {
            Some(b) => b.join(&ud.from_path),
            None => Path::new(&ud.from_path).to_path_buf(),
        };
        let Ok(up_text) = fs::read_to_string(&resolved_path) else {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "DeclarationNotFound".to_string(),
                rule: RuleAnchor::Ci1PremisesFixed,
                file: file.to_string(),
                line: ud.line,
                column: ud.column,
                message: format!(
                    "Cannot read imported declaration '{}' at '{}'.",
                    ud.semantic_id,
                    resolved_path.display()
                ),
                suggested_fix: None,
                hoisted: false,
            });
            continue;
        };
        let up_res = check_source_with_base(
            &resolved_path.to_string_lossy(),
            &up_text,
            resolved_path.parent(),
            registry,
            true,
        );
        if !up_res.rubric.is_converged() {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "InvalidImportedDeclaration".to_string(),
                rule: RuleAnchor::Ci8DagClosed,
                file: file.to_string(),
                line: ud.line,
                column: ud.column,
                message: format!(
                    "Upstream declaration file '{}' failed strict check.",
                    resolved_path.display()
                ),
                suggested_fix: None,
                hoisted: false,
            });
            continue;
        }
        let Some(desc) = up_res.exported_declarations.get(&ud.semantic_id) else {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "UnknownDeclarationId".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: ud.line,
                column: ud.column,
                message: format!(
                    "Upstream file '{}' does not export declaration '{}'.",
                    resolved_path.display(),
                    ud.semantic_id
                ),
                suggested_fix: None,
                hoisted: false,
            });
            continue;
        };
        let actual_sha = desc
            .get("declaration_sha256")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        if actual_sha != ud.expected_sha256 {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "DeclarationDigestMismatch".to_string(),
                rule: RuleAnchor::Ci8DagClosed,
                file: file.to_string(),
                line: ud.line,
                column: ud.column,
                message: format!(
                    "Stale or mutated declaration import '{}': expected sha256 '{}', observed '{}'.",
                    ud.semantic_id, ud.expected_sha256, actual_sha
                ),
                suggested_fix: Some(format!("Refresh pinned declaration digest to '{}'.", actual_sha)),
                hoisted: false,
            });
            continue;
        }
        if let Some(roles_arr) = desc.get("roles").and_then(JsonValue::as_array) {
            for r in roles_arr {
                if r.get("open").and_then(JsonValue::as_bool) == Some(true) {
                    if let (Some(rname), Some(rnoun)) = (
                        r.get("name").and_then(JsonValue::as_str),
                        r.get("noun_type").and_then(JsonValue::as_str),
                    ) {
                        required_open_roles.push((
                            ud.semantic_id.clone(),
                            rname.to_string(),
                            rnoun.to_string(),
                        ));
                    }
                }
            }
        }
        imported_declarations.insert(ud.semantic_id.clone(), desc.clone());
    }

    let mut seen_scopes = BTreeSet::new();
    for sc in &program.scopes {
        if !seen_scopes.insert(sc.name.clone()) {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "DuplicateScopeAnchor".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: sc.line,
                column: 1,
                message: format!("Duplicate scope name '{}'.", sc.name),
                suggested_fix: Some("Give every scope a unique identifier.".to_string()),
                hoisted: false,
            });
        }
        let mut sc_diags = Vec::new();
        let mut dag = check_scope(
            file,
            &source_sha256,
            sc,
            &active,
            &user_nouns,
            strict,
            &mut sc_diags,
        );

        // Enforce that consumer scopes importing a declaration instantiate all open roles with concrete witnesses.
        if !required_open_roles.is_empty() {
            verify_consumer_declaration_roles(file, sc, &required_open_roles, &mut sc_diags);
            for (decl_id, desc) in &imported_declarations {
                if let Some(fp) = desc.get("declaration_sha256").and_then(JsonValue::as_str) {
                    dag.lexicon_pins
                        .insert(format!("decl:{}", decl_id), fp.to_string());
                }
            }
            dag.graph_sha256 = dag.compute_graph_sha256();
        }
        if !program.foundations.is_empty() {
            dag.lexicon_pins.insert(
                "foundation".to_string(),
                program.foundations[0].semantic_id.clone(),
            );
            dag.graph_sha256 = dag.compute_graph_sha256();
        }

        diagnostics.extend(sc_diags);
        dags.push(dag);
    }

    let mut rubric = CiRubric::new();
    rubric.apply_diagnostics(&diagnostics);
    for d in &mut dags {
        d.rubric = rubric;
    }

    CheckResult {
        program,
        dags,
        diagnostics,
        rubric,
        exported_declarations,
        imported_declarations,
    }
}

fn verify_consumer_declaration_roles(
    file: &str,
    sc: &ScopeDecl,
    required_open_roles: &[(String, String, String)],
    diags: &mut Vec<Diagnostic>,
) {
    let mut provided: BTreeMap<String, (String, bool, bool)> = BTreeMap::new();
    for g in &sc.givens {
        let is_open = g.adjectives.iter().any(|a| a == "open") && g.default_expr.is_none();
        let has_witness = g.default_expr.is_some()
            && !g
                .default_expr
                .as_ref()
                .is_some_and(|e| matches!(e, Expr::Null | Expr::FoundationNull));
        provided.insert(g.name.clone(), (g.noun_type.clone(), is_open, has_witness));
    }
    for st in &sc.steps {
        let mut yielded = Vec::new();
        collect_yield_bindings(&st.body, &mut yielded);
        for (bname, bnoun) in yielded {
            provided.insert(bname, (bnoun, false, true));
        }
    }

    for (decl_id, role_name, expected_noun) in required_open_roles {
        match provided.get(role_name) {
            None => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "MissingDeclarationRole".to_string(),
                    rule: RuleAnchor::Ci1PremisesFixed,
                    file: file.to_string(),
                    line: sc.line,
                    column: 5,
                    message: format!(
                        "Scope '{}' imports '{}', which requires open role '{}' (noun '{}') to be bound to a concrete witness.",
                        sc.name, decl_id, role_name, expected_noun
                    ),
                    suggested_fix: Some(format!(
                        "Supply 'given immutable {} {} = <witness>' or yield '{}' in a step.",
                        expected_noun, role_name, role_name
                    )),
                    hoisted: false,
                });
            }
            Some((actual_noun, is_open, has_witness)) => {
                if actual_noun != expected_noun {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "AlteredDeclarationRole".to_string(),
                        rule: RuleAnchor::Ci1PremisesFixed,
                        file: file.to_string(),
                        line: sc.line,
                        column: 5,
                        message: format!(
                            "Role '{}' for declaration '{}' requires noun type '{}', found '{}'.",
                            role_name, decl_id, expected_noun, actual_noun
                        ),
                        suggested_fix: None,
                        hoisted: false,
                    });
                } else if *is_open || !*has_witness {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "UnwitnessedDeclarationRole".to_string(),
                        rule: RuleAnchor::Ci1PremisesFixed,
                        file: file.to_string(),
                        line: sc.line,
                        column: 5,
                        message: format!(
                            "Role '{}' for declaration '{}' remains open/unwitnessed at application scope '{}'.",
                            role_name, decl_id, sc.name
                        ),
                        suggested_fix: None,
                        hoisted: false,
                    });
                }
            }
        }
    }
}

fn check_scope(
    file: &str,
    source_sha256: &str,
    sc: &ScopeDecl,
    active: &ActiveLexicon,
    user_nouns: &[String],
    strict: bool,
    diags: &mut Vec<Diagnostic>,
) -> CiDag {
    let mut env: BTreeMap<String, VarInfo> = BTreeMap::new();
    let mut premises_ir = Vec::new();

    // Firewall 2 (CI1 / AF4): Midstream premise smuggling is forbidden.
    for mg in &sc.midstream_givens {
        diags.push(Diagnostic {
            severity: if strict {
                Severity::Error
            } else {
                Severity::Warning
            },
            code: "MidstreamPremiseForbidden".to_string(),
            rule: RuleAnchor::Af4NoMidstreamImports,
            file: file.to_string(),
            line: mg.line,
            column: 5,
            message: format!(
                "Midstream premise 'given {} {}' declared after steps have begun.",
                mg.noun_type, mg.name
            ),
            suggested_fix: Some(
                "Hoist all 'given' premises to the top of the scope before the first 'step'."
                    .to_string(),
            ),
            hoisted: !strict,
        });
    }

    let empty_locals: BTreeMap<String, Option<OntoAtom>> = BTreeMap::new();

    // Check upfront `given` premises.
    for g in &sc.givens {
        check_banned_word(file, &g.name, g.line, active, diags);
        check_adjectives_and_noun(file, &g.adjectives, &g.noun_type, g.line, active, diags);
        if let Some(dom) = &g.domain_expr {
            check_expr_ontology(file, dom, g.line, &env, &empty_locals, diags);
            check_expr_refs(
                file,
                dom,
                g.line,
                &env,
                active,
                None,
                None,
                &empty_locals,
                diags,
            );
        }
        let mut is_foundation_null = false;
        let mut def_oa = None;
        if let Some(def) = &g.default_expr {
            check_expr_ontology(file, def, g.line, &env, &empty_locals, diags);
            check_expr_refs(
                file,
                def,
                g.line,
                &env,
                active,
                None,
                None,
                &empty_locals,
                diags,
            );
            def_oa = classify_onto_atom(def, &env, &empty_locals);
            if matches!(g.noun_type.as_str(), "count" | "ratio")
                && def_oa.is_some_and(OntoAtom::is_non_numeric_onto_token)
            {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "OntologicalCategoryMismatch".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: file.to_string(),
                    line: g.line,
                    column: 5,
                    message: format!(
                        "Cannot bind non-numeric structural/address token to numeric '{}' premise '{}'.",
                        g.noun_type, g.name
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            if def.contains_foundation_null() {
                is_foundation_null = true;
                if g.noun_type != "foundation_identity" {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "IllicitNullInfinityCoercion".to_string(),
                        rule: RuleAnchor::Rf1DistinctionPrecedes,
                        file: file.to_string(),
                        line: g.line,
                        column: 5,
                        message: format!(
                            "Cannot coerce foundational Null/∞ to premise '{}' of finite type '{}'.",
                            g.name, g.noun_type
                        ),
                        suggested_fix: Some("Bind foundational Null ≡ ∞ via top-level 'foundation Null ≡ ∞' or a dedicated 'foundation_identity' noun.".to_string()),
                        hoisted: false,
                    });
                }
            }
            if matches!(def, Expr::Null)
                && matches!(
                    g.noun_type.as_str(),
                    "count" | "ratio" | "score" | "distribution" | "window" | "state"
                )
            {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "IllicitNullInfinityCoercion".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: file.to_string(),
                    line: g.line,
                    column: 5,
                    message: format!(
                        "Cannot assign null to finite numeric/state/distribution premise '{}' ('{}').",
                        g.name, g.noun_type
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
        }
        if env.contains_key(&g.name) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "DuplicateAnchor".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: g.line,
                column: 5,
                message: format!("Duplicate premise identifier '{}'.", g.name),
                suggested_fix: Some("Use unique identifiers for every premise.".to_string()),
                hoisted: false,
            });
        }
        let tainted = g.adjectives.iter().any(|a| active.is_tainting_adjective(a));
        let onto_atom = if is_foundation_null {
            Some(OntoAtom::FoundationNull)
        } else {
            def_oa.or_else(|| {
                matches!(g.noun_type.as_str(), "count" | "ratio").then_some(OntoAtom::Numeric)
            })
        };
        env.insert(
            g.name.clone(),
            VarInfo {
                noun_type: g.noun_type.clone(),
                is_foundation_null,
                onto_atom,
                producer_step: None,
                tainted,
                quarantine_zone: None,
            },
        );
        premises_ir.push(PremiseIr {
            name: g.name.clone(),
            noun_type: g.noun_type.clone(),
            adjectives: g.adjectives.clone(),
            domain_expr: g.domain_expr.as_ref().map(Expr::to_canonical_string),
            default_expr: g.default_expr.as_ref().map(Expr::to_canonical_string),
            line: g.line,
        });
    }

    // Collect step index and check duplicate step anchors.
    let mut step_names = BTreeSet::new();
    let mut step_order_map: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, st) in sc.steps.iter().enumerate() {
        check_banned_word(file, &st.name, st.line, active, diags);
        if !step_names.insert(st.name.clone()) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "DuplicateStepAnchor".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: st.line,
                column: 5,
                message: format!("Duplicate step identifier '{}'.", st.name),
                suggested_fix: Some(
                    "Rename one of the steps so every DAG node ID is unique.".to_string(),
                ),
                hoisted: false,
            });
        } else {
            step_order_map.insert(st.name.clone(), idx);
        }
    }

    // Order step checking by explicit `after` causal edges (breaking ties by lexical index so
    // forward references without an explicit `after` edge still trigger ForwardReferenceForbidden).
    let step_count = sc.steps.len();
    let mut after_in_deg = vec![0usize; step_count];
    let mut after_dependents: Vec<Vec<usize>> = vec![Vec::new(); step_count];
    for (idx, st) in sc.steps.iter().enumerate() {
        let mut unique_deps = BTreeSet::new();
        for dep in &st.after {
            if let Some(&dep_idx) = step_order_map.get(dep) {
                if dep_idx != idx && unique_deps.insert(dep_idx) {
                    after_in_deg[idx] += 1;
                    after_dependents[dep_idx].push(idx);
                }
            }
        }
    }
    let mut ready_steps: BTreeSet<usize> =
        (0..step_count).filter(|&i| after_in_deg[i] == 0).collect();
    let mut step_check_order = Vec::with_capacity(step_count);
    let mut visited_step = vec![false; step_count];
    while let Some(idx) = ready_steps.pop_first() {
        visited_step[idx] = true;
        step_check_order.push(idx);
        for &child in &after_dependents[idx] {
            after_in_deg[child] = after_in_deg[child].saturating_sub(1);
            if after_in_deg[child] == 0 && !visited_step[child] {
                ready_steps.insert(child);
            }
        }
    }
    for (idx, &seen) in visited_step.iter().enumerate() {
        if !seen {
            step_check_order.push(idx);
        }
    }

    // Pre-collect future bindings so forward references get a clear ForwardReferenceForbidden diagnostic.
    let mut all_future_bindings: BTreeMap<String, String> = BTreeMap::new();
    for &step_idx in &step_check_order {
        let st = &sc.steps[step_idx];
        let mut names = Vec::new();
        collect_yield_names(&st.body, &mut names);
        for n in names {
            all_future_bindings
                .entry(n)
                .or_insert_with(|| st.name.clone());
        }
    }

    let mut raw_nodes: Vec<NodeIr> = Vec::new();
    let mut quarantine_zones: BTreeMap<String, QuarantineZoneIr> = BTreeMap::new();
    let mut has_verification_hook = !sc.falsifiers.is_empty();
    let mut has_hold_gate = false;

    for &step_idx in &step_check_order {
        let st = &sc.steps[step_idx];
        for dep in &st.after {
            if !step_names.contains(dep) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "UnknownStepAnchor".to_string(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: file.to_string(),
                    line: st.line,
                    column: 5,
                    message: format!(
                        "Step '{}' declares 'after {}', but step '{}' does not exist.",
                        st.name, dep, dep
                    ),
                    suggested_fix: Some(
                        "Reference an existing declared step ID in 'after'.".to_string(),
                    ),
                    hoisted: false,
                });
            }
        }

        let mut ctx = StepCheckCtx {
            file,
            step: st,
            active,
            env: &mut env,
            all_future_bindings: &all_future_bindings,
            local_loop_vars: BTreeMap::new(),
            effects: BTreeSet::new(),
            actions: Vec::new(),
            data_deps: BTreeSet::new(),
            outputs: Vec::new(),
            hold_codes: BTreeSet::new(),
            quarantine_zones: &mut quarantine_zones,
            has_verification_hook: &mut has_verification_hook,
            has_hold_gate: &mut has_hold_gate,
            diags,
        };
        ctx.check_stmts(&st.body, None);

        let mut deps_order: Vec<String> = st.after.clone();
        deps_order.sort();
        deps_order.dedup();

        // Intra-step sequential references are local bindings, not inter-step DAG edges.
        ctx.data_deps.remove(&st.name);

        raw_nodes.push(NodeIr {
            id: st.name.clone(),
            rank: 0,
            mode: st.mode,
            effects: ctx.effects.into_iter().collect(),
            actions: ctx.actions,
            depends_on_data: ctx.data_deps.into_iter().collect(),
            depends_on_order: deps_order,
            outputs: ctx.outputs,
            hold_codes: ctx.hold_codes.into_iter().collect(),
            line: st.line,
        });
    }

    // Check emits (and forbid emitting unadmitted quarantined bindings directly).
    let mut emit_strs = Vec::new();
    for (ex, line) in &sc.emits {
        let mut referenced = BTreeSet::new();
        ex.collect_root_idents(&mut referenced);
        for id in &referenced {
            if let Some(info) = env.get(id) {
                if info.tainted {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "UnadmittedQuarantineLeak".to_string(),
                        rule: RuleAnchor::Ci4QuarantineGated,
                        file: file.to_string(),
                        line: *line,
                        column: 5,
                        message: format!(
                            "Cannot emit quarantined/proposed binding '{}' without first passing it through a 'verify'/'admit' gate.",
                            id
                        ),
                        suggested_fix: Some(format!("Verify '{}' in a Gate step yielding a verified/admitted binding before emitting.", id)),
                        hoisted: false,
                    });
                }
            }
        }
        check_expr_ontology(file, ex, *line, &env, &empty_locals, diags);
        check_expr_refs(
            file,
            ex,
            *line,
            &env,
            active,
            Some(&all_future_bindings),
            None,
            &empty_locals,
            diags,
        );
        emit_strs.push(ex.to_canonical_string());
    }

    // Check falsifiers.
    let mut falsifier_strs = Vec::new();
    for (ex, line) in &sc.falsifiers {
        check_expr_ontology(file, ex, *line, &env, &empty_locals, diags);
        check_expr_refs(
            file,
            ex,
            *line,
            &env,
            active,
            Some(&all_future_bindings),
            None,
            &empty_locals,
            diags,
        );
        falsifier_strs.push(ex.to_canonical_string());
    }

    // Pure exact analytical `markov` scopes using `propagate` with an explicit `falsify when:`
    // check bind `HOLD_FALSIFIER_TRIGGERED` without requiring imperative step-level HOLD branches.
    let uses_pure_propagate = raw_nodes
        .iter()
        .any(|n| n.actions.iter().any(|a| a.verb == "propagate"));
    if uses_pure_propagate && !sc.falsifiers.is_empty() {
        has_hold_gate = true;
    }

    // Firewall 6 (CI6): Concrete verification/falsification hook & typed HOLD gate required in strict mode.
    if strict && (!has_verification_hook || !has_hold_gate) {
        let missing = match (has_verification_hook, has_hold_gate) {
            (false, false) => {
                "both a verification/falsification hook ('verify'/'require'/'falsify when') and a typed 'HOLD_*' gate"
            }
            (false, true) => {
                "a concrete verification/falsification hook ('verify'/'require'/'falsify when')"
            }
            (true, false) => "at least one typed 'HOLD_*' failure path",
            (true, true) => unreachable!(),
        };
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "MissingFalsificationHook".to_string(),
            rule: RuleAnchor::Ci6FalsificationTied,
            file: file.to_string(),
            line: sc.line,
            column: 1,
            message: format!("Scope '{}' lacks {}.", sc.name, missing),
            suggested_fix: Some("Bind explicit 'verify ... otherwise hold with HOLD_<CODE>' and/or 'falsify when:' checks.".to_string()),
            hoisted: false,
        });
    }

    // Firewall 2 (CI8): Verify DAG acyclicity via Kahn's algorithm and assign canonical topological ranks.
    let ordered_nodes = topo_sort_nodes(file, raw_nodes, diags);

    let mut dag = CiDag {
        source_file: file.to_string(),
        source_sha256: source_sha256.to_string(),
        scope: sc.name.clone(),
        frozen: sc.frozen,
        lexicon_pins: active.pins.clone(),
        rubric: CiRubric::new(),
        user_nouns: user_nouns.to_vec(),
        premises: premises_ir,
        nodes: ordered_nodes,
        quarantine_zones: quarantine_zones.into_values().collect(),
        emits: emit_strs,
        falsifiers: falsifier_strs,
        graph_sha256: String::new(),
    };
    dag.graph_sha256 = dag.compute_graph_sha256();
    dag
}

struct StepCheckCtx<'a> {
    file: &'a str,
    step: &'a StepDecl,
    active: &'a ActiveLexicon,
    env: &'a mut BTreeMap<String, VarInfo>,
    all_future_bindings: &'a BTreeMap<String, String>,
    local_loop_vars: BTreeMap<String, Option<OntoAtom>>,
    effects: BTreeSet<EffectClass>,
    actions: Vec<ActionIr>,
    data_deps: BTreeSet<String>,
    outputs: Vec<BindingIr>,
    hold_codes: BTreeSet<String>,
    quarantine_zones: &'a mut BTreeMap<String, QuarantineZoneIr>,
    has_verification_hook: &'a mut bool,
    has_hold_gate: &'a mut bool,
    diags: &'a mut Vec<Diagnostic>,
}

impl<'a> StepCheckCtx<'a> {
    fn check_stmts(&mut self, stmts: &[Stmt], in_quarantine: Option<&str>) {
        for st in stmts {
            match st {
                Stmt::Quarantine { zone, body, line } => {
                    if self.step.mode == StepMode::Passive {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "PassiveBackReactionForbidden".to_string(),
                            rule: RuleAnchor::Ci5PassiveIsolated,
                            file: self.file.to_string(),
                            line: *line,
                            column: 9,
                            message: format!(
                                "Quarantine block '{}' is forbidden inside passive step '{}'.",
                                zone, self.step.name
                            ),
                            suggested_fix: Some("Move external/CI calls into a dedicated 'step <name> quarantined:' block.".to_string()),
                            hoisted: false,
                        });
                    } else if self.step.mode != StepMode::Quarantined {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "QuarantineRequiresQuarantinedStep".to_string(),
                            rule: RuleAnchor::Ci4QuarantineGated,
                            file: self.file.to_string(),
                            line: *line,
                            column: 9,
                            message: format!(
                                "Quarantine block '{}' requires its enclosing step '{}' to declare 'quarantined'.",
                                zone, self.step.name
                            ),
                            suggested_fix: Some(format!("Change header to 'step {} quarantined:'.", self.step.name)),
                            hoisted: false,
                        });
                    }
                    self.quarantine_zones
                        .entry(zone.clone())
                        .or_insert_with(|| QuarantineZoneIr {
                            zone: zone.clone(),
                            step: self.step.name.clone(),
                            verbs: Vec::new(),
                            outputs: Vec::new(),
                            gated_by: Vec::new(),
                        });
                    self.check_stmts(body, Some(zone.as_str()));
                }
                Stmt::When {
                    branches,
                    otherwise,
                    line,
                } => {
                    if otherwise.is_none() {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "NonExhaustiveBranch".to_string(),
                            rule: RuleAnchor::Ci3ChoicesBounded,
                            file: self.file.to_string(),
                            line: *line,
                            column: 9,
                            message: format!(
                                "Non-exhaustive 'when' statement in step '{}' is missing an 'otherwise:' branch.",
                                self.step.name
                            ),
                            suggested_fix: Some("Add an explicit 'otherwise:' branch (e.g. 'hold with HOLD_<CODE>').".to_string()),
                            hoisted: false,
                        });
                    }
                    let pre_onto: BTreeMap<String, Option<OntoAtom>> = self
                        .env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.onto_atom))
                        .collect();
                    let mut non_div_ontos: Vec<BTreeMap<String, Option<OntoAtom>>> = Vec::new();
                    let restore_pre_onto = |env: &mut BTreeMap<String, VarInfo>| {
                        for (k, v) in env.iter_mut() {
                            v.onto_atom = pre_onto.get(k).copied().flatten();
                        }
                    };
                    for (cond, body, bline) in branches {
                        restore_pre_onto(self.env);
                        check_expr_ontology(
                            self.file,
                            cond,
                            *bline,
                            self.env,
                            &self.local_loop_vars,
                            self.diags,
                        );
                        check_expr_refs(
                            self.file,
                            cond,
                            *bline,
                            self.env,
                            self.active,
                            Some(self.all_future_bindings),
                            Some(&mut self.data_deps),
                            &self.local_loop_vars,
                            self.diags,
                        );
                        self.check_stmts(body, in_quarantine);
                        if !checker_stmts_diverge_on_hold(body) {
                            non_div_ontos.push(
                                self.env
                                    .iter()
                                    .map(|(k, v)| (k.clone(), v.onto_atom))
                                    .collect(),
                            );
                        }
                    }
                    match otherwise {
                        Some(ob) => {
                            restore_pre_onto(self.env);
                            self.check_stmts(ob, in_quarantine);
                            if !checker_stmts_diverge_on_hold(ob) {
                                non_div_ontos.push(
                                    self.env
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.onto_atom))
                                        .collect(),
                                );
                            }
                        }
                        None => {
                            non_div_ontos.push(pre_onto.clone());
                        }
                    }
                    if !non_div_ontos.is_empty() {
                        for (k, v) in self.env.iter_mut() {
                            let mut iter =
                                non_div_ontos.iter().map(|m| m.get(k).copied().flatten());
                            let first = iter.next().flatten();
                            v.onto_atom = iter.fold(first, unify_onto_atoms);
                        }
                    }
                }
                Stmt::ForEach {
                    noun_type,
                    var,
                    bounded,
                    iter,
                    body,
                    otherwise_hold,
                    line,
                    ..
                } => {
                    if !*bounded {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "UnboundedIteration".to_string(),
                            rule: RuleAnchor::Ci3ChoicesBounded,
                            file: self.file.to_string(),
                            line: *line,
                            column: 9,
                            message: format!(
                                "'for each {}' in step '{}' must explicitly declare 'over bounded <expr>'.",
                                var, self.step.name
                            ),
                            suggested_fix: Some(format!("Rewrite as 'for each {} over bounded <expr> at most <N>:'.", var)),
                            hoisted: false,
                        });
                    }
                    if let Some(nt) = noun_type {
                        check_adjectives_and_noun(
                            self.file,
                            &[],
                            nt,
                            *line,
                            self.active,
                            self.diags,
                        );
                    }
                    check_banned_word(self.file, var, *line, self.active, self.diags);
                    check_expr_ontology(
                        self.file,
                        iter,
                        *line,
                        self.env,
                        &self.local_loop_vars,
                        self.diags,
                    );
                    if iter.contains_foundation_null() {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "IllicitNullInfinityCoercion".to_string(),
                            rule: RuleAnchor::Rf1DistinctionPrecedes,
                            file: self.file.to_string(),
                            line: *line,
                            column: 9,
                            message: "Cannot iterate over foundational Null/∞ or infinite stream."
                                .to_string(),
                            suggested_fix: None,
                            hoisted: false,
                        });
                    }
                    check_expr_refs(
                        self.file,
                        iter,
                        *line,
                        self.env,
                        self.active,
                        Some(self.all_future_bindings),
                        Some(&mut self.data_deps),
                        &self.local_loop_vars,
                        self.diags,
                    );
                    let pre_onto: BTreeMap<String, Option<OntoAtom>> = self
                        .env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.onto_atom))
                        .collect();
                    let loop_var_oa = noun_type
                        .as_deref()
                        .filter(|nt| matches!(*nt, "count" | "ratio"))
                        .map(|_| OntoAtom::Numeric);
                    let prev_local = self.local_loop_vars.insert(var.clone(), loop_var_oa);
                    self.check_stmts(body, in_quarantine);
                    match prev_local {
                        Some(prev) => {
                            self.local_loop_vars.insert(var.clone(), prev);
                        }
                        None => {
                            self.local_loop_vars.remove(var);
                        }
                    }
                    for (k, pre_oa) in pre_onto {
                        if let Some(v) = self.env.get_mut(&k) {
                            v.onto_atom = unify_onto_atoms(pre_oa, v.onto_atom);
                        }
                    }
                    if let Some((code, carrying)) = otherwise_hold {
                        self.record_hold(code, *line);
                        if let Some(c) = carrying {
                            check_expr_ontology(
                                self.file,
                                c,
                                *line,
                                self.env,
                                &self.local_loop_vars,
                                self.diags,
                            );
                            check_expr_refs(
                                self.file,
                                c,
                                *line,
                                self.env,
                                self.active,
                                Some(self.all_future_bindings),
                                Some(&mut self.data_deps),
                                &self.local_loop_vars,
                                self.diags,
                            );
                        }
                    }
                }
                Stmt::WhileLoop { line, .. } => {
                    self.diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "UnboundedIteration".to_string(),
                        rule: RuleAnchor::Ci3ChoicesBounded,
                        file: self.file.to_string(),
                        line: *line,
                        column: 9,
                        message: format!(
                            "Unbounded 'while'/'loop' construct is forbidden in step '{}'.",
                            self.step.name
                        ),
                        suggested_fix: Some("Replace with 'for each <item> over bounded <domain> at most <N>:' and a typed HOLD_* fallback.".to_string()),
                        hoisted: false,
                    });
                }
                Stmt::Hold {
                    code,
                    carrying,
                    line,
                } => {
                    self.effects.insert(EffectClass::Gate);
                    self.record_hold(code, *line);
                    if let Some(c) = carrying {
                        check_expr_ontology(
                            self.file,
                            c,
                            *line,
                            self.env,
                            &self.local_loop_vars,
                            self.diags,
                        );
                        check_expr_refs(
                            self.file,
                            c,
                            *line,
                            self.env,
                            self.active,
                            Some(self.all_future_bindings),
                            Some(&mut self.data_deps),
                            &self.local_loop_vars,
                            self.diags,
                        );
                    }
                    let mut preps = BTreeMap::new();
                    preps.insert("with".to_string(), code.clone());
                    if let Some(c) = carrying {
                        preps.insert("carrying".to_string(), c.to_canonical_string());
                    }
                    self.actions.push(ActionIr {
                        verb: "hold".to_string(),
                        effect: EffectClass::Gate,
                        direct_object: None,
                        prepositions: preps,
                        adverbs: Vec::new(),
                        hold_code: Some(code.clone()),
                        yields: Vec::new(),
                        in_quarantine: in_quarantine.map(ToString::to_string),
                        line: *line,
                    });
                }
                Stmt::ActionChain { clauses, .. } => {
                    for (_, cl) in clauses {
                        self.check_action_clause(cl, in_quarantine);
                    }
                }
            }
        }
    }

    fn record_hold(&mut self, code: &str, line: usize) {
        *self.has_hold_gate = true;
        self.hold_codes.insert(code.to_string());
        if !code.starts_with("HOLD_") {
            self.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "InvalidHoldCode".to_string(),
                rule: RuleAnchor::Ci6FalsificationTied,
                file: self.file.to_string(),
                line,
                column: 9,
                message: format!("Hold code '{}' must use canonical prefix 'HOLD_'.", code),
                suggested_fix: Some(format!("Rename to 'HOLD_{}'.", code.to_uppercase())),
                hoisted: false,
            });
        }
    }

    fn check_action_clause(&mut self, cl: &ActionClause, in_quarantine: Option<&str>) {
        // 1. Check banned verbs / unknown verbs.
        if let Some(banned) = self.active.banned.get(&cl.verb) {
            self.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "WishyWashyTermForbidden".to_string(),
                rule: RuleAnchor::Ci2LexiconClean,
                file: self.file.to_string(),
                line: cl.line,
                column: 9,
                message: format!(
                    "Wishy-washy verb '{}' is forbidden in strict cicode.",
                    cl.verb
                ),
                suggested_fix: Some(banned.hint.clone()),
                hoisted: false,
            });
            return;
        }

        let Some(vspec) = self.active.verbs.get(&cl.verb).cloned() else {
            self.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "UnknownLexiconVerb".to_string(),
                rule: RuleAnchor::Ci2LexiconClean,
                file: self.file.to_string(),
                line: cl.line,
                column: 9,
                message: format!(
                    "Unknown verb '{}' in step '{}'. Import its domain lexicon or use a core verb.",
                    cl.verb, self.step.name
                ),
                suggested_fix: Some(
                    "Import the appropriate 'use lexicon <pack>' or replace with a declared verb."
                        .to_string(),
                ),
                hoisted: false,
            });
            return;
        };

        self.effects.insert(vspec.effect);
        if matches!(
            cl.verb.as_str(),
            "verify" | "require" | "falsify" | "fence_check"
        ) {
            *self.has_verification_hook = true;
        }

        // 2. Effect firewalls: Passive zero-back-reaction & Quarantine containment.
        if self.step.mode == StepMode::Passive
            && matches!(
                vspec.effect,
                EffectClass::Transition | EffectClass::Quarantined
            )
        {
            self.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "PassiveBackReactionForbidden".to_string(),
                rule: RuleAnchor::Ci5PassiveIsolated,
                file: self.file.to_string(),
                line: cl.line,
                column: 9,
                message: format!(
                    "Verb '{}' (effect={}) is forbidden inside passive step '{}'; passive observation must have zero back-reaction.",
                    cl.verb,
                    vspec.effect.as_str(),
                    self.step.name
                ),
                suggested_fix: Some("Use a passive verb ('read', 'observe', 'measure', 'inspect', 'audit') or move mutation out of the passive step.".to_string()),
                hoisted: false,
            });
        }

        if vspec.effect == EffectClass::Quarantined && in_quarantine.is_none() {
            self.diags.push(Diagnostic {
                severity: Severity::Error,
                code: "UnquarantinedExternalCall".to_string(),
                rule: RuleAnchor::Ci4QuarantineGated,
                file: self.file.to_string(),
                line: cl.line,
                column: 9,
                message: format!(
                    "External/nondeterministic verb '{}' must execute inside an explicit 'quarantine <zone>:' block.",
                    cl.verb
                ),
                suggested_fix: Some("Wrap this call in 'quarantine external_ci:' inside a 'step <name> quarantined:' block.".to_string()),
                hoisted: false,
            });
        }

        // 3. Check adverbs against lexicon + verb effect compatibility.
        for adv in &cl.adverbs {
            if let Some(b) = self.active.banned.get(adv) {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "WishyWashyTermForbidden".to_string(),
                    rule: RuleAnchor::Ci2LexiconClean,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!(
                        "Wishy-washy adverb '{}' is forbidden in strict cicode.",
                        adv
                    ),
                    suggested_fix: Some(b.hint.clone()),
                    hoisted: false,
                });
                continue;
            }
            match self.active.adverbs.get(adv) {
                Some(aspec) => {
                    if !aspec.compatible_effects.contains(&vspec.effect) {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "IncompatibleAdverbEffect".to_string(),
                            rule: RuleAnchor::Ci5PassiveIsolated,
                            file: self.file.to_string(),
                            line: cl.line,
                            column: 9,
                            message: format!(
                                "Adverb '{}' is incompatible with verb '{}' (effect={}).",
                                adv,
                                cl.verb,
                                vspec.effect.as_str()
                            ),
                            suggested_fix: Some(
                                "Use an adverb compatible with the verb's effect class."
                                    .to_string(),
                            ),
                            hoisted: false,
                        });
                    }
                }
                None => {
                    self.diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "UnknownLexiconAdverb".to_string(),
                        rule: RuleAnchor::Ci2LexiconClean,
                        file: self.file.to_string(),
                        line: cl.line,
                        column: 9,
                        message: format!("Unknown adverb '{}' on verb '{}'.", adv, cl.verb),
                        suggested_fix: Some("Replace with a formal core adverb (e.g. 'passively', 'deterministically', 'strictly').".to_string()),
                        hoisted: false,
                    });
                }
            }
        }

        // 4. Check prepositional role slots (required, allowed, no duplicates).
        let mut used_preps = BTreeSet::new();
        let mut prep_map = BTreeMap::new();
        for (prep, arg) in &cl.prepositions {
            if !used_preps.insert(prep.clone()) {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "DuplicateRoleSlot".to_string(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!("Duplicate preposition '{}' on verb '{}'.", prep, cl.verb),
                    suggested_fix: Some(
                        "Combine multiple values into a tuple or remove the duplicate role slot."
                            .to_string(),
                    ),
                    hoisted: false,
                });
            }
            if !vspec.required_preps.contains(prep) && !vspec.optional_preps.contains(prep) {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "UndeclaredRoleSlot".to_string(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!(
                        "Preposition '{}' is not an allowed role slot for verb '{}'.",
                        prep, cl.verb
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            prep_map.insert(prep.clone(), arg.to_canonical_string());
        }
        for req in &vspec.required_preps {
            if !used_preps.contains(req) {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "MissingRequiredRoleSlot".to_string(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!(
                        "Verb '{}' in step '{}' requires prepositional role slot '{}'.",
                        cl.verb, self.step.name, req
                    ),
                    suggested_fix: Some(format!("Add '{} <target>' to '{}'.", req, cl.verb)),
                    hoisted: false,
                });
            }
        }

        // 5. Check referenced inputs, `markov::propagate` typing, & quarantine taint propagation!
        if cl.verb == "propagate" {
            match &cl.direct_object {
                Some(Expr::Ident(mname)) => {
                    if let Some(minfo) = self.env.get(mname) {
                        if minfo.noun_type != "finite_model" {
                            self.diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "InvalidPropagateOperand".to_string(),
                                rule: RuleAnchor::Ci7AnchorsPrecise,
                                file: self.file.to_string(),
                                line: cl.line,
                                column: 9,
                                message: format!(
                                    "'propagate' requires direct object of noun type 'finite_model', found '{}' ('{}').",
                                    mname, minfo.noun_type
                                ),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                    }
                }
                _ => {
                    self.diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "InvalidPropagateOperand".to_string(),
                        rule: RuleAnchor::Ci7AnchorsPrecise,
                        file: self.file.to_string(),
                        line: cl.line,
                        column: 9,
                        message: "'propagate' requires exactly one direct 'finite_model' operand."
                            .to_string(),
                        suggested_fix: Some("Use 'propagate <model> over <window>'.".to_string()),
                        hoisted: false,
                    });
                }
            }
            if let Some((_, over_arg)) = cl.prepositions.iter().find(|(p, _)| p == "over") {
                let valid_over = match over_arg {
                    Expr::Window { .. } => true,
                    Expr::Ident(wname) => self
                        .env
                        .get(wname)
                        .is_none_or(|wi| wi.noun_type == "window"),
                    _ => false,
                };
                if !valid_over {
                    self.diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "InvalidPropagateOperand".to_string(),
                        rule: RuleAnchor::Ci7AnchorsPrecise,
                        file: self.file.to_string(),
                        line: cl.line,
                        column: 9,
                        message: "'propagate ... over <slot>' requires a 'window' operand."
                            .to_string(),
                        suggested_fix: None,
                        hoisted: false,
                    });
                }
            }
        }

        let mut referenced_inputs = BTreeSet::new();
        if let Some(dobj) = &cl.direct_object {
            check_expr_ontology(
                self.file,
                dobj,
                cl.line,
                self.env,
                &self.local_loop_vars,
                self.diags,
            );
            if dobj.contains_foundation_null() && cl.verb != "declare" && cl.verb != "define" {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "IllicitNullInfinityCoercion".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!(
                        "Foundational Null/∞ cannot be passed as an operational operand to verb '{}'.",
                        cl.verb
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            // Allow bare lexicon nouns as categorical direct objects (e.g. `read files`, `propose patch`, `measure outcome`).
            let is_lexicon_noun_obj = matches!(dobj, Expr::Ident(name) if self.active.nouns.contains(name) && !self.env.contains_key(name));
            if !is_lexicon_noun_obj {
                dobj.collect_root_idents(&mut referenced_inputs);
                check_expr_refs(
                    self.file,
                    dobj,
                    cl.line,
                    self.env,
                    self.active,
                    Some(self.all_future_bindings),
                    Some(&mut self.data_deps),
                    &self.local_loop_vars,
                    self.diags,
                );
            }
        }
        for (prep, arg) in &cl.prepositions {
            check_expr_ontology(
                self.file,
                arg,
                cl.line,
                self.env,
                &self.local_loop_vars,
                self.diags,
            );
            if arg.contains_foundation_null() {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "IllicitNullInfinityCoercion".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: self.file.to_string(),
                    line: cl.line,
                    column: 9,
                    message: format!(
                        "Foundational Null/∞ cannot be bound to prepositional role '{}' of verb '{}'.",
                        prep, cl.verb
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            // Allow symbolic exclusion tags after `without` (e.g., `without motif_labels`, `without inserting_zero`).
            let is_exclusion_tag = prep == "without"
                && matches!(arg, Expr::Ident(w) if !self.active.banned.contains_key(w));
            if !is_exclusion_tag {
                arg.collect_root_idents(&mut referenced_inputs);
                check_expr_refs(
                    self.file,
                    arg,
                    cl.line,
                    self.env,
                    self.active,
                    Some(self.all_future_bindings),
                    Some(&mut self.data_deps),
                    &self.local_loop_vars,
                    self.diags,
                );
            }
        }

        // Check quarantine taint on consumed bindings.
        let mut consumed_tainted_zones = Vec::new();
        for ident in &referenced_inputs {
            if let Some(info) = self.env.get(ident) {
                if info.is_foundation_null && cl.verb != "verify" {
                    self.diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "IllicitNullInfinityCoercion".to_string(),
                        rule: RuleAnchor::Rf1DistinctionPrecedes,
                        file: self.file.to_string(),
                        line: cl.line,
                        column: 9,
                        message: format!(
                            "Foundational identity '{}' cannot be coerced into operational verb '{}'.",
                            ident, cl.verb
                        ),
                        suggested_fix: None,
                        hoisted: false,
                    });
                }
                if info.tainted {
                    if vspec.effect == EffectClass::Gate {
                        if let Some(z) = &info.quarantine_zone {
                            consumed_tainted_zones.push(z.clone());
                        }
                    } else if in_quarantine.is_none()
                        && matches!(vspec.effect, EffectClass::Transition | EffectClass::Pure)
                    {
                        self.diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "UnadmittedQuarantineLeak".to_string(),
                            rule: RuleAnchor::Ci4QuarantineGated,
                            file: self.file.to_string(),
                            line: cl.line,
                            column: 9,
                            message: format!(
                                "Tainted quarantined/proposed binding '{}' cannot flow directly into '{}' ({}) without passing through a Gate ('verify'/'admit').",
                                ident,
                                cl.verb,
                                vspec.effect.as_str()
                            ),
                            suggested_fix: Some(format!("Verify '{}' with 'verify {} ... yielding verified ...' before using it in '{}'.", ident, ident, cl.verb)),
                            hoisted: false,
                        });
                    }
                }
            }
        }
        for z in consumed_tainted_zones {
            if let Some(qz) = self.quarantine_zones.get_mut(&z) {
                if !qz.gated_by.contains(&self.step.name) {
                    qz.gated_by.push(self.step.name.clone());
                }
            }
        }

        // 6. Check `otherwise hold with`.
        let mut hold_code_out = None;
        if let Some((code, carrying)) = &cl.otherwise_hold {
            self.record_hold(code, cl.line);
            hold_code_out = Some(code.clone());
            if let Some(c) = carrying {
                check_expr_ontology(
                    self.file,
                    c,
                    cl.line,
                    self.env,
                    &self.local_loop_vars,
                    self.diags,
                );
                check_expr_refs(
                    self.file,
                    c,
                    cl.line,
                    self.env,
                    self.active,
                    Some(self.all_future_bindings),
                    Some(&mut self.data_deps),
                    &self.local_loop_vars,
                    self.diags,
                );
            }
        }

        // Compute ontological atom of single-source pure `derive` / `compute` expression BEFORE mutating `self.env`.
        let pure_derive_oa = if matches!(cl.verb.as_str(), "derive" | "compute") {
            let has_only_single_from =
                cl.prepositions.len() <= 1 && cl.prepositions.iter().all(|(p, _)| p == "from");
            let dobj_matches_from = match (&cl.direct_object, cl.prepositions.first()) {
                (Some(d), Some((_, f))) => d.to_canonical_string() == f.to_canonical_string(),
                _ => true,
            };
            if has_only_single_from && dobj_matches_from {
                cl.prepositions
                    .first()
                    .map(|(_, e)| e)
                    .or(cl.direct_object.as_ref())
                    .and_then(|e| classify_onto_atom(e, self.env, &self.local_loop_vars))
            } else {
                None
            }
        } else {
            None
        };

        // 7. Register yielded bindings with provenance & taint status.
        let mut yields_ir = Vec::new();
        for b in &cl.yields {
            check_banned_word(self.file, &b.name, b.line, self.active, self.diags);
            check_adjectives_and_noun(
                self.file,
                &b.adjectives,
                &b.noun_type,
                b.line,
                self.active,
                self.diags,
            );
            if matches!(b.noun_type.as_str(), "count" | "ratio")
                && pure_derive_oa.is_some_and(OntoAtom::is_non_numeric_onto_token)
            {
                self.diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "OntologicalCategoryMismatch".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: self.file.to_string(),
                    line: b.line,
                    column: 9,
                    message: format!(
                        "Cannot bind non-numeric structural/address token to numeric '{}' yield '{}'.",
                        b.noun_type, b.name
                    ),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            let explicit_taint = b
                .adjectives
                .iter()
                .any(|a| self.active.is_tainting_adjective(a));
            let explicit_admit = b
                .adjectives
                .iter()
                .any(|a| self.active.is_admitting_adjective(a));
            let tainted = if vspec.effect == EffectClass::Gate && !explicit_taint {
                false
            } else if explicit_taint {
                true
            } else if in_quarantine.is_some() && b.noun_type != "receipt" && !explicit_admit {
                true
            } else {
                false
            };

            if let Some(zone_name) = in_quarantine {
                if let Some(qz) = self.quarantine_zones.get_mut(zone_name) {
                    if !qz.verbs.contains(&cl.verb) {
                        qz.verbs.push(cl.verb.clone());
                    }
                    if !qz.outputs.contains(&b.name) {
                        qz.outputs.push(b.name.clone());
                    }
                }
            }

            let onto_atom = pure_derive_oa.or_else(|| {
                matches!(b.noun_type.as_str(), "count" | "ratio").then_some(OntoAtom::Numeric)
            });

            self.env.insert(
                b.name.clone(),
                VarInfo {
                    noun_type: b.noun_type.clone(),
                    is_foundation_null: false,
                    onto_atom,
                    producer_step: Some(self.step.name.clone()),
                    tainted,
                    quarantine_zone: in_quarantine.map(ToString::to_string),
                },
            );

            let bir = BindingIr {
                name: b.name.clone(),
                noun_type: b.noun_type.clone(),
                adjectives: b.adjectives.clone(),
                tainted,
            };
            self.outputs.push(bir.clone());
            yields_ir.push(bir);
        }

        self.actions.push(ActionIr {
            verb: cl.verb.clone(),
            effect: vspec.effect,
            direct_object: cl.direct_object.as_ref().map(Expr::to_canonical_string),
            prepositions: prep_map,
            adverbs: cl.adverbs.clone(),
            hold_code: hold_code_out,
            yields: yields_ir,
            in_quarantine: in_quarantine.map(ToString::to_string),
            line: cl.line,
        });
    }
}

fn check_banned_word(
    file: &str,
    word: &str,
    line: usize,
    active: &ActiveLexicon,
    diags: &mut Vec<Diagnostic>,
) {
    if let Some(b) = active.banned.get(word) {
        let code = match b.kind {
            BannedKind::Pronoun => "DanglingPronounForbidden",
            _ => "WishyWashyTermForbidden",
        };
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: code.to_string(),
            rule: RuleAnchor::Ci2LexiconClean,
            file: file.to_string(),
            line,
            column: 1,
            message: format!(
                "Banned {} '{}' is forbidden in strict cicode.",
                b.kind.as_str(),
                word
            ),
            suggested_fix: Some(b.hint.clone()),
            hoisted: false,
        });
    }
}

fn check_adjectives_and_noun(
    file: &str,
    adjectives: &[String],
    noun_type: &str,
    line: usize,
    active: &ActiveLexicon,
    diags: &mut Vec<Diagnostic>,
) {
    for adj in adjectives {
        if let Some(b) = active.banned.get(adj) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "WishyWashyTermForbidden".to_string(),
                rule: RuleAnchor::Ci2LexiconClean,
                file: file.to_string(),
                line,
                column: 1,
                message: format!(
                    "Wishy-washy adjective '{}' is forbidden in strict cicode.",
                    adj
                ),
                suggested_fix: Some(b.hint.clone()),
                hoisted: false,
            });
        } else if !active.adjectives.contains_key(adj) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "UnknownLexiconAdjective".to_string(),
                rule: RuleAnchor::Ci2LexiconClean,
                file: file.to_string(),
                line,
                column: 1,
                message: format!("Unknown adjective '{}' (not in imported lexicons).", adj),
                suggested_fix: Some(
                    "Use a declared adjective from 'core' or an imported lexicon pack.".to_string(),
                ),
                hoisted: false,
            });
        }
    }
    if let Some(b) = active.banned.get(noun_type) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "DanglingPronounForbidden".to_string(),
            rule: RuleAnchor::Ci2LexiconClean,
            file: file.to_string(),
            line,
            column: 1,
            message: format!("Banned term '{}' cannot be used as a noun type.", noun_type),
            suggested_fix: Some(b.hint.clone()),
            hoisted: false,
        });
    } else if !active.nouns.contains(noun_type) {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "UnknownLexiconNoun".to_string(),
            rule: RuleAnchor::Ci2LexiconClean,
            file: file.to_string(),
            line,
            column: 1,
            message: format!(
                "Unknown noun type '{}'. Declare it via 'define noun' or import its lexicon pack.",
                noun_type
            ),
            suggested_fix: Some(format!(
                "Add 'define noun {}:' or import the domain lexicon defining '{}'.",
                noun_type, noun_type
            )),
            hoisted: false,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_expr_refs(
    file: &str,
    expr: &Expr,
    line: usize,
    env: &BTreeMap<String, VarInfo>,
    active: &ActiveLexicon,
    future_bindings: Option<&BTreeMap<String, String>>,
    mut data_deps: Option<&mut BTreeSet<String>>,
    local_vars: &BTreeMap<String, Option<OntoAtom>>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut idents = BTreeSet::new();
    expr.collect_root_idents(&mut idents);
    for id in idents {
        if let Some(b) = active.banned.get(&id) {
            let code = match b.kind {
                BannedKind::Pronoun => "DanglingPronounForbidden",
                _ => "WishyWashyTermForbidden",
            };
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: code.to_string(),
                rule: RuleAnchor::Ci2LexiconClean,
                file: file.to_string(),
                line,
                column: 1,
                message: format!(
                    "Banned {} '{}' referenced in expression.",
                    b.kind.as_str(),
                    id
                ),
                suggested_fix: Some(b.hint.clone()),
                hoisted: false,
            });
            continue;
        }
        if local_vars.contains_key(&id) {
            continue;
        }
        if let Some(info) = env.get(&id) {
            if let (Some(deps), Some(prod)) = (data_deps.as_deref_mut(), &info.producer_step) {
                deps.insert(prod.clone());
            }
            continue;
        }
        if let Some(future) = future_bindings {
            if let Some(prod_step) = future.get(&id) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "ForwardReferenceForbidden".to_string(),
                    rule: RuleAnchor::Ci8DagClosed,
                    file: file.to_string(),
                    line,
                    column: 1,
                    message: format!(
                        "Forward reference to '{}' (produced downstream by step '{}') violates strict DAG causal order.",
                        id, prod_step
                    ),
                    suggested_fix: Some(format!("Reorder steps so '{}' executes before referencing '{}'.", prod_step, id)),
                    hoisted: false,
                });
                continue;
            }
        }
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "UnboundIdentifier".to_string(),
            rule: RuleAnchor::Rf2Closure,
            file: file.to_string(),
            line,
            column: 1,
            message: format!(
                "Unbound identifier '{}' (RF2 closure: no undeclared free variables).",
                id
            ),
            suggested_fix: Some(format!(
                "Declare '{}' in a 'given' premise or yield it from an upstream step.",
                id
            )),
            hoisted: false,
        });
    }
}

fn collect_yield_names(stmts: &[Stmt], out: &mut Vec<String>) {
    let mut pairs = Vec::new();
    collect_yield_bindings(stmts, &mut pairs);
    for (n, _) in pairs {
        out.push(n);
    }
}

fn collect_yield_bindings(stmts: &[Stmt], out: &mut Vec<(String, String)>) {
    for st in stmts {
        match st {
            Stmt::Quarantine { body, .. }
            | Stmt::WhileLoop { body, .. }
            | Stmt::ForEach { body, .. } => {
                collect_yield_bindings(body, out);
            }
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (_, b, _) in branches {
                    collect_yield_bindings(b, out);
                }
                if let Some(ob) = otherwise {
                    collect_yield_bindings(ob, out);
                }
            }
            Stmt::Hold { .. } => {}
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    for b in &cl.yields {
                        out.push((b.name.clone(), b.noun_type.clone()));
                    }
                }
            }
        }
    }
}

fn checker_stmt_diverges_on_hold(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Hold { .. } => true,
        Stmt::Quarantine { body, .. } => checker_stmts_diverge_on_hold(body),
        Stmt::When {
            branches,
            otherwise: Some(ob),
            ..
        } => {
            !branches.is_empty()
                && branches
                    .iter()
                    .all(|(_, b, _)| checker_stmts_diverge_on_hold(b))
                && checker_stmts_diverge_on_hold(ob)
        }
        _ => false,
    }
}

fn checker_stmts_diverge_on_hold(stmts: &[Stmt]) -> bool {
    stmts.iter().any(checker_stmt_diverges_on_hold)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OntoAtom {
    FoundationNull,
    RuntimeNull,
    NumZero,
    Numeric,
    Fibre0H,
    Fibre0D,
    Vertex0000,
    Anchor00_8,
    ScopeB0,
}

impl OntoAtom {
    fn is_numeric_category(self) -> bool {
        matches!(self, Self::NumZero | Self::Numeric)
    }

    fn is_non_numeric_onto_token(self) -> bool {
        matches!(
            self,
            Self::Fibre0H | Self::Fibre0D | Self::Vertex0000 | Self::Anchor00_8 | Self::ScopeB0
        )
    }
}

fn unify_onto_atoms(a: Option<OntoAtom>, b: Option<OntoAtom>) -> Option<OntoAtom> {
    match (a, b) {
        (Some(x), Some(y)) if x == y => Some(x),
        (Some(x), Some(y)) if x.is_numeric_category() && y.is_numeric_category() => {
            Some(OntoAtom::Numeric)
        }
        _ => None,
    }
}

fn classify_onto_atom(
    expr: &Expr,
    env: &BTreeMap<String, VarInfo>,
    local_vars: &BTreeMap<String, Option<OntoAtom>>,
) -> Option<OntoAtom> {
    match expr {
        Expr::FoundationNull => Some(OntoAtom::FoundationNull),
        Expr::Null => Some(OntoAtom::RuntimeNull),
        Expr::Int(0) => Some(OntoAtom::NumZero),
        Expr::Int(_) => Some(OntoAtom::Numeric),
        Expr::Hinge0H => Some(OntoAtom::Fibre0H),
        Expr::Dwell0D => Some(OntoAtom::Fibre0D),
        Expr::Vertex0000 => Some(OntoAtom::Vertex0000),
        Expr::Anchor00_8 => Some(OntoAtom::Anchor00_8),
        Expr::ScopeB0 => Some(OntoAtom::ScopeB0),
        Expr::Ident(id) => {
            if let Some(local_oa) = local_vars.get(id) {
                return *local_oa;
            }
            if let Some(v) = env.get(id) {
                if v.is_foundation_null {
                    Some(OntoAtom::FoundationNull)
                } else {
                    v.onto_atom
                }
            } else {
                None
            }
        }
        Expr::Unary {
            op: UnaryOp::Neg,
            operand,
        } => match classify_onto_atom(operand, env, local_vars) {
            Some(oa) if oa.is_non_numeric_onto_token() || oa == OntoAtom::FoundationNull => None,
            _ => Some(OntoAtom::Numeric),
        },
        Expr::Binary {
            op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div,
            ..
        } => Some(OntoAtom::Numeric),
        _ => None,
    }
}

fn check_expr_ontology(
    file: &str,
    expr: &Expr,
    line: usize,
    env: &BTreeMap<String, VarInfo>,
    local_vars: &BTreeMap<String, Option<OntoAtom>>,
    diags: &mut Vec<Diagnostic>,
) {
    match expr {
        Expr::FoundationNull
        | Expr::Null
        | Expr::Hinge0H
        | Expr::Dwell0D
        | Expr::Vertex0000
        | Expr::Anchor00_8
        | Expr::ScopeB0
        | Expr::Bool(_)
        | Expr::Int(_)
        | Expr::Str(_)
        | Expr::Ident(_) => {}
        Expr::Field { base, field } => {
            check_expr_ontology(file, base, line, env, local_vars, diags);
            if let Expr::Ident(bname) = base.as_ref() {
                if !local_vars.contains_key(bname) {
                    if let Some(info) = env.get(bname) {
                        if info.noun_type == "distribution"
                            && !matches!(field.as_str(), "total" | "states" | "shells" | "horizon")
                        {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "UnknownDistributionField".to_string(),
                                rule: RuleAnchor::Ci7AnchorsPrecise,
                                file: file.to_string(),
                                line,
                                column: 5,
                                message: format!(
                                    "Unknown field '.{}' on distribution '{}'; supported fields: total, states, shells, horizon.",
                                    field, bname
                                ),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                    }
                }
            }
        }
        Expr::Call { callee, args } => {
            if matches!(callee.as_str(), "inf" | "infinity" | "float_inf") {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "IllicitNullInfinityCoercion".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: file.to_string(),
                    line,
                    column: 5,
                    message: format!("Machine infinity call '{}()' is forbidden.", callee),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
            for a in args {
                check_expr_ontology(file, a, line, env, local_vars, diags);
                if a.contains_foundation_null() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "IllicitNullInfinityCoercion".to_string(),
                        rule: RuleAnchor::Rf1DistinctionPrecedes,
                        file: file.to_string(),
                        line,
                        column: 5,
                        message: format!(
                            "Foundational Null/∞ cannot be passed as argument to '{}()'.",
                            callee
                        ),
                        suggested_fix: None,
                        hoisted: false,
                    });
                }
            }
        }
        Expr::Tuple(xs) | Expr::List(xs) | Expr::Set(xs) => {
            for x in xs {
                check_expr_ontology(file, x, line, env, local_vars, diags);
            }
        }
        Expr::Window { start, end } => {
            check_expr_ontology(file, start, line, env, local_vars, diags);
            check_expr_ontology(file, end, line, env, local_vars, diags);
            if start.contains_foundation_null()
                || end.contains_foundation_null()
                || matches!(start.as_ref(), Expr::Null)
                || matches!(end.as_ref(), Expr::Null)
            {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "IllicitNullInfinityCoercion".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: file.to_string(),
                    line,
                    column: 5,
                    message: "Half-open window endpoints must be finite exact integers; Null/∞ is forbidden.".to_string(),
                    suggested_fix: None,
                    hoisted: false,
                });
            } else if classify_onto_atom(start, env, local_vars)
                .is_some_and(OntoAtom::is_non_numeric_onto_token)
                || classify_onto_atom(end, env, local_vars)
                    .is_some_and(OntoAtom::is_non_numeric_onto_token)
            {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "OntologicalCategoryMismatch".to_string(),
                    rule: RuleAnchor::Rf1DistinctionPrecedes,
                    file: file.to_string(),
                    line,
                    column: 5,
                    message: "Half-open window endpoints cannot use non-numeric structural/address tokens.".to_string(),
                    suggested_fix: None,
                    hoisted: false,
                });
            }
        }
        Expr::Unary { op, operand } => {
            check_expr_ontology(file, operand, line, env, local_vars, diags);
            if matches!(op, UnaryOp::Neg) {
                if operand.contains_foundation_null() || matches!(operand.as_ref(), Expr::Null) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "IllicitNullInfinityCoercion".to_string(),
                        rule: RuleAnchor::Rf1DistinctionPrecedes,
                        file: file.to_string(),
                        line,
                        column: 5,
                        message: "Cannot negate foundational Null/∞ or absent null as a number."
                            .to_string(),
                        suggested_fix: None,
                        hoisted: false,
                    });
                } else if classify_onto_atom(operand, env, local_vars)
                    .is_some_and(OntoAtom::is_non_numeric_onto_token)
                {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "OntologicalCategoryMismatch".to_string(),
                        rule: RuleAnchor::Rf1DistinctionPrecedes,
                        file: file.to_string(),
                        line,
                        column: 5,
                        message: "Cannot apply unary numeric '-' to non-numeric structural/address token.".to_string(),
                        suggested_fix: None,
                        hoisted: false,
                    });
                }
            }
        }
        Expr::Binary { op, left, right } => {
            check_expr_ontology(file, left, line, env, local_vars, diags);
            check_expr_ontology(file, right, line, env, local_vars, diags);
            match op {
                BinaryOp::Add
                | BinaryOp::Sub
                | BinaryOp::Mul
                | BinaryOp::Div
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq => {
                    if left.contains_foundation_null()
                        || right.contains_foundation_null()
                        || matches!(left.as_ref(), Expr::Null)
                        || matches!(right.as_ref(), Expr::Null)
                    {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "IllicitNullInfinityCoercion".to_string(),
                            rule: RuleAnchor::Rf1DistinctionPrecedes,
                            file: file.to_string(),
                            line,
                            column: 5,
                            message: format!(
                                "Cannot apply numeric operator '{}' to foundational Null/∞ or absent null.",
                                op.as_str()
                            ),
                            suggested_fix: None,
                            hoisted: false,
                        });
                    } else if classify_onto_atom(left, env, local_vars)
                        .is_some_and(OntoAtom::is_non_numeric_onto_token)
                        || classify_onto_atom(right, env, local_vars)
                            .is_some_and(OntoAtom::is_non_numeric_onto_token)
                    {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "OntologicalCategoryMismatch".to_string(),
                            rule: RuleAnchor::Rf1DistinctionPrecedes,
                            file: file.to_string(),
                            line,
                            column: 5,
                            message: format!(
                                "Cannot apply numeric operator '{}' directly to structural trit, Q4 vertex 0000, anchor 00_8, or scope B_0.",
                                op.as_str()
                            ),
                            suggested_fix: None,
                            hoisted: false,
                        });
                    }
                }
                BinaryOp::Eq | BinaryOp::NotEq => {
                    let la = classify_onto_atom(left, env, local_vars);
                    let ra = classify_onto_atom(right, env, local_vars);
                    match (la, ra) {
                        (Some(OntoAtom::FoundationNull), Some(other))
                        | (Some(other), Some(OntoAtom::FoundationNull))
                            if other != OntoAtom::FoundationNull =>
                        {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "IllicitNullInfinityCoercion".to_string(),
                                rule: RuleAnchor::Rf1DistinctionPrecedes,
                                file: file.to_string(),
                                line,
                                column: 5,
                                message: "Foundational Null/∞ is distinct from numeric 0, runtime null, 0_D, 0_H, 0000, 00_8, and B_0.".to_string(),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                        (Some(OntoAtom::FoundationNull), None)
                        | (None, Some(OntoAtom::FoundationNull)) => {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "IllicitNullInfinityCoercion".to_string(),
                                rule: RuleAnchor::Rf1DistinctionPrecedes,
                                file: file.to_string(),
                                line,
                                column: 5,
                                message: "Foundational Null/∞ cannot be compared against finite runtime expressions.".to_string(),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                        (Some(a), Some(b))
                            if a != OntoAtom::RuntimeNull
                                && b != OntoAtom::RuntimeNull
                                && !(a == b
                                    || (a.is_numeric_category() && b.is_numeric_category())) =>
                        {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "OntologicalCategoryMismatch".to_string(),
                                rule: RuleAnchor::Rf1DistinctionPrecedes,
                                file: file.to_string(),
                                line,
                                column: 5,
                                message: "Numeric 0, fibre 0_D, fibre 0_H, vertex 0000, anchor 00_8, and scope B_0 have distinct ontological categories and cannot be equated.".to_string(),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                        _ => {}
                    }
                }
                BinaryOp::In | BinaryOp::And | BinaryOp::Or => {
                    if left.contains_foundation_null() || right.contains_foundation_null() {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "IllicitNullInfinityCoercion".to_string(),
                            rule: RuleAnchor::Rf1DistinctionPrecedes,
                            file: file.to_string(),
                            line,
                            column: 5,
                            message: format!(
                                "Foundational Null/∞ cannot participate in '{}' predicate.",
                                op.as_str()
                            ),
                            suggested_fix: None,
                            hoisted: false,
                        });
                    }
                }
            }
        }
    }
}

fn topo_sort_nodes(file: &str, nodes: Vec<NodeIr>, diags: &mut Vec<Diagnostic>) -> Vec<NodeIr> {
    let mut by_id: BTreeMap<String, NodeIr> = BTreeMap::new();
    for n in nodes {
        by_id.insert(n.id.clone(), n);
    }

    let mut in_deg: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, n) in &by_id {
        let mut all_deps = BTreeSet::new();
        for d in &n.depends_on_data {
            if d != id && by_id.contains_key(d) {
                all_deps.insert(d.clone());
            }
        }
        for d in &n.depends_on_order {
            if d == id {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "CycleDetected".to_string(),
                    rule: RuleAnchor::Ci8DagClosed,
                    file: file.to_string(),
                    line: n.line,
                    column: 5,
                    message: format!("Self-cycle detected on step '{}'.", id),
                    suggested_fix: Some("Remove self-dependency from 'after'.".to_string()),
                    hoisted: false,
                });
            } else if by_id.contains_key(d) {
                all_deps.insert(d.clone());
            }
        }
        in_deg.insert(id.clone(), all_deps.len());
        for d in all_deps {
            dependents.entry(d).or_default().push(id.clone());
        }
    }

    // Kahn's algorithm with deterministic lexicographical tie-breaking & exact rank tracking.
    let mut ready: BTreeSet<(usize, String)> = BTreeSet::new();
    let mut ranks: BTreeMap<String, usize> = BTreeMap::new();
    for (id, &deg) in &in_deg {
        if deg == 0 {
            ranks.insert(id.clone(), 0);
            ready.insert((0, id.clone()));
        }
    }

    let mut ordered = Vec::new();
    while let Some((rank, id)) = ready.pop_first() {
        if let Some(mut node) = by_id.remove(&id) {
            node.rank = rank;
            ordered.push(node);
        }
        if let Some(children) = dependents.get(&id) {
            for child in children {
                let entry = ranks.entry(child.clone()).or_insert(0);
                *entry = (*entry).max(rank + 1);
                if let Some(deg) = in_deg.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert((*ranks.get(child).unwrap_or(&0), child.clone()));
                    }
                }
            }
        }
    }

    if !by_id.is_empty() {
        let cycle_members: Vec<String> = by_id.keys().cloned().collect();
        let first_line = by_id.values().next().map(|n| n.line).unwrap_or(1);
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "CycleDetected".to_string(),
            rule: RuleAnchor::Ci8DagClosed,
            file: file.to_string(),
            line: first_line,
            column: 5,
            message: format!(
                "Dependency cycle detected among steps: [{}]. Instructions must form a strict DAG.",
                cycle_members.join(", ")
            ),
            suggested_fix: Some(
                "Break the cycle so every step depends strictly on earlier steps.".to_string(),
            ),
            hoisted: false,
        });
        for (_, n) in by_id {
            ordered.push(n);
        }
    }

    ordered
}
