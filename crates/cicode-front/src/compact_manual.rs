//! Pure-Rust compact structured-English parser, catalog binder, and deterministic core `.ci` expander.
//!
//! Covers:
//! - Compositional, catalog-driven `use manual <domain>.` + `show <measure> of <subject> <interval>.`
//!   reproducing exact byte-identical `expanded.ci` and `cicode.manual.source-map.v1` JSON.
//! - Case, tab, and CRLF whitespace normalization with preserved 1-based Unicode code-point spans.
//! - Versioned `cicode.timeline.bip-map.v1` compact recurrence profile (`repeat event <ID> every <STRIDE> bips.`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cicode_core::json::{JsonValue, parse_json};
use cicode_core::sha256::sha256_hex;

pub const MANUAL_SOURCE_MAP_SCHEMA: &str = "cicode.manual.source-map.v1";
pub const COMPACT_CATALOG_SCHEMA: &str = "cicode.compact.catalog.v1";
pub const TIMELINE_SOURCE_MAP_SCHEMA: &str = "cicode.timeline.bip-map.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactCompileError {
    pub code: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
}

impl fmt::Display for CompactCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}: {}",
            self.line, self.column, self.code, self.message
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupBinding {
    pub subject: String,
    pub interval: String,
    pub module: String,
    pub binding: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainCatalogEntry {
    pub name: String,
    pub scope_name: String,
    pub setups: Vec<SetupBinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeasureCatalogEntry {
    pub phrase: String,
    pub metric_id: String,
    pub owner: String,
    pub operation: String,
    pub unit: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactCatalog {
    pub domains: BTreeMap<String, DomainCatalogEntry>,
    pub measures: BTreeMap<String, MeasureCatalogEntry>,
}

impl CompactCatalog {
    /// Frozen default manual catalog matching R05/R08 Manual I & Manual II reader bindings.
    pub fn builtin_manuals() -> Self {
        let mut domains = BTreeMap::new();
        domains.insert(
            "one".to_string(),
            DomainCatalogEntry {
                name: "one".to_string(),
                scope_name: "manual_one".to_string(),
                setups: vec![SetupBinding {
                    subject: "adjacent squares".to_string(),
                    interval: "before and after fold".to_string(),
                    module: "manual_one_view".to_string(),
                    binding: "aod.manual1.RC-035.two-square-fold".to_string(),
                }],
            },
        );
        domains.insert(
            "two".to_string(),
            DomainCatalogEntry {
                name: "two".to_string(),
                scope_name: "manual_two".to_string(),
                setups: vec![SetupBinding {
                    subject: "prepared neutral hydrogen isotopes".to_string(),
                    interval: "over the first coupled round".to_string(),
                    module: "manual_two_view".to_string(),
                    binding: "aod.manual2.coupled-neutral-HDT.round1".to_string(),
                }],
            },
        );

        let mut measures = BTreeMap::new();
        for (phrase, metric_id, owner, operation, unit) in [
            (
                "exposed perimeter",
                "exposed_perimeter",
                "one",
                "show_exposed_perimeter",
                "unit edge length",
            ),
            (
                "occupied area",
                "occupied_area",
                "one",
                "show_occupied_area",
                "unit cell area",
            ),
            (
                "signed contact current",
                "signed_contact_current",
                "two",
                "show_signed_contact_current",
                "signed native current",
            ),
            (
                "absolute contact burden",
                "absolute_contact_burden",
                "two",
                "show_absolute_contact_burden",
                "absolute native burden",
            ),
        ] {
            measures.insert(
                phrase.to_string(),
                MeasureCatalogEntry {
                    phrase: phrase.to_string(),
                    metric_id: metric_id.to_string(),
                    owner: owner.to_string(),
                    operation: operation.to_string(),
                    unit: unit.to_string(),
                },
            );
        }

        Self { domains, measures }
    }

    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let root = parse_json(text)?;
        if let Some(schema) = root.get("schema").and_then(JsonValue::as_str) {
            if schema != COMPACT_CATALOG_SCHEMA {
                return Err(format!(
                    "unsupported compact catalog schema '{}', expected '{}'",
                    schema, COMPACT_CATALOG_SCHEMA
                ));
            }
        }
        let dom_arr = root
            .get("domains")
            .and_then(JsonValue::as_array)
            .ok_or("catalog missing 'domains' array")?;
        let meas_arr = root
            .get("measures")
            .and_then(JsonValue::as_array)
            .ok_or("catalog missing 'measures' array")?;

        let mut domains = BTreeMap::new();
        for d in dom_arr {
            let name = normalize_phrase(
                d.get("name")
                    .and_then(JsonValue::as_str)
                    .ok_or("domain missing 'name'")?,
            )?;
            let scope_name = d
                .get("scope_name")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("manual_{}", name.replace(' ', "_").replace('-', "_")));
            let mut setups = Vec::new();
            if let Some(s_arr) = d.get("setups").and_then(JsonValue::as_array) {
                for s in s_arr {
                    let subject = normalize_phrase(
                        s.get("subject")
                            .and_then(JsonValue::as_str)
                            .ok_or("setup missing 'subject'")?,
                    )?;
                    let interval = normalize_phrase(
                        s.get("interval")
                            .and_then(JsonValue::as_str)
                            .ok_or("setup missing 'interval'")?,
                    )?;
                    let module = s
                        .get("module")
                        .and_then(JsonValue::as_str)
                        .ok_or("setup missing 'module'")?
                        .to_string();
                    let binding = s
                        .get("binding")
                        .and_then(JsonValue::as_str)
                        .ok_or("setup missing 'binding'")?
                        .to_string();
                    if setups
                        .iter()
                        .any(|x: &SetupBinding| x.subject == subject && x.interval == interval)
                    {
                        return Err(format!(
                            "duplicate subject/interval binding ('{}', '{}') in domain '{}'",
                            subject, interval, name
                        ));
                    }
                    setups.push(SetupBinding {
                        subject,
                        interval,
                        module,
                        binding,
                    });
                }
            } else {
                let subject = normalize_phrase(
                    d.get("subject")
                        .and_then(JsonValue::as_str)
                        .ok_or("domain missing 'subject' or 'setups'")?,
                )?;
                let interval = normalize_phrase(
                    d.get("interval")
                        .and_then(JsonValue::as_str)
                        .ok_or("domain missing 'interval'")?,
                )?;
                let module = d
                    .get("module")
                    .and_then(JsonValue::as_str)
                    .ok_or("domain missing 'module'")?
                    .to_string();
                let binding = d
                    .get("binding")
                    .and_then(JsonValue::as_str)
                    .ok_or("domain missing 'binding'")?
                    .to_string();
                setups.push(SetupBinding {
                    subject,
                    interval,
                    module,
                    binding,
                });
            }
            if setups.is_empty() {
                return Err(format!(
                    "domain '{}' must declare at least one setup binding",
                    name
                ));
            }
            if domains.contains_key(&name) {
                return Err(format!("duplicate domain '{}' in compact catalog", name));
            }
            domains.insert(
                name.clone(),
                DomainCatalogEntry {
                    name,
                    scope_name,
                    setups,
                },
            );
        }

        let mut measures = BTreeMap::new();
        for m in meas_arr {
            let phrase = normalize_phrase(
                m.get("phrase")
                    .and_then(JsonValue::as_str)
                    .ok_or("measure missing 'phrase'")?,
            )?;
            let default_metric = phrase.replace(' ', "_").replace('-', "_");
            let metric_id = m
                .get("metric_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&default_metric)
                .to_string();
            let owner = normalize_phrase(
                m.get("owner")
                    .and_then(JsonValue::as_str)
                    .ok_or("measure missing 'owner'")?,
            )?;
            if !domains.contains_key(&owner) {
                return Err(format!(
                    "measure '{}' references undeclared owner domain '{}'",
                    phrase, owner
                ));
            }
            let operation = m
                .get("operation")
                .and_then(JsonValue::as_str)
                .ok_or("measure missing 'operation'")?
                .to_string();
            let unit = m
                .get("unit")
                .and_then(JsonValue::as_str)
                .unwrap_or("native unit")
                .to_string();
            if measures.contains_key(&phrase) {
                return Err(format!("ambiguous duplicate measure phrase '{}'", phrase));
            }
            measures.insert(
                phrase.clone(),
                MeasureCatalogEntry {
                    phrase,
                    metric_id,
                    owner,
                    operation,
                    unit,
                },
            );
        }

        Ok(Self { domains, measures })
    }

    pub fn to_json(&self) -> JsonValue {
        let domains_json: Vec<JsonValue> = self
            .domains
            .values()
            .map(|d| {
                let setups: Vec<JsonValue> = d
                    .setups
                    .iter()
                    .map(|s| {
                        JsonValue::from_entries(vec![
                            ("binding", JsonValue::Str(s.binding.clone())),
                            ("interval", JsonValue::Str(s.interval.clone())),
                            ("module", JsonValue::Str(s.module.clone())),
                            ("subject", JsonValue::Str(s.subject.clone())),
                        ])
                    })
                    .collect();
                JsonValue::from_entries(vec![
                    ("name", JsonValue::Str(d.name.clone())),
                    ("scope_name", JsonValue::Str(d.scope_name.clone())),
                    ("setups", JsonValue::Array(setups)),
                ])
            })
            .collect();
        let measures_json: Vec<JsonValue> = self
            .measures
            .values()
            .map(|m| {
                JsonValue::from_entries(vec![
                    ("metric_id", JsonValue::Str(m.metric_id.clone())),
                    ("operation", JsonValue::Str(m.operation.clone())),
                    ("owner", JsonValue::Str(m.owner.clone())),
                    ("phrase", JsonValue::Str(m.phrase.clone())),
                    ("unit", JsonValue::Str(m.unit.clone())),
                ])
            })
            .collect();
        JsonValue::from_entries(vec![
            ("domains", JsonValue::Array(domains_json)),
            ("measures", JsonValue::Array(measures_json)),
            ("schema", JsonValue::Str(COMPACT_CATALOG_SCHEMA.to_string())),
        ])
    }

    pub fn sha256(&self) -> String {
        sha256_hex(self.to_json().to_canonical_string().as_bytes())
    }

    /// Resolves `(scope_name, setup_binding, metric_id) -> (module, operation)` for backend lowering.
    pub fn resolve_lowering(
        &self,
        scope_name: &str,
        setup_binding: &str,
        metric_id: &str,
    ) -> Result<(String, String), String> {
        let dom = self
            .domains
            .values()
            .find(|d| d.scope_name == scope_name)
            .ok_or_else(|| format!("unsupported native manual scope '{}'", scope_name))?;
        let setup = dom
            .setups
            .iter()
            .find(|s| s.binding == setup_binding)
            .ok_or_else(|| {
                "HOLD_MANUAL_SETUP: frozen setup is absent or differs from the bound producer"
                    .to_string()
            })?;
        let meas = self
            .measures
            .values()
            .find(|m| m.owner == dom.name && m.metric_id == metric_id)
            .ok_or_else(|| format!("unbound metric '{}' for {}", metric_id, setup_binding))?;
        Ok((setup.module.clone(), meas.operation.clone()))
    }

    fn uses_digits_or_hyphens(&self) -> (bool, bool) {
        let mut digits = false;
        let mut hyphens = false;
        let mut inspect = |s: &str| {
            for c in s.chars() {
                if c.is_ascii_digit() {
                    digits = true;
                }
                if c == '-' {
                    hyphens = true;
                }
            }
        };
        for d in self.domains.values() {
            inspect(&d.name);
            for s in &d.setups {
                inspect(&s.subject);
                inspect(&s.interval);
            }
        }
        for m in self.measures.values() {
            inspect(&m.phrase);
        }
        (digits, hyphens)
    }
}

fn normalize_phrase(raw: &str) -> Result<String, String> {
    let words: Vec<String> = raw
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if words.is_empty() {
        return Err("empty catalog phrase".to_string());
    }
    Ok(words.join(" "))
}

fn first_two_compact_header_words(source: &str) -> Option<(String, String)> {
    let mut words = Vec::with_capacity(2);
    for line in source.split('\n') {
        let before_comment = line.split('#').next().unwrap_or("");
        for tok in before_comment.split_whitespace() {
            let clean = tok.trim_end_matches('.');
            if !clean.is_empty() {
                words.push(clean.to_ascii_lowercase());
                if words.len() == 2 {
                    let w1 = words.pop().unwrap();
                    let w0 = words.pop().unwrap();
                    return Some((w0, w1));
                }
            }
        }
    }
    None
}

/// Detects whether raw UTF-8 text begins with a compact structured-English header
/// (`use manual ...` or `use timeline ...`), ignoring leading/inline whitespace and `#` comments.
pub fn is_compact_source(source: &str) -> bool {
    matches!(
        first_two_compact_header_words(source).as_ref(),
        Some((w0, w1)) if w0 == "use" && (w1 == "manual" || w1 == "timeline")
    )
}

pub fn decode_utf8_located(bytes: &[u8]) -> Result<&str, CompactCompileError> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok(s),
        Err(err) => {
            let prefix = std::str::from_utf8(&bytes[..err.valid_up_to()]).unwrap_or("");
            let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
            let after_nl = prefix.rsplit('\n').next().unwrap_or(prefix);
            let column = after_nl.chars().count() + 1;
            Err(CompactCompileError {
                code: "encoding".to_string(),
                line,
                column,
                message: "expected UTF-8".to_string(),
            })
        }
    }
}

#[derive(Clone, Debug)]
struct SourceIndex {
    chars: Vec<char>,
    line_starts: Vec<usize>,
}

impl SourceIndex {
    fn new(decoded: &str) -> Self {
        let chars: Vec<char> = decoded.chars().collect();
        let mut line_starts = vec![0usize];
        for (idx, ch) in chars.iter().enumerate() {
            if *ch == '\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { chars, line_starts }
    }

    fn location(&self, char_offset: usize) -> (usize, usize) {
        let line = self
            .line_starts
            .partition_point(|&start| start <= char_offset);
        let col = char_offset - self.line_starts[line - 1] + 1;
        (line, col)
    }

    fn error(&self, code: &str, char_offset: usize, message: String) -> CompactCompileError {
        let (line, column) = self.location(char_offset);
        CompactCompileError {
            code: code.to_string(),
            line,
            column,
            message,
        }
    }
}

#[derive(Clone, Debug)]
struct CompactToken {
    value: String,
    start: usize,
    end: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactExpansion {
    pub kind: CompactProfileKind,
    pub expanded_source: String,
    pub source_map: JsonValue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactProfileKind {
    Manual { manual: String },
    Timeline { context: String },
}

pub fn expand_compact_bytes(
    source_bytes: &[u8],
    catalog: &CompactCatalog,
) -> Result<CompactExpansion, CompactCompileError> {
    let decoded = decode_utf8_located(source_bytes)?;
    let source_sha256 = sha256_hex(source_bytes);
    if starts_with_use_timeline(decoded) {
        expand_timeline_source(decoded, &source_sha256)
    } else {
        expand_manual_source(decoded, &source_sha256, catalog)
    }
}

fn starts_with_use_timeline(source: &str) -> bool {
    matches!(
        first_two_compact_header_words(source).as_ref(),
        Some((w0, w1)) if w0 == "use" && w1 == "timeline"
    )
}

fn tokenize_manual(
    index: &SourceIndex,
    allow_digits: bool,
    allow_hyphens: bool,
) -> Result<Vec<CompactToken>, CompactCompileError> {
    let mut tokens = Vec::new();
    let n = index.chars.len();
    let mut i = 0usize;
    while i < n {
        let ch = index.chars[i];
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            i += 1;
            continue;
        }
        if ch == '#' {
            while i < n && index.chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '.' {
            tokens.push(CompactToken {
                value: ".".to_string(),
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        let is_word_char = |c: char| -> bool {
            c.is_ascii_alphabetic()
                || (allow_digits && c.is_ascii_digit())
                || (allow_hyphens && c == '-')
        };
        if is_word_char(ch) {
            let start = i;
            let mut word = String::new();
            while i < n && is_word_char(index.chars[i]) {
                word.push(index.chars[i].to_ascii_lowercase());
                i += 1;
            }
            tokens.push(CompactToken {
                value: word,
                start,
                end: i,
            });
            continue;
        }
        return Err(index.error("lex", i, format!("unsupported character {:?}", ch)));
    }
    tokens.push(CompactToken {
        value: String::new(),
        start: n,
        end: n,
    });
    Ok(tokens)
}

struct ManualParser<'a> {
    index: &'a SourceIndex,
    tokens: Vec<CompactToken>,
    pos: usize,
}

impl<'a> ManualParser<'a> {
    fn phrase(
        &mut self,
        alternatives: &[String],
    ) -> Result<(String, (usize, usize)), CompactCompileError> {
        let start = self.tokens[self.pos].start;
        let mut candidates: Vec<(&String, Vec<&str>)> = alternatives
            .iter()
            .map(|p| (p, p.split_whitespace().collect()))
            .collect();
        let max_len = candidates.iter().map(|(_, w)| w.len()).max().unwrap_or(0);
        for depth in 0..max_len {
            let tok = &self.tokens[self.pos];
            let mut expected_set = BTreeSet::new();
            for (_, words) in &candidates {
                if let Some(w) = words.get(depth) {
                    expected_set.insert(*w);
                }
            }
            candidates.retain(|(_, words)| words.get(depth) == Some(&tok.value.as_str()));
            if candidates.is_empty() {
                let expected: Vec<&str> = expected_set.into_iter().collect();
                let got = if tok.value.is_empty() {
                    "end of input"
                } else {
                    tok.value.as_str()
                };
                return Err(self.index.error(
                    "syntax",
                    tok.start,
                    format!("expected {}, got {}", expected.join(" or "), got),
                ));
            }
            let tok_end = tok.end;
            self.pos += 1;

            // Check if any longer candidate can continue matching lookahead tokens.
            let next_tok_val = self
                .tokens
                .get(self.pos)
                .map(|t| t.value.as_str())
                .unwrap_or("");
            let longer_matches = candidates.iter().any(|(_, words)| {
                words.len() > depth + 1 && words.get(depth + 1) == Some(&next_tok_val)
            });
            if !longer_matches {
                if let Some((phrase, _)) = candidates
                    .iter()
                    .find(|(_, words)| words.len() == depth + 1)
                {
                    return Ok(((*phrase).clone(), (start, tok_end)));
                }
            }
        }
        Err(self
            .index
            .error("syntax", start, "grammar table is inconsistent".to_string()))
    }
}

fn expand_manual_source(
    decoded: &str,
    source_sha256: &str,
    catalog: &CompactCatalog,
) -> Result<CompactExpansion, CompactCompileError> {
    let index = SourceIndex::new(decoded);
    let (allow_digits, allow_hyphens) = catalog.uses_digits_or_hyphens();
    let tokens = tokenize_manual(&index, allow_digits, allow_hyphens)?;
    let mut parser = ManualParser {
        index: &index,
        tokens,
        pos: 0,
    };

    parser.phrase(&["use manual".to_string()])?;
    let domain_names: Vec<String> = catalog.domains.keys().cloned().collect();
    let (manual_name, _) = parser.phrase(&domain_names)?;
    let domain = catalog.domains.get(&manual_name).expect("matched domain");
    parser.phrase(&[".".to_string()])?;

    let measure_phrases: Vec<String> = catalog.measures.keys().cloned().collect();
    let mut all_subjects_set = BTreeSet::new();
    let mut all_intervals_set = BTreeSet::new();
    for d in catalog.domains.values() {
        for s in &d.setups {
            all_subjects_set.insert(s.subject.clone());
            all_intervals_set.insert(s.interval.clone());
        }
    }
    let all_subjects: Vec<String> = all_subjects_set.into_iter().collect();
    let all_intervals: Vec<String> = all_intervals_set.into_iter().collect();

    struct ParsedObs {
        measure: String,
        subject: String,
        interval: String,
        start: usize,
        end: usize,
        measure_span: (usize, usize),
        subject_span: (usize, usize),
        interval_span: (usize, usize),
    }

    let mut observations = Vec::new();
    let mut active_setup: Option<&SetupBinding> = None;

    while !parser.tokens[parser.pos].value.is_empty() {
        let (_, (start, _)) = parser.phrase(&["show".to_string()])?;
        let (measure, measure_span) = parser.phrase(&measure_phrases)?;
        parser.phrase(&["of".to_string()])?;
        let (subject, subject_span) = parser.phrase(&all_subjects)?;
        let (interval, interval_span) = parser.phrase(&all_intervals)?;
        let (_, (_, end)) = parser.phrase(&[".".to_string()])?;

        let m_entry = catalog.measures.get(&measure).expect("matched measure");
        if m_entry.owner != manual_name {
            return Err(index.error(
                "binding",
                measure_span.0,
                format!("{:?} is unavailable in manual {}", measure, manual_name),
            ));
        }

        let matching_subject: Vec<&SetupBinding> = domain
            .setups
            .iter()
            .filter(|s| s.subject == subject)
            .collect();
        if matching_subject.is_empty() {
            let expected_subj = &domain.setups[0].subject;
            return Err(index.error(
                "binding",
                subject_span.0,
                format!("{:?} requires {:?}", measure, expected_subj),
            ));
        }

        let Some(matched_setup) = matching_subject
            .iter()
            .copied()
            .find(|s| s.interval == interval)
        else {
            let expected_int = &matching_subject[0].interval;
            return Err(index.error(
                "binding",
                interval_span.0,
                format!("{:?} requires {:?}", subject, expected_int),
            ));
        };

        if let Some(prev) = active_setup {
            if prev.binding != matched_setup.binding {
                return Err(index.error(
                    "binding",
                    subject_span.0,
                    format!(
                        "cannot mix setup '{}' with '{}' in single frozen scope",
                        matched_setup.binding, prev.binding
                    ),
                ));
            }
        } else {
            active_setup = Some(matched_setup);
        }

        observations.push(ParsedObs {
            measure,
            subject,
            interval,
            start,
            end,
            measure_span,
            subject_span,
            interval_span,
        });
    }

    if observations.is_empty() {
        return Err(index.error(
            "syntax",
            parser.tokens[parser.pos].start,
            "expected at least one show statement".to_string(),
        ));
    }

    let chosen_setup = active_setup.unwrap_or(&domain.setups[0]);
    let setup_literal = JsonValue::Str(chosen_setup.binding.clone()).to_canonical_string();

    let mut lines: Vec<String> = vec![
        "use lexicon core".to_string(),
        String::new(),
        format!("scope {} frozen:", domain.scope_name),
        format!("    given immutable value setup = {}", setup_literal),
        String::new(),
        "    step admit_setup:".to_string(),
        format!("        verify setup == {} strictly", setup_literal),
        "        otherwise hold with HOLD_MANUAL_SETUP".to_string(),
        String::new(),
    ];

    let mut entries = Vec::new();
    let mut predecessor = "admit_setup".to_string();

    for (idx, obs) in observations.iter().enumerate() {
        let number = idx + 1;
        let m_entry = catalog.measures.get(&obs.measure).expect("measure");
        let node = format!("observation_{}", number);
        lines.push(format!(
            "    step {} passively after {}:",
            node, predecessor
        ));
        lines.push(format!(
            "        observe setup on \"{}\" passively without-back-reaction",
            m_entry.metric_id
        ));
        lines.push(format!(
            "        yielding immutable report result_{}",
            number
        ));
        lines.push(String::new());
        let expanded_ci_line = lines.len() - 2;
        predecessor = node.clone();

        let span_json = |(a, b): (usize, usize)| -> JsonValue {
            let (l1, c1) = index.location(a);
            let (l2, c2) = index.location(b);
            JsonValue::Array(vec![
                JsonValue::Array(vec![JsonValue::Int(l1 as i128), JsonValue::Int(c1 as i128)]),
                JsonValue::Array(vec![JsonValue::Int(l2 as i128), JsonValue::Int(c2 as i128)]),
            ])
        };

        let operand_spans = JsonValue::from_entries(vec![
            ("interval", span_json(obs.interval_span)),
            ("measure", span_json(obs.measure_span)),
            ("subject", span_json(obs.subject_span)),
        ]);

        entries.push(JsonValue::from_entries(vec![
            ("binding", JsonValue::Str(chosen_setup.binding.clone())),
            ("dag_node", JsonValue::Str(node)),
            ("expanded_ci_line", JsonValue::Int(expanded_ci_line as i128)),
            ("interval", JsonValue::Str(obs.interval.clone())),
            ("measure", JsonValue::Str(obs.measure.clone())),
            ("observation", JsonValue::Int(number as i128)),
            ("operand_spans", operand_spans),
            (
                "operation",
                JsonValue::Str(format!(
                    "local::{}::{}",
                    chosen_setup.module, m_entry.operation
                )),
            ),
            ("source_span", span_json((obs.start, obs.end))),
            ("subject", JsonValue::Str(obs.subject.clone())),
            ("unit", JsonValue::Str(m_entry.unit.clone())),
        ]));
    }

    let emit_list: Vec<String> = (1..=entries.len())
        .map(|n| format!("result_{}", n))
        .collect();
    lines.push(format!("    emit {}", emit_list.join(", ")));
    lines.push(String::new());
    lines.push("    falsify when:".to_string());
    lines.push(format!("        setup != {}", setup_literal));

    let expanded_source = format!("{}\n", lines.join("\n"));
    let expanded_sha = sha256_hex(expanded_source.as_bytes());

    let source_map = JsonValue::from_entries(vec![
        ("expanded_ci_sha256", JsonValue::Str(expanded_sha)),
        ("manual", JsonValue::Str(manual_name.clone())),
        ("observations", JsonValue::Array(entries)),
        (
            "schema",
            JsonValue::Str(MANUAL_SOURCE_MAP_SCHEMA.to_string()),
        ),
        ("source_sha256", JsonValue::Str(source_sha256.to_string())),
        (
            "span_convention",
            JsonValue::Str("1-based line and Unicode code-point column, end exclusive".to_string()),
        ),
    ]);

    Ok(CompactExpansion {
        kind: CompactProfileKind::Manual {
            manual: manual_name,
        },
        expanded_source,
        source_map,
    })
}

/// Associates each ordered observation in `cicode.manual.source-map.v1` with its generated `.dec` line
/// and attaches `graph_sha256`, `dag_sha256`, and `dec_sha256`.
pub fn attach_manual_backend_provenance(
    source_map: &mut JsonValue,
    graph_sha256: &str,
    dag_bytes: &[u8],
    dec_source: &str,
) -> Result<(), String> {
    let dec_lines: Vec<&str> = dec_source.lines().collect();
    let mut prior = 0usize;

    let Some(JsonValue::Object(root)) = Some(source_map) else {
        return Err("source_map must be a JSON object".to_string());
    };
    root.insert(
        "graph_sha256".to_string(),
        JsonValue::Str(graph_sha256.to_string()),
    );
    root.insert(
        "dag_sha256".to_string(),
        JsonValue::Str(sha256_hex(dag_bytes)),
    );
    root.insert(
        "dec_sha256".to_string(),
        JsonValue::Str(sha256_hex(dec_source.as_bytes())),
    );

    if let Some(JsonValue::Array(obs_arr)) = root.get_mut("observations") {
        for item in obs_arr.iter_mut() {
            let op = item
                .get("operation")
                .and_then(JsonValue::as_str)
                .ok_or("observation missing operation")?
                .to_string();
            let symbol = op.rsplit("::").next().unwrap_or(&op);
            let target_suffix = format!("{}()", symbol);
            let found = (prior..dec_lines.len())
                .find(|&i| dec_lines[i].trim_end().ends_with(&target_suffix))
                .ok_or_else(|| format!("missing expected native call: {}", symbol))?;
            if let JsonValue::Object(obj) = item {
                obj.insert(
                    "generated_line".to_string(),
                    JsonValue::Int((found + 1) as i128),
                );
            }
            prior = found + 1;
        }
    }
    Ok(())
}

// ============================================================================
// Compact Completed-Bip Timeline Profile (`cicode.timeline.bip-map.v1`)
// ============================================================================

fn tokenize_timeline(index: &SourceIndex) -> Result<Vec<CompactToken>, CompactCompileError> {
    let mut tokens = Vec::new();
    let n = index.chars.len();
    let mut i = 0usize;
    while i < n {
        let ch = index.chars[i];
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            i += 1;
            continue;
        }
        if ch == '#' {
            while i < n && index.chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '.' || ch == ',' {
            // Note: keep `14.5` as a single numeric token so fractional intervals are caught accurately!
            tokens.push(CompactToken {
                value: ch.to_string(),
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        if ch.is_ascii_digit() || ch == '-' {
            let start = i;
            let mut num_tok = String::new();
            if ch == '-' {
                num_tok.push('-');
                i += 1;
            }
            while i < n && index.chars[i].is_ascii_digit() {
                num_tok.push(index.chars[i]);
                i += 1;
            }
            // Check fractional `/` or decimal `.digit` inside numeric literal.
            if i < n && index.chars[i] == '/' {
                num_tok.push('/');
                i += 1;
                while i < n && index.chars[i].is_ascii_digit() {
                    num_tok.push(index.chars[i]);
                    i += 1;
                }
            } else if i + 1 < n && index.chars[i] == '.' && index.chars[i + 1].is_ascii_digit() {
                num_tok.push('.');
                i += 1;
                while i < n && index.chars[i].is_ascii_digit() {
                    num_tok.push(index.chars[i]);
                    i += 1;
                }
            }
            tokens.push(CompactToken {
                value: num_tok,
                start,
                end: i,
            });
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            let mut w = String::new();
            while i < n
                && (index.chars[i].is_ascii_alphanumeric()
                    || index.chars[i] == '_'
                    || index.chars[i] == '-')
            {
                w.push(index.chars[i].to_ascii_lowercase());
                i += 1;
            }
            tokens.push(CompactToken {
                value: w,
                start,
                end: i,
            });
            continue;
        }
        return Err(index.error("lex", i, format!("unsupported character {:?}", ch)));
    }
    tokens.push(CompactToken {
        value: String::new(),
        start: n,
        end: n,
    });
    Ok(tokens)
}

fn expand_timeline_source(
    decoded: &str,
    source_sha256: &str,
) -> Result<CompactExpansion, CompactCompileError> {
    let index = SourceIndex::new(decoded);
    let tokens = tokenize_timeline(&index)?;
    let mut pos = 0usize;

    let expect_word =
        |pos: &mut usize, expected: &str| -> Result<(usize, usize), CompactCompileError> {
            let tok = &tokens[*pos];
            if tok.value == expected {
                *pos += 1;
                Ok((tok.start, tok.end))
            } else {
                let got = if tok.value.is_empty() {
                    "end of input"
                } else {
                    tok.value.as_str()
                };
                Err(index.error(
                    "syntax",
                    tok.start,
                    format!("expected {}, got {}", expected, got),
                ))
            }
        };

    let expect_ident =
        |pos: &mut usize, role: &str| -> Result<(String, (usize, usize)), CompactCompileError> {
            let tok = &tokens[*pos];
            if !tok.value.is_empty()
                && tok.value != "."
                && tok.value != ","
                && tok
                    .value
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                *pos += 1;
                Ok((tok.value.clone(), (tok.start, tok.end)))
            } else {
                Err(index.error("syntax", tok.start, format!("expected {} identifier", role)))
            }
        };

    let parse_whole_nonneg = |pos: &mut usize,
                              role: &str,
                              min_val: i128|
     -> Result<(i128, (usize, usize)), CompactCompileError> {
        let tok = &tokens[*pos];
        if tok.value.contains('/') || tok.value.contains('.') {
            return Err(index.error(
                    "FractionalRecurrenceForbidden",
                    tok.start,
                    format!(
                        "fractional value '{}' is forbidden for {}; completed bip counts must be whole integers",
                        tok.value, role
                    ),
                ));
        }
        let val: i128 = tok.value.parse().map_err(|_| {
            index.error(
                "syntax",
                tok.start,
                format!("expected whole integer for {}, got {:?}", role, tok.value),
            )
        })?;
        if val < min_val {
            return Err(index.error(
                "binding",
                tok.start,
                format!("{} must be >= {}, got {}", role, min_val, val),
            ));
        }
        let span = (tok.start, tok.end);
        *pos += 1;
        Ok((val, span))
    };

    // Header: `use timeline <context>.`
    expect_word(&mut pos, "use")?;
    expect_word(&mut pos, "timeline")?;
    let (context_name, _) = expect_ident(&mut pos, "timeline context")?;
    expect_word(&mut pos, ".")?;

    let mut references: BTreeSet<String> = BTreeSet::new();
    // event_id -> (reference_name, initial_due)
    let mut bound_events: BTreeMap<i128, (String, i128)> = BTreeMap::new();
    let mut repeat_spec: Option<(i128, i128, (usize, usize))> = None;
    let mut observations: Vec<i128> = Vec::new();
    let mut observed_refs: Vec<(String, (usize, usize))> = Vec::new();

    while !tokens[pos].value.is_empty() {
        let kw = tokens[pos].value.as_str();
        match kw {
            "bind" => {
                pos += 1;
                match tokens[pos].value.as_str() {
                    "reference" => {
                        pos += 1;
                        let (rname, rspan) = expect_ident(&mut pos, "reference")?;
                        expect_word(&mut pos, ".")?;
                        if !references.insert(rname.clone()) {
                            return Err(index.error(
                                "binding",
                                rspan.0,
                                format!(
                                    "duplicate bip reference '{}' in timeline context '{}'",
                                    rname, context_name
                                ),
                            ));
                        }
                    }
                    "event" => {
                        pos += 1;
                        let (ev_id, ev_span) = parse_whole_nonneg(&mut pos, "event ID", 0)?;
                        expect_word(&mut pos, "at")?;
                        expect_word(&mut pos, "due")?;
                        let (due_val, _) = parse_whole_nonneg(&mut pos, "initial due count", 0)?;
                        expect_word(&mut pos, "on")?;
                        let (rname, rspan) = expect_ident(&mut pos, "reference")?;
                        expect_word(&mut pos, ".")?;
                        if !references.contains(&rname) {
                            return Err(index.error(
                                "UnresolvedReference",
                                rspan.0,
                                format!("unresolved bip reference '{}'", rname),
                            ));
                        }
                        if bound_events.contains_key(&ev_id) {
                            return Err(index.error(
                                "binding",
                                ev_span.0,
                                format!(
                                    "duplicate event binding {} in timeline context '{}'",
                                    ev_id, context_name
                                ),
                            ));
                        }
                        bound_events.insert(ev_id, (rname, due_val));
                    }
                    other => {
                        return Err(index.error(
                            "syntax",
                            tokens[pos].start,
                            format!(
                                "expected 'reference' or 'event' after 'bind', got {:?}",
                                other
                            ),
                        ));
                    }
                }
            }
            "repeat" => {
                let stmt_start = tokens[pos].start;
                if repeat_spec.is_some() {
                    return Err(index.error(
                        "binding",
                        stmt_start,
                        format!(
                            "duplicate 'repeat event' statement in timeline context '{}'; expected exactly one recurrence law",
                            context_name
                        ),
                    ));
                }
                pos += 1;
                expect_word(&mut pos, "event")?;
                let (ev_id, ev_span) = parse_whole_nonneg(&mut pos, "event ID", 0)?;
                if !bound_events.contains_key(&ev_id) {
                    return Err(index.error(
                        "UnresolvedReference",
                        ev_span.0,
                        format!(
                            "event {} is not bound in timeline context '{}'",
                            ev_id, context_name
                        ),
                    ));
                }
                expect_word(&mut pos, "every")?;
                let (stride, _) = parse_whole_nonneg(&mut pos, "recurrence stride", 1)?;
                expect_word(&mut pos, "bips")?;
                let (_, stmt_end) = expect_word(&mut pos, ".")?;
                repeat_spec = Some((ev_id, stride, (stmt_start, stmt_end)));
            }
            "observe" => {
                pos += 1;
                let (rname, rspan) = expect_ident(&mut pos, "reference")?;
                if !references.contains(&rname) {
                    return Err(index.error(
                        "UnresolvedReference",
                        rspan.0,
                        format!("unresolved bip reference '{}'", rname),
                    ));
                }
                observed_refs.push((rname, rspan));
                expect_word(&mut pos, "at")?;
                loop {
                    let (obs, _) = parse_whole_nonneg(&mut pos, "bip observation", 0)?;
                    observations.push(obs);
                    if tokens[pos].value == "," {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                expect_word(&mut pos, ".")?;
            }
            other => {
                return Err(index.error(
                    "syntax",
                    tokens[pos].start,
                    format!(
                        "unexpected statement starter {:?} in timeline context '{}'",
                        other, context_name
                    ),
                ));
            }
        }
    }

    let Some((ev_id, stride, repeat_span)) = repeat_spec else {
        return Err(index.error(
            "syntax",
            tokens[pos].start,
            "timeline context requires 'repeat event <ID> every <STRIDE> bips.'".to_string(),
        ));
    };
    let (ev_ref, initial_due) = bound_events.get(&ev_id).expect("bound event").clone();
    for (obs_r, obs_span) in &observed_refs {
        if obs_r != &ev_ref {
            return Err(index.error(
                "UnresolvedReference",
                obs_span.0,
                format!(
                    "event {} is bound to reference '{}', but observations supply '{}'",
                    ev_id, ev_ref, obs_r
                ),
            ));
        }
    }

    let obs_strs: Vec<String> = observations.iter().map(ToString::to_string).collect();
    let scope_slug = context_name.replace('-', "_");
    let lines = vec![
        "use lexicon core".to_string(),
        "use lexicon bip_timeline".to_string(),
        String::new(),
        format!("scope timeline_{} frozen:", scope_slug),
        format!("    given immutable bip_reference reference_clock = \"{}\"", ev_ref),
        format!("    given exact count event_id = {}", ev_id),
        format!("    given exact count initial_due = {}", initial_due),
        format!("    given exact count stride_bips = {}", stride),
        format!("    given immutable trace observations = [{}]", obs_strs.join(", ")),
        String::new(),
        "    step verify_recurrence:".to_string(),
        "        verify stride_bips >= 1 and initial_due >= 0 strictly".to_string(),
        "        otherwise hold with HOLD_INVALID_BIP_RECURRENCE".to_string(),
        String::new(),
        "    step run_schedule after verify_recurrence:".to_string(),
        "        repeat_bip event_id on reference_clock from initial_due with stride_bips at observations".to_string(),
        "        yielding immutable bip_schedule schedule_out".to_string(),
        String::new(),
        "    emit schedule_out".to_string(),
        String::new(),
        "    falsify when:".to_string(),
        "        stride_bips < 1".to_string(),
    ];

    let expanded_source = format!("{}\n", lines.join("\n"));
    let expanded_sha = sha256_hex(expanded_source.as_bytes());
    let (rl1, rc1) = index.location(repeat_span.0);
    let (rl2, rc2) = index.location(repeat_span.1);

    let source_map = JsonValue::from_entries(vec![
        ("context", JsonValue::Str(context_name.clone())),
        ("event_id", JsonValue::Int(ev_id)),
        ("expanded_ci_sha256", JsonValue::Str(expanded_sha)),
        ("initial_due", JsonValue::Int(initial_due)),
        (
            "observations",
            JsonValue::Array(observations.iter().map(|&x| JsonValue::Int(x)).collect()),
        ),
        ("reference", JsonValue::Str(ev_ref)),
        (
            "repeat_span",
            JsonValue::Array(vec![
                JsonValue::Array(vec![
                    JsonValue::Int(rl1 as i128),
                    JsonValue::Int(rc1 as i128),
                ]),
                JsonValue::Array(vec![
                    JsonValue::Int(rl2 as i128),
                    JsonValue::Int(rc2 as i128),
                ]),
            ]),
        ),
        (
            "schema",
            JsonValue::Str(TIMELINE_SOURCE_MAP_SCHEMA.to_string()),
        ),
        ("source_sha256", JsonValue::Str(source_sha256.to_string())),
        ("stride_bips", JsonValue::Int(stride)),
    ]);

    Ok(CompactExpansion {
        kind: CompactProfileKind::Timeline {
            context: context_name,
        },
        expanded_source,
        source_map,
    })
}

#[cfg(test)]
mod tests {
    use super::{CompactCatalog, CompactProfileKind, decode_utf8_located, expand_compact_bytes};

    #[test]
    fn manual_expansion_matches_all_14_frontend_controls_and_exact_hashes() {
        let cat = CompactCatalog::builtin_manuals();

        let m1_src = b"use manual one.\nshow exposed perimeter of adjacent squares before and after fold.\nshow occupied area of adjacent squares before and after fold.\n";
        let exp1 = expand_compact_bytes(m1_src, &cat).unwrap();
        assert_eq!(
            exp1.kind,
            CompactProfileKind::Manual {
                manual: "one".into()
            }
        );
        assert_eq!(
            exp1.source_map
                .get("expanded_ci_sha256")
                .unwrap()
                .as_str()
                .unwrap(),
            "0eb2074c0f28fc4168fedcf8d04173ed8ec4e7267c6262965d7e478fc7e607cd"
        );

        let m2_src = b"use manual two.\nshow signed contact current of prepared neutral hydrogen isotopes over the first coupled round.\nshow absolute contact burden of prepared neutral hydrogen isotopes over the first coupled round.\n";
        let exp2 = expand_compact_bytes(m2_src, &cat).unwrap();
        assert_eq!(
            exp2.kind,
            CompactProfileKind::Manual {
                manual: "two".into()
            }
        );
        assert_eq!(
            exp2.source_map
                .get("expanded_ci_sha256")
                .unwrap()
                .as_str()
                .unwrap(),
            "25f3cf9985ee1efca045ebd27272b98c93192f7dc7377452a87595134a43787f"
        );

        // Case/tab/CRLF normalization preserves exact expanded_source!
        let respelled = String::from_utf8_lossy(m1_src)
            .replace(' ', "\t")
            .to_uppercase()
            .replace('\n', "\r\n");
        let exp_var = expand_compact_bytes(respelled.as_bytes(), &cat).unwrap();
        assert_eq!(exp_var.expanded_source, exp1.expanded_source);

        // All 14 negative controls from check_frontend.py with exact code & (line, col)!
        let one =
            "use manual one.\nshow exposed perimeter of adjacent squares before and after fold.\n"
                .to_string();
        let two = "use manual two.\nshow signed contact current of prepared neutral hydrogen isotopes over the first coupled round.\n".to_string();
        let bad_cases: Vec<(String, &str, (usize, usize))> = vec![
            (String::new(), "syntax", (1, 1)),
            ("use manual one.".into(), "syntax", (1, 16)),
            (one.replacen("one", "three", 1), "syntax", (1, 12)),
            (one.replacen("one", "two", 1), "binding", (2, 6)),
            (two.replacen("current", "flux", 1), "syntax", (2, 21)),
            (
                one.replace("adjacent squares", "prepared neutral hydrogen isotopes"),
                "binding",
                (2, 27),
            ),
            (
                one.replace("before and after fold", "over the first coupled round"),
                "binding",
                (2, 44),
            ),
            (one.replace(" of ", " on "), "syntax", (2, 24)),
            (one.replace("fold.", "fold"), "syntax", (3, 1)),
            (format!("{}use manual one.\n", one), "syntax", (3, 1)),
            (one.replace("squares", "squares!"), "lex", (2, 43)),
            (one.replace("perimeter", "periméter"), "lex", (2, 19)),
            (
                format!("{}show exposed perimeter.\n", one),
                "syntax",
                (3, 23),
            ),
        ];
        for (src, code, pos) in bad_cases {
            let err = expand_compact_bytes(src.as_bytes(), &cat).expect_err(&src);
            assert_eq!(err.code, code, "wrong code for {:?}: {}", src, err);
            assert_eq!(
                (err.line, err.column),
                pos,
                "wrong span for {:?}: {}",
                src,
                err
            );
        }

        // Control 14: non-UTF8 byte at (2, 6)
        let enc_err = decode_utf8_located(b"use manual one.\nshow \xff").unwrap_err();
        assert_eq!(enc_err.code, "encoding");
        assert_eq!((enc_err.line, enc_err.column), (2, 6));
    }

    #[test]
    fn leading_comments_before_use_timeline_expand_cleanly() {
        let cat = CompactCatalog::builtin_manuals();
        let src = concat!(
            "   \n",
            "# header comment\n",
            "  # second comment line\n",
            "use timeline\n",
            "primary_schedule.\n",
            "bind reference ref_clock.\n",
            "bind event 901 at due 100 on ref_clock.\n",
            "repeat event 901 every 14 bips.\n",
            "observe ref_clock at 100, 114.\n",
        );
        assert!(super::is_compact_source(src));
        let exp = expand_compact_bytes(src.as_bytes(), &cat).unwrap();
        assert_eq!(
            exp.kind,
            CompactProfileKind::Timeline {
                context: "primary_schedule".to_string()
            }
        );
        assert!(
            exp.expanded_source
                .contains("scope timeline_primary_schedule frozen:")
        );
    }

    #[test]
    fn w4_manual_comments_and_multiline_inline_comment_headers() {
        let cat = CompactCatalog::builtin_manuals();

        // 1. `# comment\nuse manual one.` + inline `#` comments inside manual body
        let manual_with_comments = concat!(
            "# leading manual comment\n",
            "use # inline header comment\n",
            "manual one. # after period\n",
            "# mid-body comment\n",
            "show exposed perimeter of adjacent squares # inline operand comment\n",
            "before and after fold.\n",
            "show occupied area of adjacent squares before and after fold.\n",
        );
        assert!(super::is_compact_source(manual_with_comments));
        assert!(!super::starts_with_use_timeline(manual_with_comments));
        let exp_m = expand_compact_bytes(manual_with_comments.as_bytes(), &cat).unwrap();
        assert_eq!(
            exp_m.kind,
            CompactProfileKind::Manual {
                manual: "one".to_string()
            }
        );
        assert_eq!(
            exp_m
                .source_map
                .get("expanded_ci_sha256")
                .and_then(|v| v.as_str()),
            Some("0eb2074c0f28fc4168fedcf8d04173ed8ec4e7267c6262965d7e478fc7e607cd")
        );

        // 2. `use\nmanual ...` without comments
        let multiline_manual = concat!(
            "use\n",
            "manual one.\n",
            "show exposed perimeter of adjacent squares before and after fold.\n",
        );
        assert!(super::is_compact_source(multiline_manual));
        assert!(!super::starts_with_use_timeline(multiline_manual));
        assert!(expand_compact_bytes(multiline_manual.as_bytes(), &cat).is_ok());

        // 3. `use\ntimeline ...` and `use # comment\ntimeline ...`
        for hdr in ["use\ntimeline", "use # inline comment\ntimeline"] {
            let tl_src = format!(
                "{} primary_schedule.\nbind reference ref_clock.\nbind event 1 at due 0 on ref_clock.\nrepeat event 1 every 5 bips.\nobserve ref_clock at 0, 5.\n",
                hdr
            );
            assert!(super::is_compact_source(&tl_src), "hdr={:?}", hdr);
            assert!(super::starts_with_use_timeline(&tl_src), "hdr={:?}", hdr);
            let exp_t = expand_compact_bytes(tl_src.as_bytes(), &cat).unwrap();
            assert_eq!(
                exp_t.kind,
                CompactProfileKind::Timeline {
                    context: "primary_schedule".to_string()
                }
            );
        }

        // Non-compact `.ci` headers (`use\nlexicon core`) remain false
        assert!(!super::is_compact_source("use # c\nlexicon core\n"));
    }

    #[test]
    fn w5_timeline_rejects_duplicate_repeat_duplicate_bind_and_multi_ref_observe() {
        let cat = CompactCatalog::builtin_manuals();

        // 1. Duplicate `repeat event ...` fails closed
        let dup_repeat = concat!(
            "use timeline sched_dup_rep.\n",
            "bind reference clk_a.\n",
            "bind event 1 at due 0 on clk_a.\n",
            "repeat event 1 every 5 bips.\n",
            "repeat event 1 every 10 bips.\n",
            "observe clk_a at 0, 5.\n",
        );
        let err_rep = expand_compact_bytes(dup_repeat.as_bytes(), &cat).unwrap_err();
        assert_eq!(err_rep.code, "binding");
        assert!(
            err_rep.message.contains("duplicate 'repeat event'"),
            "unexpected error: {:?}",
            err_rep
        );

        // 2. Duplicate `bind reference ...` fails closed
        let dup_ref = concat!(
            "use timeline sched_dup_ref.\n",
            "bind reference clk_a.\n",
            "bind reference clk_a.\n",
            "bind event 1 at due 0 on clk_a.\n",
            "repeat event 1 every 5 bips.\n",
            "observe clk_a at 0.\n",
        );
        let err_ref = expand_compact_bytes(dup_ref.as_bytes(), &cat).unwrap_err();
        assert_eq!(err_ref.code, "binding");
        assert!(err_ref.message.contains("duplicate bip reference"));

        // 3. Duplicate `bind event ...` fails closed
        let dup_ev = concat!(
            "use timeline sched_dup_ev.\n",
            "bind reference clk_a.\n",
            "bind event 1 at due 0 on clk_a.\n",
            "bind event 1 at due 3 on clk_a.\n",
            "repeat event 1 every 5 bips.\n",
            "observe clk_a at 0.\n",
        );
        let err_ev = expand_compact_bytes(dup_ev.as_bytes(), &cat).unwrap_err();
        assert_eq!(err_ev.code, "binding");
        assert!(err_ev.message.contains("duplicate event binding 1"));

        // 4. Multi-reference `observe clk_a at 99.` followed by `observe clk_b at 2.` (and reverse) fails closed!
        for mixed in [
            concat!(
                "use timeline sched_mix_ab.\n",
                "bind reference clk_a.\n",
                "bind reference clk_b.\n",
                "bind event 1 at due 0 on clk_b.\n",
                "repeat event 1 every 5 bips.\n",
                "observe clk_a at 99.\n",
                "observe clk_b at 2.\n",
            ),
            concat!(
                "use timeline sched_mix_ba.\n",
                "bind reference clk_a.\n",
                "bind reference clk_b.\n",
                "bind event 1 at due 0 on clk_b.\n",
                "repeat event 1 every 5 bips.\n",
                "observe clk_b at 2.\n",
                "observe clk_a at 99.\n",
            ),
        ] {
            let err_mix = expand_compact_bytes(mixed.as_bytes(), &cat).unwrap_err();
            assert_eq!(err_mix.code, "UnresolvedReference");
            assert!(
                err_mix.message.contains("clk_b") && err_mix.message.contains("clk_a"),
                "unexpected error: {:?}",
                err_mix
            );
        }

        // 5. Multiple `observe` statements on the SAME bound reference `clk_b` succeed and preserve order
        let same_ref = concat!(
            "use timeline sched_same_ref.\n",
            "bind reference clk_b.\n",
            "bind event 1 at due 0 on clk_b.\n",
            "repeat event 1 every 5 bips.\n",
            "observe clk_b at 2.\n",
            "observe clk_b at 5, 8.\n",
        );
        let ok_same = expand_compact_bytes(same_ref.as_bytes(), &cat).unwrap();
        assert!(
            ok_same
                .expanded_source
                .contains("given immutable trace observations = [2, 5, 8]"),
            "expanded:\n{}",
            ok_same.expanded_source
        );
    }
}
