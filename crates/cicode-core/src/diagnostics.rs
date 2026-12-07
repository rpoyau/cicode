use crate::json::JsonValue;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Severity {
    Fatal,
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fatal => "Fatal",
            Self::Error => "Error",
            Self::Warning => "Warning",
            Self::Info => "Info",
        }
    }

    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Fatal | Self::Error)
    }
}

/// Exact rule anchor inherited from `aod-lint` (AF1-AF7, RF1-RF5) and generalized to CI1-CI8.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RuleAnchor {
    Ci1PremisesFixed,
    Ci2LexiconClean,
    Ci3ChoicesBounded,
    Ci4QuarantineGated,
    Ci5PassiveIsolated,
    Ci6FalsificationTied,
    Ci7AnchorsPrecise,
    Ci8DagClosed,
    Rf1DistinctionPrecedes,
    Rf2Closure,
    Rf3NoAbsolutes,
    Af4NoMidstreamImports,
    Af7Falsification,
}

impl RuleAnchor {
    pub fn code(self) -> &'static str {
        match self {
            Self::Ci1PremisesFixed => "CI1",
            Self::Ci2LexiconClean => "CI2",
            Self::Ci3ChoicesBounded => "CI3",
            Self::Ci4QuarantineGated => "CI4",
            Self::Ci5PassiveIsolated => "CI5",
            Self::Ci6FalsificationTied => "CI6",
            Self::Ci7AnchorsPrecise => "CI7",
            Self::Ci8DagClosed => "CI8",
            Self::Rf1DistinctionPrecedes => "RF1",
            Self::Rf2Closure => "RF2",
            Self::Rf3NoAbsolutes => "RF3",
            Self::Af4NoMidstreamImports => "AF4",
            Self::Af7Falsification => "AF7",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Ci1PremisesFixed => "CI1: Premises, lexicons, and scope fixed upfront",
            Self::Ci2LexiconClean => "CI2: Zero dangling pronouns and zero wishy-washy terms",
            Self::Ci3ChoicesBounded => {
                "CI3: Exhaustive branching, finite bounds, and exact core numerics"
            }
            Self::Ci4QuarantineGated => {
                "CI4: External/CI calls quarantined and verified before admission"
            }
            Self::Ci5PassiveIsolated => {
                "CI5: Passive observation strictly isolated (zero back-reaction)"
            }
            Self::Ci6FalsificationTied => {
                "CI6: Concrete verification/falsification hooks and HOLD_* gates bound"
            }
            Self::Ci7AnchorsPrecise => "CI7: Unique anchors and valid prepositional role slots",
            Self::Ci8DagClosed => {
                "CI8: Acyclic causal DAG with closed bindings and intact frozen hashes"
            }
            Self::Rf1DistinctionPrecedes => "RF1: Distinction precedes relation",
            Self::Rf2Closure => "RF2: Closure (no undeclared free variables)",
            Self::Rf3NoAbsolutes => "RF3: No undeclared ambient state or background containers",
            Self::Af4NoMidstreamImports => "AF4: No midstream premise smuggling",
            Self::Af7Falsification => "AF7: Traceability and concrete falsification hooks",
        }
    }
}

/// Stratified Inquiry Gate rung — forbids open-ended vague clarification questions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum InquiryRung {
    NounDistinction,
    PrepositionRelation,
    AdjectiveQualifier,
    VerbEffect,
    BoundGate,
    ScopeFence,
}

impl InquiryRung {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NounDistinction => "NOUN_DISTINCTION",
            Self::PrepositionRelation => "PREPOSITION_RELATION",
            Self::AdjectiveQualifier => "ADJECTIVE_QUALIFIER",
            Self::VerbEffect => "VERB_EFFECT",
            Self::BoundGate => "BOUND_GATE",
            Self::ScopeFence => "SCOPE_FENCE",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum LiabilityKind {
    NondeterministicProposal,
    UnboundedLoop,
    BroadWriteScope,
    FloatingApproximation,
    MissingFalsifier,
    ImplicitState,
    SubjectiveCriterion,
}

impl LiabilityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NondeterministicProposal => "NONDETERMINISTIC_PROPOSAL",
            Self::UnboundedLoop => "UNBOUNDED_LOOP",
            Self::BroadWriteScope => "BROAD_WRITE_SCOPE",
            Self::FloatingApproximation => "FLOATING_APPROXIMATION",
            Self::MissingFalsifier => "MISSING_FALSIFIER",
            Self::ImplicitState => "IMPLICIT_STATE",
            Self::SubjectiveCriterion => "SUBJECTIVE_CRITERION",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub rule: RuleAnchor,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub suggested_fix: Option<String>,
    pub hoisted: bool,
}

impl Diagnostic {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("code", JsonValue::Str(self.code.clone())),
            ("column", JsonValue::Int(self.column as i128)),
            ("file", JsonValue::Str(self.file.clone())),
            ("hoisted", JsonValue::Bool(self.hoisted)),
            ("line", JsonValue::Int(self.line as i128)),
            ("message", JsonValue::Str(self.message.clone())),
            ("rule", JsonValue::Str(self.rule.description().to_string())),
            ("rule_code", JsonValue::Str(self.rule.code().to_string())),
            (
                "severity",
                JsonValue::Str(self.severity.as_str().to_string()),
            ),
            (
                "suggested_fix",
                match &self.suggested_fix {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InquiryTicket {
    pub id: String,
    pub rung: InquiryRung,
    pub rule: RuleAnchor,
    pub line: usize,
    pub trigger: String,
    pub question: String,
    pub required_form: String,
}

impl InquiryTicket {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("id", JsonValue::Str(self.id.clone())),
            ("line", JsonValue::Int(self.line as i128)),
            ("question", JsonValue::Str(self.question.clone())),
            ("required_form", JsonValue::Str(self.required_form.clone())),
            ("rule_code", JsonValue::Str(self.rule.code().to_string())),
            ("rung", JsonValue::Str(self.rung.as_str().to_string())),
            ("trigger", JsonValue::Str(self.trigger.clone())),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiabilityRecord {
    pub kind: LiabilityKind,
    pub line: usize,
    pub term: String,
    pub mitigation: String,
}

impl LiabilityRecord {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("kind", JsonValue::Str(self.kind.as_str().to_string())),
            ("line", JsonValue::Int(self.line as i128)),
            ("mitigation", JsonValue::Str(self.mitigation.clone())),
            ("term", JsonValue::Str(self.term.clone())),
        ])
    }
}
