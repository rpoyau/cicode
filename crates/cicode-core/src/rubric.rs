use crate::diagnostics::{Diagnostic, RuleAnchor};
use crate::json::JsonValue;

/// 8-bit deterministic CI Convergence Rubric directly evolving `aod-lint`'s `Section8Rubric`.
/// Convergence (`Omega`) requires `0b1111_1111` (`0xFF`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CiRubric(pub u8);

impl Default for CiRubric {
    fn default() -> Self {
        Self::new()
    }
}

impl CiRubric {
    pub const C1_PREMISES_FIXED: u8 = 1 << 0;
    pub const C2_LEXICON_CLEAN: u8 = 1 << 1;
    pub const C3_CHOICES_BOUNDED: u8 = 1 << 2;
    pub const C4_QUARANTINE_GATED: u8 = 1 << 3;
    pub const C5_PASSIVE_ISOLATED: u8 = 1 << 4;
    pub const C6_FALSIFICATION_TIED: u8 = 1 << 5;
    pub const C7_ANCHORS_PRECISE: u8 = 1 << 6;
    pub const C8_DAG_CLOSED: u8 = 1 << 7;

    pub fn new() -> Self {
        Self(0b1111_1111)
    }

    pub fn is_converged(self) -> bool {
        self.0 == 0b1111_1111
    }

    pub fn to_bitstring(self) -> String {
        format!("{:08b}", self.0)
    }

    pub fn apply_diagnostics(&mut self, diagnostics: &[Diagnostic]) {
        for d in diagnostics {
            if !d.severity.is_blocking() {
                continue;
            }
            match d.rule {
                RuleAnchor::Ci1PremisesFixed | RuleAnchor::Af4NoMidstreamImports => {
                    self.0 &= !Self::C1_PREMISES_FIXED;
                }
                RuleAnchor::Ci2LexiconClean => {
                    self.0 &= !Self::C2_LEXICON_CLEAN;
                }
                RuleAnchor::Ci3ChoicesBounded => {
                    self.0 &= !Self::C3_CHOICES_BOUNDED;
                }
                RuleAnchor::Ci4QuarantineGated => {
                    self.0 &= !Self::C4_QUARANTINE_GATED;
                }
                RuleAnchor::Ci5PassiveIsolated => {
                    self.0 &= !Self::C5_PASSIVE_ISOLATED;
                }
                RuleAnchor::Ci6FalsificationTied | RuleAnchor::Af7Falsification => {
                    self.0 &= !Self::C6_FALSIFICATION_TIED;
                }
                RuleAnchor::Ci7AnchorsPrecise => {
                    self.0 &= !Self::C7_ANCHORS_PRECISE;
                }
                RuleAnchor::Ci8DagClosed
                | RuleAnchor::Rf1DistinctionPrecedes
                | RuleAnchor::Rf2Closure
                | RuleAnchor::Rf3NoAbsolutes => {
                    self.0 &= !Self::C8_DAG_CLOSED;
                }
            }
        }
    }

    pub fn to_json(self) -> JsonValue {
        JsonValue::from_entries(vec![
            ("bits", JsonValue::Str(self.to_bitstring())),
            ("converged", JsonValue::Bool(self.is_converged())),
            ("value", JsonValue::Int(self.0 as i128)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::CiRubric;
    use crate::diagnostics::{Diagnostic, RuleAnchor, Severity};

    #[test]
    fn rubric_clears_exact_bit_on_error() {
        let mut r = CiRubric::new();
        assert!(r.is_converged());
        let d = Diagnostic {
            severity: Severity::Error,
            code: "PassiveBackReactionForbidden".into(),
            rule: RuleAnchor::Ci5PassiveIsolated,
            file: "test.ci".into(),
            line: 1,
            column: 1,
            message: "mutation inside passive step".into(),
            suggested_fix: None,
            hoisted: false,
        };
        r.apply_diagnostics(&[d]);
        assert!(!r.is_converged());
        assert_eq!(r.to_bitstring(), "11101111");
    }
}
