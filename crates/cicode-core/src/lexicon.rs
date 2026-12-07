use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::sha256::sha256_hex;

pub const BUILTIN_CORE_LEX: &str = include_str!("../../../lexicon/core.lex");
pub const BUILTIN_BANNED_LEX: &str = include_str!("../../../lexicon/banned_vague.lex");
pub const BUILTIN_CI_AGENT_LEX: &str = include_str!("../../../lexicon/packs/ci_agent.lex");
pub const BUILTIN_CI_CAUSAL_LEX: &str = include_str!("../../../lexicon/packs/ci_causal.lex");
pub const BUILTIN_AOD_LEX: &str = include_str!("../../../lexicon/packs/aod.lex");
pub const BUILTIN_SCHEDULE_MAP_LEX: &str = include_str!("../../../lexicon/packs/schedule_map.lex");
pub const BUILTIN_MARKOV_LEX: &str = include_str!("../../../lexicon/packs/markov.lex");
pub const BUILTIN_BIP_TIMELINE_LEX: &str = include_str!("../../../lexicon/packs/bip_timeline.lex");

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum EffectClass {
    Pure,
    Passive,
    Transition,
    Quarantined,
    Gate,
}

impl EffectClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::Passive => "passive",
            Self::Transition => "transition",
            Self::Quarantined => "quarantined",
            Self::Gate => "gate",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "pure" => Ok(Self::Pure),
            "passive" => Ok(Self::Passive),
            "transition" => Ok(Self::Transition),
            "quarantined" => Ok(Self::Quarantined),
            "gate" => Ok(Self::Gate),
            _ => Err(format!("unknown effect class '{}'", s)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdjKind {
    Effect(EffectClass),
    Qualifier(String),
    State(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerbSpec {
    pub name: String,
    pub effect: EffectClass,
    pub required_preps: BTreeSet<String>,
    pub optional_preps: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdverbSpec {
    pub name: String,
    pub compatible_effects: BTreeSet<EffectClass>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BannedKind {
    Pronoun,
    WeaselAdj,
    WeaselAdv,
    WeaselVerb,
}

impl BannedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pronoun => "pronoun",
            Self::WeaselAdj => "weasel_adj",
            Self::WeaselAdv => "weasel_adv",
            Self::WeaselVerb => "weasel_verb",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BannedEntry {
    pub term: String,
    pub kind: BannedKind,
    pub hint: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lexicon {
    pub name: String,
    pub version: u32,
    pub sha256: String,
    pub nouns: BTreeSet<String>,
    pub adjectives: BTreeMap<String, AdjKind>,
    pub verbs: BTreeMap<String, VerbSpec>,
    pub adverbs: BTreeMap<String, AdverbSpec>,
    pub prepositions: BTreeMap<String, String>,
    pub banned: BTreeMap<String, BannedEntry>,
}

impl Lexicon {
    pub fn parse(source: &str) -> Result<Self, String> {
        let sha256 = sha256_hex(source.as_bytes());
        let mut name = String::new();
        let mut version: u32 = 0;
        let mut nouns = BTreeSet::new();
        let mut adjectives = BTreeMap::new();
        let mut verbs = BTreeMap::new();
        let mut adverbs = BTreeMap::new();
        let mut prepositions = BTreeMap::new();
        let mut banned = BTreeMap::new();

        for (idx, raw) in source.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("lexicon ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() != 3 || parts[1] != "version" {
                    return Err(format!(
                        "line {}: expected 'lexicon <name> version <int>'",
                        line_no
                    ));
                }
                name = parts[0].to_string();
                version = parts[2]
                    .parse()
                    .map_err(|_| format!("line {}: invalid lexicon version", line_no))?;
                continue;
            }

            let Some((kind, rest)) = trimmed.split_once(char::is_whitespace) else {
                return Err(format!(
                    "line {}: malformed lexicon entry '{}'",
                    line_no, trimmed
                ));
            };
            let rest = rest.trim();

            match kind {
                "noun" => {
                    nouns.insert(rest.to_string());
                }
                "adjective" => {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() != 2 {
                        return Err(format!("line {}: malformed adjective entry", line_no));
                    }
                    let adj_name = parts[0].to_string();
                    let adj_kind = if let Some(e) = parts[1].strip_prefix("effect=") {
                        AdjKind::Effect(EffectClass::parse(e)?)
                    } else if let Some(q) = parts[1].strip_prefix("qualifier=") {
                        AdjKind::Qualifier(q.to_string())
                    } else if let Some(s) = parts[1].strip_prefix("state=") {
                        AdjKind::State(s.to_string())
                    } else {
                        return Err(format!(
                            "line {}: invalid adjective attribute '{}'",
                            line_no, parts[1]
                        ));
                    };
                    adjectives.insert(adj_name, adj_kind);
                }
                "verb" => {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() < 2 {
                        return Err(format!("line {}: malformed verb entry", line_no));
                    }
                    let verb_name = parts[0].to_string();
                    let mut effect = None;
                    let mut required_preps = BTreeSet::new();
                    let mut optional_preps = BTreeSet::new();
                    for attr in &parts[1..] {
                        if let Some(e) = attr.strip_prefix("effect=") {
                            effect = Some(EffectClass::parse(e)?);
                        } else if let Some(r) = attr.strip_prefix("req=") {
                            for p in r.split(',').filter(|s| !s.is_empty()) {
                                required_preps.insert(p.to_string());
                            }
                        } else if let Some(o) = attr.strip_prefix("opt=") {
                            for p in o.split(',').filter(|s| !s.is_empty()) {
                                optional_preps.insert(p.to_string());
                            }
                        } else {
                            return Err(format!(
                                "line {}: unknown verb attribute '{}'",
                                line_no, attr
                            ));
                        }
                    }
                    let effect =
                        effect.ok_or_else(|| format!("line {}: verb missing effect=", line_no))?;
                    verbs.insert(
                        verb_name.clone(),
                        VerbSpec {
                            name: verb_name,
                            effect,
                            required_preps,
                            optional_preps,
                        },
                    );
                }
                "adverb" => {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() != 2 {
                        return Err(format!("line {}: malformed adverb entry", line_no));
                    }
                    let adv_name = parts[0].to_string();
                    let compat_str = parts[1]
                        .strip_prefix("compat=")
                        .ok_or_else(|| format!("line {}: adverb missing compat=", line_no))?;
                    let mut compatible_effects = BTreeSet::new();
                    for e in compat_str.split(',').filter(|s| !s.is_empty()) {
                        compatible_effects.insert(EffectClass::parse(e)?);
                    }
                    adverbs.insert(
                        adv_name.clone(),
                        AdverbSpec {
                            name: adv_name,
                            compatible_effects,
                        },
                    );
                }
                "preposition" => {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() != 2 {
                        return Err(format!("line {}: malformed preposition entry", line_no));
                    }
                    let role = parts[1]
                        .strip_prefix("role=")
                        .ok_or_else(|| format!("line {}: preposition missing role=", line_no))?;
                    prepositions.insert(parts[0].to_string(), role.to_string());
                }
                "pronoun" | "weasel_adj" | "weasel_adv" | "weasel_verb" => {
                    let (term, hint_part) = rest
                        .split_once(char::is_whitespace)
                        .ok_or_else(|| format!("line {}: banned entry missing hint=", line_no))?;
                    let hint = hint_part
                        .trim()
                        .strip_prefix("hint=")
                        .ok_or_else(|| format!("line {}: banned entry missing hint=", line_no))?;
                    let bkind = match kind {
                        "pronoun" => BannedKind::Pronoun,
                        "weasel_adj" => BannedKind::WeaselAdj,
                        "weasel_adv" => BannedKind::WeaselAdv,
                        _ => BannedKind::WeaselVerb,
                    };
                    banned.insert(
                        term.to_string(),
                        BannedEntry {
                            term: term.to_string(),
                            kind: bkind,
                            hint: hint.to_string(),
                        },
                    );
                }
                other => {
                    return Err(format!(
                        "line {}: unknown lexicon keyword '{}'",
                        line_no, other
                    ));
                }
            }
        }

        if name.is_empty() || version == 0 {
            return Err("lexicon missing header 'lexicon <name> version <int>'".to_string());
        }

        Ok(Self {
            name,
            version,
            sha256,
            nouns,
            adjectives,
            verbs,
            adverbs,
            prepositions,
            banned,
        })
    }
}

/// Active merged lexicon view for a compiled scope, pinning SHA-256 digests of every loaded pack.
#[derive(Clone, Debug)]
pub struct LexiconRegistry {
    available: BTreeMap<String, Lexicon>,
}

impl LexiconRegistry {
    pub fn with_builtins() -> Result<Self, String> {
        let mut available = BTreeMap::new();
        for raw in [
            BUILTIN_CORE_LEX,
            BUILTIN_BANNED_LEX,
            BUILTIN_CI_AGENT_LEX,
            BUILTIN_CI_CAUSAL_LEX,
            BUILTIN_AOD_LEX,
            BUILTIN_SCHEDULE_MAP_LEX,
            BUILTIN_MARKOV_LEX,
            BUILTIN_BIP_TIMELINE_LEX,
        ] {
            let lex = Lexicon::parse(raw)?;
            available.insert(lex.name.clone(), lex);
        }
        Ok(Self { available })
    }

    pub fn load_dir(&mut self, dir: &Path) -> Result<(), String> {
        if !dir.exists() {
            return Err(format!(
                "lexicon directory does not exist: {}",
                dir.display()
            ));
        }
        self.load_dir_recursive(dir)
    }

    fn load_dir_recursive(&mut self, dir: &Path) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("failed to read {}: {}", dir.display(), e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to iterate {}: {}", dir.display(), e))?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                self.load_dir_recursive(&path)?;
            } else if path.extension().and_then(|s| s.to_str()) == Some("lex") {
                let text = fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
                let lex =
                    Lexicon::parse(&text).map_err(|e| format!("{}: {}", path.display(), e))?;
                self.available.insert(lex.name.clone(), lex);
            }
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Lexicon> {
        self.available.get(name)
    }

    pub fn register(&mut self, lex: Lexicon) {
        self.available.insert(lex.name.clone(), lex);
    }

    pub fn banned_lexicon(&self) -> Option<&Lexicon> {
        self.available.get("banned_vague")
    }

    pub fn build_active(&self, requested: &[String]) -> Result<ActiveLexicon, String> {
        let mut pins = BTreeMap::new();
        let mut nouns = BTreeSet::new();
        let mut adjectives = BTreeMap::new();
        let mut verbs = BTreeMap::new();
        let mut adverbs = BTreeMap::new();
        let mut prepositions = BTreeMap::new();
        let mut banned = BTreeMap::new();

        // Always load banned_vague so weasel words and pronouns are always detected.
        if let Some(b) = self.available.get("banned_vague") {
            pins.insert(b.name.clone(), b.sha256.clone());
            banned.extend(b.banned.clone());
        }

        // Always include core if not explicitly listed, or merge in declared order.
        let mut to_load: Vec<String> = Vec::new();
        if !requested.iter().any(|n| n == "core") {
            to_load.push("core".to_string());
        }
        for name in requested {
            if !to_load.contains(name) {
                to_load.push(name.clone());
            }
        }

        for name in to_load {
            let lex = self
                .available
                .get(&name)
                .ok_or_else(|| format!("unknown lexicon '{}'", name))?;
            pins.insert(lex.name.clone(), lex.sha256.clone());
            nouns.extend(lex.nouns.iter().cloned());
            adjectives.extend(lex.adjectives.clone());
            verbs.extend(lex.verbs.clone());
            adverbs.extend(lex.adverbs.clone());
            prepositions.extend(lex.prepositions.clone());
            banned.extend(lex.banned.clone());
        }

        Ok(ActiveLexicon {
            pins,
            nouns,
            adjectives,
            verbs,
            adverbs,
            prepositions,
            banned,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ActiveLexicon {
    pub pins: BTreeMap<String, String>,
    pub nouns: BTreeSet<String>,
    pub adjectives: BTreeMap<String, AdjKind>,
    pub verbs: BTreeMap<String, VerbSpec>,
    pub adverbs: BTreeMap<String, AdverbSpec>,
    pub prepositions: BTreeMap<String, String>,
    pub banned: BTreeMap<String, BannedEntry>,
}

impl ActiveLexicon {
    pub fn add_user_noun(&mut self, name: String) {
        self.nouns.insert(name);
    }

    pub fn is_tainting_adjective(&self, adj: &str) -> bool {
        matches!(
            self.adjectives.get(adj),
            Some(AdjKind::State(s)) if s == "proposed" || s == "quarantined"
        )
    }

    pub fn is_admitting_adjective(&self, adj: &str) -> bool {
        matches!(
            self.adjectives.get(adj),
            Some(AdjKind::State(s)) if s == "verified" || s == "admitted" || s == "fenced"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{EffectClass, LexiconRegistry};

    #[test]
    fn builtin_lexicons_load_and_pin_deterministically() {
        let reg = LexiconRegistry::with_builtins().unwrap();
        let active = reg
            .build_active(&["core".into(), "ci_agent".into(), "aod".into()])
            .unwrap();
        assert!(active.nouns.contains("repository"));
        assert!(active.nouns.contains("q4_boundary"));
        assert_eq!(
            active.verbs.get("observe").unwrap().effect,
            EffectClass::Passive
        );
        assert_eq!(
            active.verbs.get("propose").unwrap().effect,
            EffectClass::Quarantined
        );
        assert!(active.banned.contains_key("carefully"));
        assert!(active.banned.contains_key("it"));
        assert_eq!(active.pins.get("core").unwrap().len(), 64);
    }
}
