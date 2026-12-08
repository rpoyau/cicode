use std::collections::BTreeMap;
use std::fmt;

use cicode_core::exact::Rational;
use cicode_core::json::JsonValue;

/// Exact float-free runtime value model distinguishing Null, Removed, 0_H, 0_D, Int, and Rational.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeValue {
    Null,
    FoundationNull,
    Removed,
    Hinge0H,
    Dwell0D,
    Vertex0000,
    Anchor00_8,
    ScopeB0,
    Bool(bool),
    Int(i128),
    Ratio(Rational),
    Str(String),
    Q4(u8),
    Window(i128, i128),
    List(Vec<RuntimeValue>),
    Set(Vec<RuntimeValue>),
    Tuple(Vec<RuntimeValue>),
    Record(BTreeMap<String, RuntimeValue>),
}

impl RuntimeValue {
    pub fn from_json(j: &JsonValue) -> Self {
        match j {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Int(n) => Self::Int(*n),
            JsonValue::BigInt(b) => match b.to_i128() {
                Some(n) => Self::Int(n),
                None => Self::Str(b.to_string()),
            },
            JsonValue::Str(s) => {
                if s == "__REMOVED__" {
                    Self::Removed
                } else if s == "0_H" {
                    Self::Hinge0H
                } else if s == "0_D" {
                    Self::Dwell0D
                } else if s == "0000" {
                    Self::Vertex0000
                } else if s == "00_8" || s == "00\u{2088}" {
                    Self::Anchor00_8
                } else if s == "B_0" || s == "B\u{2080}" {
                    Self::ScopeB0
                } else {
                    Self::Str(s.clone())
                }
            }
            JsonValue::Array(arr) => Self::List(arr.iter().map(Self::from_json).collect()),
            JsonValue::Object(map) => {
                let mut rec = BTreeMap::new();
                for (k, v) in map {
                    rec.insert(k.clone(), Self::from_json(v));
                }
                Self::Record(rec)
            }
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::FoundationNull => JsonValue::from_entries(vec![
                (
                    "aod_id",
                    JsonValue::Str("aod.main.null_presentation".into()),
                ),
                ("foundation", JsonValue::Str("afc.ax.null_infinity".into())),
            ]),
            Self::Removed => {
                JsonValue::from_entries(vec![("structural", JsonValue::Str("REMOVED".into()))])
            }
            Self::Hinge0H => JsonValue::from_entries(vec![("trit", JsonValue::Str("0_H".into()))]),
            Self::Dwell0D => JsonValue::from_entries(vec![("trit", JsonValue::Str("0_D".into()))]),
            Self::Vertex0000 => {
                JsonValue::from_entries(vec![("vertex", JsonValue::Str("0000".into()))])
            }
            Self::Anchor00_8 => {
                JsonValue::from_entries(vec![("anchor", JsonValue::Str("00_8".into()))])
            }
            Self::ScopeB0 => JsonValue::from_entries(vec![("scope", JsonValue::Str("B_0".into()))]),
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(n) => JsonValue::Int(*n),
            Self::Ratio(r) => JsonValue::from_entries(vec![
                ("den", JsonValue::Int(r.den())),
                ("num", JsonValue::Int(r.num())),
                ("rational", JsonValue::Str(r.to_string())),
            ]),
            Self::Str(s) => JsonValue::Str(s.clone()),
            Self::Q4(v) => JsonValue::from_entries(vec![("q4", JsonValue::Int(*v as i128))]),
            Self::Window(u, v) => JsonValue::from_entries(vec![
                ("end", JsonValue::Int(*v)),
                ("start", JsonValue::Int(*u)),
                ("window", JsonValue::Str(format!("({}, {}]", u, v))),
            ]),
            Self::List(items) | Self::Tuple(items) | Self::Set(items) => {
                JsonValue::Array(items.iter().map(Self::to_json).collect())
            }
            Self::Record(map) => {
                let mut obj = JsonValue::obj();
                for (k, v) in map {
                    obj.insert(k.clone(), v.to_json());
                }
                JsonValue::Object(obj)
            }
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Q4(v) => Some(*v as i128),
            Self::Ratio(r) if r.is_integer() => Some(r.num()),
            _ => None,
        }
    }

    pub fn as_rational(&self) -> Option<Rational> {
        match self {
            Self::Int(n) => Some(Rational::from_int(*n)),
            Self::Ratio(r) => Some(*r),
            Self::Q4(v) => Some(Rational::from_int(*v as i128)),
            _ => None,
        }
    }
}

impl fmt::Display for RuntimeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "null"),
            Self::FoundationNull => write!(f, "Null"),
            Self::Removed => write!(f, "<REMOVED>"),
            Self::Hinge0H => write!(f, "0_H"),
            Self::Dwell0D => write!(f, "0_D"),
            Self::Vertex0000 => write!(f, "0000"),
            Self::Anchor00_8 => write!(f, "00_8"),
            Self::ScopeB0 => write!(f, "B_0"),
            Self::Bool(b) => write!(f, "{}", b),
            Self::Int(n) => write!(f, "{}", n),
            Self::Ratio(r) => write!(f, "{}", r),
            Self::Str(s) => write!(f, "\"{}\"", s),
            Self::Q4(v) => write!(f, "q4({})", v),
            Self::Window(u, v) => write!(f, "({}, {}]", u, v),
            Self::List(xs) => {
                let s: Vec<String> = xs.iter().map(ToString::to_string).collect();
                write!(f, "[{}]", s.join(", "))
            }
            Self::Set(xs) => {
                let s: Vec<String> = xs.iter().map(ToString::to_string).collect();
                write!(f, "{{{}}}", s.join(", "))
            }
            Self::Tuple(xs) => {
                let s: Vec<String> = xs.iter().map(ToString::to_string).collect();
                if s.len() == 1 {
                    write!(f, "({},)", s[0])
                } else {
                    write!(f, "({})", s.join(", "))
                }
            }
            Self::Record(map) => {
                let s: Vec<String> = map.iter().map(|(k, v)| format!("{}={}", k, v)).collect();
                write!(f, "{{{}}}", s.join(", "))
            }
        }
    }
}
