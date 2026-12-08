use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::bigint::{BigInt, BigUint};

/// Strict float-free canonical JSON value (`BTreeMap` enforces deterministic key ordering).
/// Canonical integer invariant: integers fitting in `i128` are represented as `JsonValue::Int(i128)`,
/// while integers strictly outside `i128::MIN..=i128::MAX` use `JsonValue::BigInt(BigInt)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    BigInt(BigInt),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn obj() -> BTreeMap<String, JsonValue> {
        BTreeMap::new()
    }

    pub fn from_entries(entries: Vec<(&str, JsonValue)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        Self::Object(map)
    }

    pub fn from_bigint(b: BigInt) -> Self {
        if let Some(n) = b.to_i128() {
            Self::Int(n)
        } else {
            Self::BigInt(b)
        }
    }

    pub fn from_biguint(u: BigUint) -> Self {
        Self::from_bigint(BigInt::from_parts(1, u))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            Self::BigInt(b) => b.to_i128(),
            _ => None,
        }
    }

    pub fn as_bigint(&self) -> Option<BigInt> {
        match self {
            Self::Int(n) => Some(BigInt::from_i128(*n)),
            Self::BigInt(b) => Some(b.clone()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object().and_then(|m| m.get(key))
    }

    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let _ = write!(out, "{}", n);
            }
            Self::BigInt(b) => {
                let _ = write!(out, "{}", b);
            }
            Self::Str(s) => write_escaped_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(out, k);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::BigInt(_) | Self::Str(_) => {
                self.write_compact(out)
            }
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    push_indent(out, indent + 2);
                    item.write_pretty(out, indent + 2);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let len = map.len();
                for (i, (k, v)) in map.iter().enumerate() {
                    push_indent(out, indent + 2);
                    write_escaped_str(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, indent + 2);
                    if i + 1 < len {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push('}');
            }
        }
    }
}

fn push_indent(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Strict float-free JSON parser (rejects decimal/exponent numbers).
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes in JSON at byte {}", p.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_literal("null", JsonValue::Null),
            Some(b't') => self.expect_literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal("false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_int(),
            Some(other) => Err(format!(
                "unexpected byte '{}' at {}",
                other as char, self.pos
            )),
            None => Err("unexpected EOF in JSON".to_string()),
        }
    }

    fn expect_literal(&mut self, lit: &str, value: JsonValue) -> Result<JsonValue, String> {
        let lb = lit.as_bytes();
        if self.bytes.get(self.pos..self.pos + lb.len()) == Some(lb) {
            self.pos += lb.len();
            Ok(value)
        } else {
            Err(format!("expected '{}' at byte {}", lit, self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid utf8 in \\u escape".to_string())?;
                            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(format!("invalid hex '{}'", hex));
                            }
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid hex '{}'", hex))?;
                            self.pos += 4;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.pos + 6 > self.bytes.len()
                                    || &self.bytes[self.pos..self.pos + 2] != b"\\u"
                                {
                                    return Err(format!(
                                        "lone high UTF-16 surrogate 0x{:04x} in JSON string",
                                        code
                                    ));
                                }
                                let hex2 =
                                    std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                        .map_err(|_| "invalid utf8 in \\u escape".to_string())?;
                                if !hex2.bytes().all(|b| b.is_ascii_hexdigit()) {
                                    return Err(format!("invalid hex '{}'", hex2));
                                }
                                let code2 = u32::from_str_radix(hex2, 16)
                                    .map_err(|_| format!("invalid hex '{}'", hex2))?;
                                if !(0xDC00..=0xDFFF).contains(&code2) {
                                    return Err(format!(
                                        "high UTF-16 surrogate 0x{:04x} not followed by low surrogate (got 0x{:04x})",
                                        code, code2
                                    ));
                                }
                                self.pos += 6;
                                let scalar = 0x10000 + ((code - 0xD800) << 10) + (code2 - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    format!("invalid unicode scalar 0x{:x}", scalar)
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!(
                                    "lone low UTF-16 surrogate 0x{:04x} in JSON string",
                                    code
                                ));
                            } else {
                                let ch = char::from_u32(code).ok_or_else(|| {
                                    format!("invalid unicode scalar 0x{:x}", code)
                                })?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid JSON escape '\\{}'", other as char)),
                    }
                }
                c => {
                    // Decode UTF-8 cleanly starting at self.pos - 1.
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rest.chars().next().ok_or("unexpected EOF")?;
                    if ch == '"' || ch == '\\' || (ch as u32) < 0x20 {
                        return Err(format!("unescaped control byte 0x{:02x}", c));
                    }
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {}", start));
        }
        if self.bytes[digit_start] == b'0' && (self.pos - digit_start) > 1 {
            return Err(format!(
                "leading zeros in JSON number are forbidden per RFC 8259 (byte {})",
                start
            ));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "floating-point JSON numbers are forbidden in core cicode (byte {})",
                self.pos
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in int".to_string())?;
        if let Ok(n) = s.parse::<i128>() {
            Ok(JsonValue::Int(n))
        } else {
            let bi = BigInt::parse_strict(s)?;
            Ok(JsonValue::from_bigint(bi))
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON object key '{}'", key));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{JsonValue, parse_json};
    use crate::bigint::BigInt;

    #[test]
    fn canonical_json_roundtrip_and_float_rejection() {
        let v = JsonValue::from_entries(vec![
            ("z", JsonValue::Int(-42)),
            ("a", JsonValue::Str("hello\n\"world\"".to_string())),
            (
                "b",
                JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Null]),
            ),
        ]);
        let canon = v.to_canonical_string();
        assert_eq!(
            canon,
            "{\"a\":\"hello\\n\\\"world\\\"\",\"b\":[true,null],\"z\":-42}"
        );
        assert_eq!(parse_json(&canon).unwrap(), v);
        assert!(parse_json("{\"x\": 1.5}").is_err());
    }

    #[test]
    fn arbitrary_precision_bigint_json_roundtrip_and_normalization() {
        let big_pos = "10000000000000000000000000000000000000000";
        let big_neg = "-10000000000000000000000000000000000000000";
        let doc = parse_json(&format!(
            "{{\"pos\": {}, \"neg\": {}, \"small\": 42}}",
            big_pos, big_neg
        ))
        .unwrap();
        assert_eq!(doc.get("small").and_then(JsonValue::as_int), Some(42));
        assert_eq!(doc.get("pos").and_then(JsonValue::as_int), None);
        assert_eq!(
            doc.get("pos")
                .and_then(JsonValue::as_bigint)
                .map(|b| b.to_string()),
            Some(big_pos.to_string())
        );
        assert_eq!(
            doc.get("neg")
                .and_then(JsonValue::as_bigint)
                .map(|b| b.to_string()),
            Some(big_neg.to_string())
        );
        assert_eq!(
            JsonValue::from_bigint(BigInt::from_i128(42)),
            JsonValue::Int(42)
        );
        let round = parse_json(&doc.to_pretty_string()).unwrap();
        assert_eq!(round, doc);
    }

    #[test]
    fn rfc8259_leading_zeros_and_utf16_surrogate_pairs() {
        assert_eq!(parse_json("0").unwrap(), JsonValue::Int(0));
        assert_eq!(parse_json("-0").unwrap(), JsonValue::Int(0));
        for bad_num in ["00", "01", "-01", "-00", "{\"k\": 01}", "[00]"] {
            assert!(
                parse_json(bad_num).is_err(),
                "expected leading-zero JSON number '{}' to be rejected",
                bad_num
            );
        }

        // Valid UTF-16 surrogate pair `\uD83D\uDE00` -> `😀`
        assert_eq!(
            parse_json("\"\\uD83D\\uDE00\"").unwrap(),
            JsonValue::Str("😀".to_string())
        );
        assert_eq!(
            parse_json("\"a\\ud83d\\ude00b\"").unwrap(),
            JsonValue::Str("a😀b".to_string())
        );

        // Lone surrogates and malformed surrogate sequences must fail closed.
        for bad_str in [
            "\"\\uD83D\"",
            "\"\\uD83Dx\"",
            "\"\\uD83D\\u0041\"",
            "\"\\uDE00\"",
            "\"\\u+123\"",
        ] {
            assert!(
                parse_json(bad_str).is_err(),
                "expected malformed surrogate JSON string {} to be rejected",
                bad_str
            );
        }
    }
}
