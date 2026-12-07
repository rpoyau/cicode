use cicode_core::diagnostics::{Diagnostic, RuleAnchor, Severity};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenKind {
    Ident(String),
    Int(i128),
    Str(String),
    Hinge0H,
    Dwell0D,
    Vertex0000,
    Anchor00_8,
    ScopeB0,
    FoundationGlyph(String),
    Equiv,
    Colon,
    Comma,
    Dot,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Plus,
    Minus,
    Star,
    Slash,
    Eq,
    EqEq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Newline,
    Indent,
    Dedent,
    Eof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub column: usize,
}

fn is_ident_cont_byte(b: Option<&u8>) -> bool {
    b.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

pub fn lex(file: &str, source: &str) -> (Vec<Token>, Vec<Diagnostic>) {
    let mut tokens = Vec::new();
    let mut diagnostics = Vec::new();
    let mut indent_stack: Vec<usize> = vec![0];

    for (line_idx, raw_line) in source.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim_end_matches('\r');

        // Measure leading whitespace and reject tabs.
        let mut indent = 0usize;
        let mut has_tab = false;
        for ch in line.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => {
                    has_tab = true;
                    break;
                }
                _ => break,
            }
        }
        if has_tab {
            diagnostics.push(Diagnostic {
                severity: Severity::Error,
                code: "TabIndentationForbidden".to_string(),
                rule: RuleAnchor::Ci7AnchorsPrecise,
                file: file.to_string(),
                line: line_no,
                column: indent + 1,
                message: "Tabs in indentation are forbidden; use 4-space indentation.".to_string(),
                suggested_fix: Some(
                    "Replace leading tabs with 4 spaces per indent level.".to_string(),
                ),
                hoisted: false,
            });
            continue;
        }

        let trimmed = line[indent..].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let current_indent = *indent_stack.last().unwrap_or(&0);
        if indent > current_indent {
            indent_stack.push(indent);
            tokens.push(Token {
                kind: TokenKind::Indent,
                line: line_no,
                column: 1,
            });
        } else {
            while indent < *indent_stack.last().unwrap_or(&0) {
                indent_stack.pop();
                tokens.push(Token {
                    kind: TokenKind::Dedent,
                    line: line_no,
                    column: 1,
                });
            }
            if indent != *indent_stack.last().unwrap_or(&0) {
                diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    code: "InconsistentIndentation".to_string(),
                    rule: RuleAnchor::Ci7AnchorsPrecise,
                    file: file.to_string(),
                    line: line_no,
                    column: 1,
                    message: format!("Inconsistent dedent to {} spaces.", indent),
                    suggested_fix: Some(
                        "Align block indentation to a parent 4-space level.".to_string(),
                    ),
                    hoisted: false,
                });
            }
        }

        let bytes = line.as_bytes();
        let mut i = indent;
        let mut char_col = indent + 1;

        while i < bytes.len() {
            let b = bytes[i];
            let col = char_col;
            match b {
                b' ' => {
                    i += 1;
                    char_col += 1;
                }
                b'#' => break,
                b':' => {
                    tokens.push(Token {
                        kind: TokenKind::Colon,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b',' => {
                    tokens.push(Token {
                        kind: TokenKind::Comma,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'.' => {
                    // Reject leading-dot decimal literals like `.5`.
                    if bytes.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                        let start = i;
                        i += 1;
                        while bytes.get(i).is_some_and(|c| c.is_ascii_digit()) {
                            i += 1;
                        }
                        let lit = &line[start..i];
                        char_col += i - start;
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "FloatLiteralForbidden".to_string(),
                            rule: RuleAnchor::Ci3ChoicesBounded,
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            message: format!(
                                "Floating-point literal '{}' is forbidden in core cicode; use exact rationals (p / q).",
                                lit
                            ),
                            suggested_fix: Some("Replace decimal literal with an exact rational ratio p / q.".to_string()),
                            hoisted: false,
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Dot,
                            line: line_no,
                            column: col,
                        });
                        i += 1;
                        char_col += 1;
                    }
                }
                b'(' => {
                    tokens.push(Token {
                        kind: TokenKind::LParen,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b')' => {
                    tokens.push(Token {
                        kind: TokenKind::RParen,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'[' => {
                    tokens.push(Token {
                        kind: TokenKind::LBracket,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b']' => {
                    tokens.push(Token {
                        kind: TokenKind::RBracket,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'{' => {
                    tokens.push(Token {
                        kind: TokenKind::LBrace,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'}' => {
                    tokens.push(Token {
                        kind: TokenKind::RBrace,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'+' => {
                    tokens.push(Token {
                        kind: TokenKind::Plus,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'-' => {
                    tokens.push(Token {
                        kind: TokenKind::Minus,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'*' => {
                    tokens.push(Token {
                        kind: TokenKind::Star,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'/' => {
                    tokens.push(Token {
                        kind: TokenKind::Slash,
                        line: line_no,
                        column: col,
                    });
                    i += 1;
                    char_col += 1;
                }
                b'=' => {
                    if bytes.get(i + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::EqEq,
                            line: line_no,
                            column: col,
                        });
                        i += 2;
                        char_col += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Eq,
                            line: line_no,
                            column: col,
                        });
                        i += 1;
                        char_col += 1;
                    }
                }
                b'!' => {
                    if bytes.get(i + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::NotEq,
                            line: line_no,
                            column: col,
                        });
                        i += 2;
                        char_col += 2;
                    } else {
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "UnexpectedCharacter".to_string(),
                            rule: RuleAnchor::Ci7AnchorsPrecise,
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            message:
                                "Unexpected '!'; use 'not' for negation or '!=' for inequality."
                                    .to_string(),
                            suggested_fix: Some("Use 'not' or '!='.".to_string()),
                            hoisted: false,
                        });
                        i += 1;
                        char_col += 1;
                    }
                }
                b'<' => {
                    if bytes.get(i + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::LtEq,
                            line: line_no,
                            column: col,
                        });
                        i += 2;
                        char_col += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Lt,
                            line: line_no,
                            column: col,
                        });
                        i += 1;
                        char_col += 1;
                    }
                }
                b'>' => {
                    if bytes.get(i + 1) == Some(&b'=') {
                        tokens.push(Token {
                            kind: TokenKind::GtEq,
                            line: line_no,
                            column: col,
                        });
                        i += 2;
                        char_col += 2;
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Gt,
                            line: line_no,
                            column: col,
                        });
                        i += 1;
                        char_col += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    char_col += 1;
                    let mut out = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        let rest = &line[i..];
                        let ch = rest.chars().next().unwrap();
                        i += ch.len_utf8();
                        char_col += 1;
                        if ch == '"' {
                            closed = true;
                            break;
                        } else if ch == '\\' && i < bytes.len() {
                            let esc_rest = &line[i..];
                            let esc = esc_rest.chars().next().unwrap();
                            i += esc.len_utf8();
                            char_col += 1;
                            match esc {
                                'n' => out.push('\n'),
                                't' => out.push('\t'),
                                'r' => out.push('\r'),
                                '"' => out.push('"'),
                                '\\' => out.push('\\'),
                                other => out.push(other),
                            }
                        } else {
                            out.push(ch);
                        }
                    }
                    if !closed {
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "UnterminatedString".to_string(),
                            rule: RuleAnchor::Ci7AnchorsPrecise,
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            message: "Unterminated string literal.".to_string(),
                            suggested_fix: Some("Close the string literal with '\"'.".to_string()),
                            hoisted: false,
                        });
                    }
                    tokens.push(Token {
                        kind: TokenKind::Str(out),
                        line: line_no,
                        column: col,
                    });
                }
                b'0'..=b'9' => {
                    let rest = &line[i..];
                    // Structural zero tokens `0_H`, `0_D`, anchor `00_8` / `00₈`, and Q4 vertex `0000`.
                    if rest.starts_with("0_H") && !is_ident_cont_byte(bytes.get(i + 3)) {
                        tokens.push(Token {
                            kind: TokenKind::Hinge0H,
                            line: line_no,
                            column: col,
                        });
                        i += 3;
                        char_col += 3;
                        continue;
                    }
                    if rest.starts_with("0_D") && !is_ident_cont_byte(bytes.get(i + 3)) {
                        tokens.push(Token {
                            kind: TokenKind::Dwell0D,
                            line: line_no,
                            column: col,
                        });
                        i += 3;
                        char_col += 3;
                        continue;
                    }
                    if rest.starts_with("00_8") && !is_ident_cont_byte(bytes.get(i + 4)) {
                        tokens.push(Token {
                            kind: TokenKind::Anchor00_8,
                            line: line_no,
                            column: col,
                        });
                        i += 4;
                        char_col += 4;
                        continue;
                    }
                    let anchor_utf8 = "00\u{2088}";
                    if rest.starts_with(anchor_utf8)
                        && !is_ident_cont_byte(bytes.get(i + anchor_utf8.len()))
                    {
                        tokens.push(Token {
                            kind: TokenKind::Anchor00_8,
                            line: line_no,
                            column: col,
                        });
                        i += anchor_utf8.len();
                        char_col += 3;
                        continue;
                    }
                    if rest.starts_with("0000")
                        && !is_ident_cont_byte(bytes.get(i + 4))
                        && bytes.get(i + 4) != Some(&b'.')
                    {
                        tokens.push(Token {
                            kind: TokenKind::Vertex0000,
                            line: line_no,
                            column: col,
                        });
                        i += 4;
                        char_col += 4;
                        continue;
                    }
                    let start = i;
                    while bytes.get(i).is_some_and(|c| c.is_ascii_digit()) {
                        i += 1;
                    }
                    let is_dot_float =
                        bytes.get(i) == Some(&b'.') && bytes.get(i + 1) != Some(&b'.');
                    let is_exp_float = matches!(bytes.get(i), Some(b'e' | b'E'));
                    if is_dot_float || is_exp_float {
                        if is_dot_float {
                            i += 1;
                            while bytes.get(i).is_some_and(|c| c.is_ascii_digit()) {
                                i += 1;
                            }
                        }
                        if matches!(bytes.get(i), Some(b'e' | b'E')) {
                            i += 1;
                            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                                i += 1;
                            }
                            while bytes.get(i).is_some_and(|c| c.is_ascii_digit()) {
                                i += 1;
                            }
                        }
                        let lit = &line[start..i];
                        char_col += i - start;
                        diagnostics.push(Diagnostic {
                            severity: Severity::Error,
                            code: "FloatLiteralForbidden".to_string(),
                            rule: RuleAnchor::Ci3ChoicesBounded,
                            file: file.to_string(),
                            line: line_no,
                            column: col,
                            message: format!(
                                "Floating-point literal '{}' is forbidden in core cicode; use exact rationals (p / q).",
                                lit
                            ),
                            suggested_fix: Some("Replace floating-point literal with an exact integer or rational p / q.".to_string()),
                            hoisted: false,
                        });
                    } else {
                        let s = &line[start..i];
                        char_col += i - start;
                        match s.parse::<i128>() {
                            Ok(n) => tokens.push(Token {
                                kind: TokenKind::Int(n),
                                line: line_no,
                                column: col,
                            }),
                            Err(_) => diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                code: "IntegerOverflow".to_string(),
                                rule: RuleAnchor::Ci3ChoicesBounded,
                                file: file.to_string(),
                                line: line_no,
                                column: col,
                                message: format!("Integer literal '{}' exceeds i128 bounds.", s),
                                suggested_fix: None,
                                hoisted: false,
                            }),
                        }
                    }
                }
                b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                    let rest = &line[i..];
                    if rest.starts_with("B_0") && !is_ident_cont_byte(bytes.get(i + 3)) {
                        tokens.push(Token {
                            kind: TokenKind::ScopeB0,
                            line: line_no,
                            column: col,
                        });
                        i += 3;
                        char_col += 3;
                        continue;
                    }
                    let b0_utf8 = "B\u{2080}";
                    if rest.starts_with(b0_utf8)
                        && !is_ident_cont_byte(bytes.get(i + b0_utf8.len()))
                    {
                        tokens.push(Token {
                            kind: TokenKind::ScopeB0,
                            line: line_no,
                            column: col,
                        });
                        i += b0_utf8.len();
                        char_col += 2;
                        continue;
                    }
                    let start = i;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if c.is_ascii_alphanumeric() || c == b'_' {
                            i += 1;
                        } else if c == b'-'
                            && i - start >= 2
                            && bytes.get(i + 1).is_some_and(|n| n.is_ascii_alphabetic())
                        {
                            // Hyphenated English compound identifier/adverb (e.g. `fail-closed`, `without-back-reaction`).
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    char_col += i - start;
                    let ident = line[start..i].to_string();
                    tokens.push(Token {
                        kind: TokenKind::Ident(ident),
                        line: line_no,
                        column: col,
                    });
                }
                _ => {
                    let ch = line[i..].chars().next().unwrap_or('?');
                    match ch {
                        '\u{221E}' | '\u{1D4A9}' | '\u{03C7}' => {
                            tokens.push(Token {
                                kind: TokenKind::FoundationGlyph(ch.to_string()),
                                line: line_no,
                                column: col,
                            });
                        }
                        '\u{2261}' => {
                            tokens.push(Token {
                                kind: TokenKind::Equiv,
                                line: line_no,
                                column: col,
                            });
                        }
                        other => {
                            diagnostics.push(Diagnostic {
                                severity: Severity::Error,
                                code: "UnexpectedCharacter".to_string(),
                                rule: RuleAnchor::Ci7AnchorsPrecise,
                                file: file.to_string(),
                                line: line_no,
                                column: col,
                                message: format!(
                                    "Unexpected character '{}' in cicode source.",
                                    other
                                ),
                                suggested_fix: None,
                                hoisted: false,
                            });
                        }
                    }
                    i += ch.len_utf8();
                    char_col += 1;
                }
            }
        }

        tokens.push(Token {
            kind: TokenKind::Newline,
            line: line_no,
            column: char_col,
        });
    }

    while indent_stack.len() > 1 {
        indent_stack.pop();
        tokens.push(Token {
            kind: TokenKind::Dedent,
            line: source.lines().count().max(1),
            column: 1,
        });
    }
    tokens.push(Token {
        kind: TokenKind::Eof,
        line: source.lines().count().max(1),
        column: 1,
    });

    (tokens, diagnostics)
}

#[cfg(test)]
mod tests {
    use super::{TokenKind, lex};

    #[test]
    fn rejects_float_literals_and_tabs_and_lexes_compounds() {
        let (toks, diags) = lex(
            "t.ci",
            "step a:\n    observe x passively without-back-reaction\n",
        );
        assert!(diags.is_empty());
        assert!(
            toks.iter()
                .any(|t| t.kind == TokenKind::Ident("without-back-reaction".into()))
        );

        let (_, float_diags) = lex("f.ci", "given exact ratio r = 1.5\n");
        assert_eq!(float_diags.len(), 1);
        assert_eq!(float_diags[0].code, "FloatLiteralForbidden");
    }

    #[test]
    fn lexes_foundation_glyphs_and_distinct_ontological_tokens() {
        let src = "foundation 𝒩 ≡ ∞ ≡ χ\nscope s:\n    given immutable value v = 0000\n    given immutable value a = 00₈\n    given immutable boundary b = B₀\n";
        let (toks, diags) = lex("rel.ci", src);
        assert!(diags.is_empty(), "{:?}", diags);
        assert!(
            toks.iter()
                .any(|t| t.kind == TokenKind::FoundationGlyph("𝒩".into()))
        );
        assert!(
            toks.iter()
                .any(|t| t.kind == TokenKind::FoundationGlyph("∞".into()))
        );
        assert!(
            toks.iter()
                .any(|t| t.kind == TokenKind::FoundationGlyph("χ".into()))
        );
        assert!(toks.iter().any(|t| t.kind == TokenKind::Equiv));
        assert!(toks.iter().any(|t| t.kind == TokenKind::Vertex0000));
        assert!(toks.iter().any(|t| t.kind == TokenKind::Anchor00_8));
        assert!(toks.iter().any(|t| t.kind == TokenKind::ScopeB0));
    }
}
