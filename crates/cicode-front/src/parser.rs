use std::collections::BTreeSet;

use cicode_core::dag::StepMode;
use cicode_core::diagnostics::{Diagnostic, RuleAnchor, Severity};
use cicode_core::lexicon::{ActiveLexicon, LexiconRegistry};

use crate::ast::{
    ActionClause, BinaryOp, BindingDecl, ChainJoin, DeclarationExport, DeclarationOwner,
    DeclarationSource, Expr, FOUNDATION_AOD_ID, FOUNDATION_SEMANTIC_ID, FoundationDecl, GivenDecl,
    NounBody, NounDef, Program, ScopeDecl, StepDecl, Stmt, UnaryOp, UseDeclaration,
};
use crate::lexer::{Token, TokenKind, lex};

pub fn parse_source(
    file: &str,
    source: &str,
    registry: &LexiconRegistry,
) -> (Program, Vec<Diagnostic>) {
    let (tokens, mut diagnostics) = lex(file, source);

    // Pre-scan `use lexicon <name>` lines so POS hints match imported packs during parsing.
    let mut requested_lexicons = Vec::new();
    let mut idx = 0;
    while idx + 2 < tokens.len() {
        if matches!(&tokens[idx].kind, TokenKind::Ident(s) if s == "use")
            && matches!(&tokens[idx + 1].kind, TokenKind::Ident(s) if s == "lexicon")
        {
            if let TokenKind::Ident(name) = &tokens[idx + 2].kind {
                requested_lexicons.push(name.clone());
            }
        }
        idx += 1;
    }

    // Build best-effort POS hint tables (checker will still report unknown lexicons).
    let valid_requested: Vec<String> = requested_lexicons
        .iter()
        .filter(|name| registry.get(name).is_some())
        .cloned()
        .collect();
    let active = registry
        .build_active(&valid_requested)
        .unwrap_or_else(|_| registry.build_active(&[]).expect("core lexicon must exist"));

    let mut parser = Parser {
        file: file.to_string(),
        tokens,
        pos: 0,
        active,
        diagnostics: Vec::new(),
    };
    let program = parser.parse_program();
    diagnostics.extend(parser.diagnostics);
    (program, diagnostics)
}

struct Parser {
    file: String,
    tokens: Vec<Token>,
    pos: usize,
    active: ActiveLexicon,
    diagnostics: Vec<Diagnostic>,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("EOF token"))
    }

    fn peek_n(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn is_ident(&self, expected: &str) -> bool {
        matches!(&self.peek().kind, TokenKind::Ident(s) if s == expected)
    }

    fn is_ident_at(&self, offset: usize, expected: &str) -> bool {
        matches!(self.peek_n(offset).map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == expected)
    }

    fn consume_ident(&mut self, expected: &str) -> bool {
        if self.is_ident(expected) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_ident(&mut self, context: &str) -> Option<(String, usize)> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                Some((s, tok.line))
            }
            _ => {
                self.error(
                    "ExpectedIdentifier",
                    RuleAnchor::Ci7AnchorsPrecise,
                    tok.line,
                    tok.column,
                    format!("Expected identifier in {}, found {:?}.", context, tok.kind),
                );
                None
            }
        }
    }

    fn expect_kind(&mut self, expected: &TokenKind, label: &str) -> bool {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            self.advance();
            true
        } else {
            self.error(
                "UnexpectedToken",
                RuleAnchor::Ci7AnchorsPrecise,
                tok.line,
                tok.column,
                format!("Expected {}, found {:?}.", label, tok.kind),
            );
            false
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek().kind, TokenKind::Newline) {
            self.advance();
        }
    }

    fn skip_indented_region(&mut self) {
        if !matches!(self.peek().kind, TokenKind::Indent) {
            return;
        }
        let mut depth = 0usize;
        while !matches!(self.peek().kind, TokenKind::Eof) {
            match self.peek().kind {
                TokenKind::Indent => {
                    depth += 1;
                    self.advance();
                }
                TokenKind::Dedent => {
                    self.advance();
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {
                    self.advance();
                }
            }
        }
    }

    fn skip_to_newline(&mut self) {
        while !matches!(
            self.peek().kind,
            TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
        ) {
            if matches!(self.peek().kind, TokenKind::Indent) {
                self.skip_indented_region();
            } else {
                self.advance();
            }
        }
        if matches!(self.peek().kind, TokenKind::Newline) {
            self.advance();
        }
    }

    /// Consumes a malformed line and any immediately nested `Indent .. Dedent` block owned
    /// by that malformed item, strictly advancing `self.pos` whenever not at `TokenKind::Eof`.
    fn skip_recovery_stmt(&mut self) {
        let start = self.pos;
        if matches!(self.peek().kind, TokenKind::Indent) {
            self.skip_indented_region();
            return;
        }
        self.skip_to_newline();
        self.skip_newlines();
        while matches!(self.peek().kind, TokenKind::Indent) {
            self.skip_indented_region();
            self.skip_newlines();
        }
        if self.pos == start && !matches!(self.peek().kind, TokenKind::Eof) {
            self.advance();
        }
    }

    fn error(&mut self, code: &str, rule: RuleAnchor, line: usize, col: usize, msg: String) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: code.to_string(),
            rule,
            file: self.file.clone(),
            line,
            column: col,
            message: msg,
            suggested_fix: None,
            hoisted: false,
        });
    }

    fn is_preposition_word(&self, word: &str) -> bool {
        self.active.prepositions.contains_key(word)
    }

    fn is_adverb_word(&self, word: &str) -> bool {
        self.active.adverbs.contains_key(word)
            || matches!(
                self.active.banned.get(word).map(|b| b.kind),
                Some(cicode_core::lexicon::BannedKind::WeaselAdv)
            )
    }

    fn parse_dotted_ident(&mut self, context: &str) -> Option<String> {
        let (mut full, _) = self.expect_ident(context)?;
        while matches!(self.peek().kind, TokenKind::Slash | TokenKind::Dot) {
            let sep = match self.advance().kind {
                TokenKind::Slash => '/',
                _ => '.',
            };
            full.push(sep);
            if let Some((seg, _)) = self.expect_ident(context) {
                full.push_str(&seg);
            }
        }
        Some(full)
    }

    fn expect_str_lit(&mut self, context: &str) -> Option<String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Str(s) => {
                self.advance();
                Some(s)
            }
            _ => {
                self.error(
                    "ExpectedStringLiteral",
                    RuleAnchor::Ci1PremisesFixed,
                    tok.line,
                    tok.column,
                    format!(
                        "Expected string literal in {}, found {:?}.",
                        context, tok.kind
                    ),
                );
                None
            }
        }
    }

    fn parse_program(&mut self) -> Program {
        let mut use_lexicons = Vec::new();
        let mut use_scopes = Vec::new();
        let mut foundations = Vec::new();
        let mut use_declarations = Vec::new();
        let mut declarations = Vec::new();
        let mut noun_defs = Vec::new();
        let mut scopes = Vec::new();

        self.skip_newlines();
        while !matches!(self.peek().kind, TokenKind::Eof) {
            let iter_start = self.pos;
            if self.is_ident("use") {
                let line = self.peek().line;
                self.advance();
                if self.consume_ident("lexicon") {
                    if let Some((name, _)) = self.expect_ident("use lexicon") {
                        use_lexicons.push((name, line));
                    }
                } else if self.consume_ident("scope") {
                    if let Some(full) = self.parse_dotted_ident("use scope") {
                        use_scopes.push((full, line));
                    }
                } else if self.consume_ident("declaration") {
                    let col = self.peek().column;
                    if let Some(sem_id) = self.parse_dotted_ident("use declaration") {
                        if !self.consume_ident("from") {
                            let tok = self.peek().clone();
                            self.error(
                                "InvalidUseDeclaration",
                                RuleAnchor::Ci1PremisesFixed,
                                tok.line,
                                tok.column,
                                "Expected 'from \"<path>\"' in 'use declaration'.".to_string(),
                            );
                        }
                        let from_path = self
                            .expect_str_lit("use declaration from path")
                            .unwrap_or_default();
                        if !self.consume_ident("sha256") {
                            let tok = self.peek().clone();
                            self.error(
                                "InvalidUseDeclaration",
                                RuleAnchor::Ci1PremisesFixed,
                                tok.line,
                                tok.column,
                                "Expected 'sha256 \"<digest>\"' in 'use declaration'.".to_string(),
                            );
                        }
                        let expected_sha256 = self
                            .expect_str_lit("use declaration sha256")
                            .unwrap_or_default();
                        use_declarations.push(UseDeclaration {
                            semantic_id: sem_id,
                            from_path,
                            expected_sha256,
                            line,
                            column: col,
                        });
                    }
                } else {
                    let tok = self.peek().clone();
                    self.error(
                        "InvalidUseDeclaration",
                        RuleAnchor::Ci1PremisesFixed,
                        tok.line,
                        tok.column,
                        "Expected 'use lexicon <name>', 'use scope <path>', or 'use declaration <id> from \"<path>\" sha256 \"<digest>\"'.".to_string(),
                    );
                }
                self.skip_to_newline();
            } else if self.is_ident("foundation") {
                if let Some(fd) = self.parse_foundation_decl() {
                    foundations.push(fd);
                }
            } else if self.is_ident("declaration") {
                if let Some(decl) = self.parse_declaration_export() {
                    declarations.push(decl);
                }
            } else if self.is_ident("define") {
                if let Some(def) = self.parse_noun_def() {
                    self.active.add_user_noun(def.name.clone());
                    noun_defs.push(def);
                }
            } else if self.is_ident("scope") {
                if let Some(sc) = self.parse_scope() {
                    scopes.push(sc);
                }
            } else {
                let tok = self.peek().clone();
                self.error(
                    "UnexpectedTopLevelItem",
                    RuleAnchor::Ci1PremisesFixed,
                    tok.line,
                    tok.column,
                    format!(
                        "Unexpected top-level token {:?}; expected 'use', 'foundation', 'declaration', 'define noun', or 'scope'.",
                        tok.kind
                    ),
                );
                self.skip_recovery_stmt();
            }
            self.skip_newlines();
            if self.pos == iter_start && !matches!(self.peek().kind, TokenKind::Eof) {
                self.advance();
            }
            assert!(
                self.pos > iter_start || matches!(self.peek().kind, TokenKind::Eof),
                "parser forward-progress invariant violated in parse_program"
            );
        }

        Program {
            use_lexicons,
            use_scopes,
            foundations,
            use_declarations,
            declarations,
            noun_defs,
            scopes,
        }
    }

    fn parse_foundation_decl(&mut self) -> Option<FoundationDecl> {
        let kw = self.advance(); // foundation
        let start_tok = self.peek().clone();
        let mut parts = Vec::new();
        while !matches!(
            self.peek().kind,
            TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
        ) {
            let t = self.advance();
            match t.kind {
                TokenKind::Ident(s) => parts.push(s),
                TokenKind::FoundationGlyph(g) => parts.push(g),
                TokenKind::Equiv => parts.push("≡".to_string()),
                TokenKind::EqEq => parts.push("==".to_string()),
                other => {
                    self.error(
                        "InvalidFoundationSpelling",
                        RuleAnchor::Rf1DistinctionPrecedes,
                        t.line,
                        t.column,
                        format!("Unsupported token {:?} in foundation declaration.", other),
                    );
                    self.skip_to_newline();
                    return None;
                }
            }
        }
        if matches!(self.peek().kind, TokenKind::Newline) {
            self.advance();
        }
        let joined = parts.join(" ");
        let valid = matches!(
            joined.as_str(),
            "null_infinity" | "Null ≡ ∞" | "Null == infinity" | "Null == ∞" | "𝒩 ≡ ∞ ≡ χ" | "𝒩 ≡ ∞"
        );
        if !valid {
            self.error(
                "InvalidFoundationSpelling",
                RuleAnchor::Rf1DistinctionPrecedes,
                start_tok.line,
                start_tok.column,
                format!(
                    "Unrecognized foundation spelling '{}'; expected 'null_infinity', 'Null ≡ ∞', or '𝒩 ≡ ∞ ≡ χ'.",
                    joined
                ),
            );
            return None;
        }
        Some(FoundationDecl {
            semantic_id: FOUNDATION_SEMANTIC_ID.to_string(),
            aod_id: FOUNDATION_AOD_ID.to_string(),
            raw_spelling: joined,
            line: kw.line,
            column: kw.column,
        })
    }

    fn parse_declaration_export(&mut self) -> Option<DeclarationExport> {
        let line = self.peek().line;
        self.advance(); // declaration
        let Some(semantic_id) = self.parse_dotted_ident("declaration semantic ID") else {
            self.skip_recovery_stmt();
            return None;
        };
        if !self.consume_ident("version") {
            let tok = self.peek().clone();
            self.error(
                "MalformedDeclaration",
                RuleAnchor::Ci1PremisesFixed,
                tok.line,
                tok.column,
                "Expected 'version <int>' after declaration ID.".to_string(),
            );
            self.skip_recovery_stmt();
            return None;
        }
        let version = match self.peek().kind {
            TokenKind::Int(n) if n >= 1 => {
                self.advance();
                n as u32
            }
            _ => {
                let tok = self.peek().clone();
                self.error(
                    "MalformedDeclaration",
                    RuleAnchor::Ci1PremisesFixed,
                    tok.line,
                    tok.column,
                    "Expected positive integer version in declaration header.".to_string(),
                );
                1
            }
        };
        self.expect_kind(&TokenKind::Colon, "':' after declaration header");
        self.skip_to_newline();
        if !self.expect_kind(&TokenKind::Indent, "indented declaration body") {
            return None;
        }

        let mut owner: Option<DeclarationOwner> = None;
        let mut source: Option<DeclarationSource> = None;
        let mut premises: Vec<String> = Vec::new();
        let mut scope_opt: Option<ScopeDecl> = None;

        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            let iter_start = self.pos;
            if self.consume_ident("owner") {
                let _ = self.consume_ident("repository");
                let repository = self.expect_str_lit("owner repository").unwrap_or_default();
                let _ = self.consume_ident("commit");
                let commit = self.expect_str_lit("owner commit").unwrap_or_default();
                let _ = self.consume_ident("tree");
                let tree = self.expect_str_lit("owner tree").unwrap_or_default();
                owner = Some(DeclarationOwner {
                    repository,
                    commit,
                    tree,
                });
                self.skip_to_newline();
            } else if self.consume_ident("source") {
                let _ = self.consume_ident("driver");
                let driver = self.expect_str_lit("source driver").unwrap_or_default();
                let _ = self.consume_ident("unit");
                let unit = self.expect_str_lit("source unit").unwrap_or_default();
                let _ = self.consume_ident("blob");
                let blob = self.expect_str_lit("source blob").unwrap_or_default();
                let _ = self.consume_ident("sha256");
                let sha256 = self.expect_str_lit("source sha256").unwrap_or_default();
                source = Some(DeclarationSource {
                    driver,
                    unit,
                    blob,
                    sha256,
                });
                self.skip_to_newline();
            } else if self.consume_ident("premises") {
                if self.expect_kind(&TokenKind::LBracket, "'[' starting premises list") {
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(lbl) = self.expect_str_lit("premise label") {
                            premises.push(lbl);
                        } else {
                            break;
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect_kind(&TokenKind::RBracket, "']' closing premises list");
                }
                self.skip_to_newline();
            } else if self.is_ident("scope") {
                scope_opt = self.parse_scope();
            } else {
                let tok = self.peek().clone();
                self.error(
                    "UnexpectedDeclarationItem",
                    RuleAnchor::Ci1PremisesFixed,
                    tok.line,
                    tok.column,
                    format!(
                        "Unexpected item {:?} inside declaration '{}'; expected 'owner', 'source', 'premises', or 'scope'.",
                        tok.kind, semantic_id
                    ),
                );
                self.skip_recovery_stmt();
            }
            if self.pos == iter_start
                && !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof)
            {
                self.skip_recovery_stmt();
            }
            assert!(
                self.pos > iter_start || matches!(self.peek().kind, TokenKind::Eof),
                "parser forward-progress invariant violated in parse_declaration_export"
            );
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.advance();
        }

        let Some(owner) = owner else {
            self.error(
                "MalformedDeclaration",
                RuleAnchor::Ci1PremisesFixed,
                line,
                1,
                format!("Declaration '{}' is missing 'owner' binding.", semantic_id),
            );
            return None;
        };
        let Some(source) = source else {
            self.error(
                "MalformedDeclaration",
                RuleAnchor::Ci1PremisesFixed,
                line,
                1,
                format!("Declaration '{}' is missing 'source' binding.", semantic_id),
            );
            return None;
        };
        let Some(scope) = scope_opt else {
            self.error(
                "MalformedDeclaration",
                RuleAnchor::Ci1PremisesFixed,
                line,
                1,
                format!("Declaration '{}' is missing 'scope' body.", semantic_id),
            );
            return None;
        };

        Some(DeclarationExport {
            semantic_id,
            version,
            owner,
            source,
            premises,
            scope,
            line,
        })
    }

    fn parse_noun_def(&mut self) -> Option<NounDef> {
        let line = self.peek().line;
        self.advance(); // define
        if !self.consume_ident("noun") {
            let tok = self.peek().clone();
            self.error(
                "ExpectedNounKeyword",
                RuleAnchor::Ci1PremisesFixed,
                tok.line,
                tok.column,
                "Expected 'noun' after 'define'.".to_string(),
            );
            self.skip_recovery_stmt();
            return None;
        }
        let Some((name, _)) = self.expect_ident("define noun") else {
            self.skip_recovery_stmt();
            return None;
        };
        if matches!(self.peek().kind, TokenKind::Eq) {
            self.advance();
            let Some(expr) = self.parse_expr(true) else {
                self.skip_recovery_stmt();
                return None;
            };
            self.skip_to_newline();
            Some(NounDef {
                name,
                body: NounBody::Alias(expr),
                line,
            })
        } else if matches!(self.peek().kind, TokenKind::Colon) {
            self.advance();
            self.skip_to_newline();
            let mut fields = Vec::new();
            if matches!(self.peek().kind, TokenKind::Indent) {
                self.advance();
                while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                    self.skip_newlines();
                    if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                        break;
                    }
                    let iter_start = self.pos;
                    if let Some((fname, _)) = self.expect_ident("noun field") {
                        self.expect_kind(&TokenKind::Colon, "':'");
                        if let Some((fty, _)) = self.expect_ident("noun field type") {
                            fields.push((fname, fty));
                        }
                    }
                    self.skip_recovery_stmt();
                    if self.pos == iter_start
                        && !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof)
                    {
                        self.advance();
                    }
                    assert!(
                        self.pos > iter_start || matches!(self.peek().kind, TokenKind::Eof),
                        "parser forward-progress invariant violated in parse_noun_def"
                    );
                }
                if matches!(self.peek().kind, TokenKind::Dedent) {
                    self.advance();
                }
            }
            Some(NounDef {
                name,
                body: NounBody::Fields(fields),
                line,
            })
        } else {
            self.skip_to_newline();
            Some(NounDef {
                name,
                body: NounBody::Fields(Vec::new()),
                line,
            })
        }
    }

    fn parse_scope(&mut self) -> Option<ScopeDecl> {
        let line = self.peek().line;
        self.advance(); // scope
        let Some((name, _)) = self.expect_ident("scope name") else {
            self.skip_recovery_stmt();
            return None;
        };
        let frozen = self.consume_ident("frozen");
        self.expect_kind(&TokenKind::Colon, "':' after scope header");
        self.skip_to_newline();

        let mut givens = Vec::new();
        let mut midstream_givens = Vec::new();
        let mut steps = Vec::new();
        let mut emits = Vec::new();
        let mut falsifiers = Vec::new();

        if !self.expect_kind(&TokenKind::Indent, "indented scope body") {
            return Some(ScopeDecl {
                name,
                frozen,
                givens,
                midstream_givens,
                steps,
                emits,
                falsifiers,
                line,
            });
        }

        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            let iter_start = self.pos;
            if self.is_ident("given") {
                if let Some(g) = self.parse_given() {
                    if steps.is_empty() {
                        givens.push(g);
                    } else {
                        midstream_givens.push(g);
                    }
                }
            } else if self.is_ident("step") {
                if let Some(st) = self.parse_step() {
                    steps.push(st);
                }
            } else if self.is_ident("emit") {
                let eline = self.peek().line;
                self.advance();
                while !matches!(
                    self.peek().kind,
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    if let Some(ex) = self.parse_expr(true) {
                        emits.push((ex, eline));
                    } else {
                        break;
                    }
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.skip_to_newline();
            } else if self.is_ident("falsify") {
                self.advance();
                let _ = self.consume_ident("when");
                self.expect_kind(&TokenKind::Colon, "':' after falsify when");
                self.skip_to_newline();
                if self.expect_kind(&TokenKind::Indent, "indented falsify block") {
                    while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                        self.skip_newlines();
                        if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                            break;
                        }
                        let falsify_iter_start = self.pos;
                        let fline = self.peek().line;
                        if let Some(ex) = self.parse_expr(true) {
                            falsifiers.push((ex, fline));
                        }
                        self.skip_recovery_stmt();
                        if self.pos == falsify_iter_start
                            && !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof)
                        {
                            self.advance();
                        }
                        assert!(
                            self.pos > falsify_iter_start
                                || matches!(self.peek().kind, TokenKind::Eof),
                            "parser forward-progress invariant violated in falsify block"
                        );
                    }
                    if matches!(self.peek().kind, TokenKind::Dedent) {
                        self.advance();
                    }
                }
            } else {
                let tok = self.peek().clone();
                self.error(
                    "UnexpectedScopeItem",
                    RuleAnchor::Ci1PremisesFixed,
                    tok.line,
                    tok.column,
                    format!(
                        "Unexpected token {:?} inside scope '{}'; expected 'given', 'step', 'emit', or 'falsify when'.",
                        tok.kind, name
                    ),
                );
                self.skip_recovery_stmt();
            }
            if self.pos == iter_start
                && !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof)
            {
                self.skip_recovery_stmt();
            }
            assert!(
                self.pos > iter_start || matches!(self.peek().kind, TokenKind::Eof),
                "parser forward-progress invariant violated in parse_scope"
            );
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.advance();
        }

        Some(ScopeDecl {
            name,
            frozen,
            givens,
            midstream_givens,
            steps,
            emits,
            falsifiers,
            line,
        })
    }

    fn parse_given(&mut self) -> Option<GivenDecl> {
        let line = self.peek().line;
        self.advance(); // given
        let mut words = Vec::new();
        while let TokenKind::Ident(s) = &self.peek().kind {
            if s == "in" && words.len() >= 2 {
                break;
            }
            words.push(s.clone());
            self.advance();
        }
        if words.len() < 2 {
            self.error(
                "MalformedGiven",
                RuleAnchor::Ci1PremisesFixed,
                line,
                1,
                "A 'given' premise requires at least '<noun_type> <name>'.".to_string(),
            );
            self.skip_recovery_stmt();
            return None;
        }
        let name = words.pop().unwrap();
        let noun_type = words.pop().unwrap();
        let adjectives = words;

        let domain_expr = if self.consume_ident("in") {
            self.parse_expr(true)
        } else {
            None
        };
        let default_expr = if matches!(self.peek().kind, TokenKind::Eq) {
            self.advance();
            self.parse_expr(true)
        } else {
            None
        };
        self.skip_to_newline();
        Some(GivenDecl {
            adjectives,
            noun_type,
            name,
            domain_expr,
            default_expr,
            line,
        })
    }

    fn parse_step(&mut self) -> Option<StepDecl> {
        let line = self.peek().line;
        self.advance(); // step
        let Some((name, _)) = self.expect_ident("step name") else {
            self.skip_recovery_stmt();
            return None;
        };

        let mut mode = StepMode::Normal;
        if self.consume_ident("passively") || self.consume_ident("passive") {
            mode = StepMode::Passive;
        } else if self.consume_ident("quarantined") {
            mode = StepMode::Quarantined;
        }

        let mut after = Vec::new();
        if self.consume_ident("after") {
            loop {
                if let Some((dep, _)) = self.expect_ident("step after dependency") {
                    after.push(dep);
                } else {
                    break;
                }
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                } else {
                    break;
                }
            }
        }

        self.expect_kind(&TokenKind::Colon, "':' after step header");
        self.skip_to_newline();
        let body = self.parse_block();

        Some(StepDecl {
            name,
            mode,
            after,
            body,
            line,
        })
    }

    fn parse_block(&mut self) -> Vec<Stmt> {
        let mut stmts = Vec::new();
        if !self.expect_kind(&TokenKind::Indent, "indented block") {
            return stmts;
        }
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            let iter_start = self.pos;
            // Standalone `then` acts as an explicit sequential separator between statements.
            if self.is_ident("then")
                && matches!(self.peek_n(1).map(|t| &t.kind), Some(TokenKind::Newline))
            {
                self.advance();
                self.skip_newlines();
                continue;
            }
            if let Some(st) = self.parse_stmt() {
                stmts.push(st);
            } else {
                self.skip_recovery_stmt();
            }
            if self.pos == iter_start
                && !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof)
            {
                self.skip_recovery_stmt();
            }
            assert!(
                self.pos > iter_start || matches!(self.peek().kind, TokenKind::Eof),
                "parser forward-progress invariant violated in parse_block"
            );
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.advance();
        }
        stmts
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let line = self.peek().line;
        if self.is_ident("quarantine") {
            self.advance();
            let (zone, _) = self.expect_ident("quarantine zone name")?;
            self.expect_kind(&TokenKind::Colon, "':' after quarantine zone");
            self.skip_to_newline();
            let body = self.parse_block();
            return Some(Stmt::Quarantine { zone, body, line });
        }
        if self.is_ident("when") {
            return self.parse_when();
        }
        if self.is_ident("for") {
            return self.parse_for_each();
        }
        if self.is_ident("while") || self.is_ident("loop") {
            let kw_line = self.peek().line;
            let kw = self.advance();
            let cond = if matches!(kw.kind, TokenKind::Ident(ref s) if s == "while") {
                self.parse_expr(true).unwrap_or(Expr::Bool(true))
            } else {
                Expr::Bool(true)
            };
            self.expect_kind(&TokenKind::Colon, "':' after loop header");
            self.skip_to_newline();
            let body = self.parse_block();
            return Some(Stmt::WhileLoop {
                cond,
                body,
                line: kw_line,
            });
        }
        if self.is_ident("hold") {
            self.advance();
            let _ = self.consume_ident("with");
            let (code, _) = self.expect_ident("HOLD code")?;
            let carrying = if self.consume_ident("carrying") {
                self.parse_expr(true)
            } else {
                None
            };
            self.skip_to_newline();
            return Some(Stmt::Hold {
                code,
                carrying,
                line,
            });
        }

        // Otherwise parse an action clause chain (`clause (and|then clause)*`).
        let first = self.parse_action_clause()?;
        let mut clauses = vec![(ChainJoin::First, first)];
        loop {
            self.skip_newlines();
            let join = if self.is_ident("and") {
                Some(ChainJoin::And)
            } else if self.is_ident("then") {
                // If `then` precedes a structural stmt (`when`, `for`, `hold`, `quarantine`), leave it for block loop.
                let next_non_nl = self.next_non_newline_offset(1);
                if self.is_structural_stmt_at(next_non_nl) {
                    self.advance();
                    self.skip_newlines();
                    break;
                }
                Some(ChainJoin::Then)
            } else {
                None
            };
            if let Some(j) = join {
                self.advance();
                self.skip_newlines();
                if let Some(next_clause) = self.parse_action_clause() {
                    clauses.push((j, next_clause));
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        Some(Stmt::ActionChain { clauses, line })
    }

    fn next_non_newline_offset(&self, mut offset: usize) -> usize {
        while matches!(
            self.peek_n(offset).map(|t| &t.kind),
            Some(TokenKind::Newline)
        ) {
            offset += 1;
        }
        offset
    }

    fn is_structural_stmt_at(&self, offset: usize) -> bool {
        self.is_ident_at(offset, "when")
            || self.is_ident_at(offset, "for")
            || self.is_ident_at(offset, "hold")
            || self.is_ident_at(offset, "quarantine")
            || self.is_ident_at(offset, "while")
            || self.is_ident_at(offset, "loop")
    }

    fn parse_when(&mut self) -> Option<Stmt> {
        let line = self.peek().line;
        let mut branches = Vec::new();
        while self.is_ident("when") {
            let bline = self.peek().line;
            self.advance();
            let cond = self.parse_expr(true)?;
            self.expect_kind(&TokenKind::Colon, "':' after when condition");
            self.skip_to_newline();
            let body = self.parse_block();
            branches.push((cond, body, bline));
            self.skip_newlines();
        }
        let otherwise = if self.is_ident("otherwise")
            && matches!(self.peek_n(1).map(|t| &t.kind), Some(TokenKind::Colon))
        {
            self.advance();
            self.advance(); // ':'
            self.skip_to_newline();
            Some(self.parse_block())
        } else {
            None
        };
        Some(Stmt::When {
            branches,
            otherwise,
            line,
        })
    }

    fn parse_for_each(&mut self) -> Option<Stmt> {
        let line = self.peek().line;
        self.advance(); // for
        let _ = self.consume_ident("each");

        let (noun_type, var) = if self.is_ident_at(2, "over") {
            let (nt, _) = self.expect_ident("for each noun type")?;
            let (v, _) = self.expect_ident("for each variable")?;
            (Some(nt), v)
        } else {
            let (v, _) = self.expect_ident("for each variable")?;
            (None, v)
        };

        if !self.consume_ident("over") {
            let tok = self.peek().clone();
            self.error(
                "ExpectedOverKeyword",
                RuleAnchor::Ci3ChoicesBounded,
                tok.line,
                tok.column,
                "Expected 'over bounded <expr>' in 'for each' loop.".to_string(),
            );
        }
        let bounded = self.consume_ident("bounded");
        let iter = self.parse_expr(true)?;
        let max_bound = if self.consume_ident("at") {
            let _ = self.consume_ident("most");
            let btok = self.peek().clone();
            match &btok.kind {
                TokenKind::Int(n) => {
                    let v = *n;
                    self.advance();
                    Some(v)
                }
                TokenKind::FoundationGlyph(_) => {
                    self.advance();
                    self.error(
                        "IllicitNullInfinityCoercion",
                        RuleAnchor::Rf1DistinctionPrecedes,
                        btok.line,
                        btok.column,
                        "Foundational Null/∞ cannot be used as a finite iteration bound or array extent.".to_string(),
                    );
                    None
                }
                TokenKind::Ident(s)
                    if matches!(
                        s.as_str(),
                        "Null" | "null" | "null_infinity" | "inf" | "infinity" | "Infinity"
                    ) =>
                {
                    self.advance();
                    self.error(
                        "IllicitNullInfinityCoercion",
                        RuleAnchor::Rf1DistinctionPrecedes,
                        btok.line,
                        btok.column,
                        format!(
                            "Foundational '{}' cannot be used as a finite iteration bound or array extent.",
                            s
                        ),
                    );
                    None
                }
                _ => None,
            }
        } else {
            None
        };
        self.expect_kind(&TokenKind::Colon, "':' after for each header");
        self.skip_to_newline();
        let body = self.parse_block();

        self.skip_newlines();
        let otherwise_hold = if self.is_ident("otherwise") && self.is_ident_at(1, "hold") {
            self.advance();
            self.advance();
            let _ = self.consume_ident("with");
            let (code, _) = self.expect_ident("HOLD code")?;
            let carrying = if self.consume_ident("carrying") {
                self.parse_expr(true)
            } else {
                None
            };
            self.skip_to_newline();
            Some((code, carrying))
        } else {
            None
        };

        Some(Stmt::ForEach {
            noun_type,
            var,
            bounded,
            iter,
            max_bound,
            body,
            otherwise_hold,
            line,
        })
    }

    fn parse_action_clause(&mut self) -> Option<ActionClause> {
        let (verb, line) = self.expect_ident("action verb")?;
        let allow_logic_ops = matches!(verb.as_str(), "verify" | "require" | "falsify");

        let mut direct_object = None;
        let mut prepositions = Vec::new();
        let mut adverbs = Vec::new();
        let mut otherwise_hold = None;
        let mut yields = Vec::new();

        // Parse optional direct object before first preposition/adverb/yielding/otherwise/newline.
        if !self.at_clause_stop() && !self.starts_action_modifier() {
            direct_object = self.parse_expr(allow_logic_ops);
        }

        // Parse prepositional role slots, adverbs, `otherwise hold`, and `yielding` across continuation lines.
        loop {
            while !matches!(
                self.peek().kind,
                TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
            ) {
                if self.is_ident("yielding") {
                    self.advance();
                    yields.extend(self.parse_binding_list());
                    break;
                }
                if self.is_ident("otherwise") && self.is_ident_at(1, "hold") {
                    self.advance(); // otherwise
                    self.advance(); // hold
                    let _ = self.consume_ident("with");
                    if let Some((code, _)) = self.expect_ident("HOLD code") {
                        let carrying = if self.consume_ident("carrying") {
                            self.parse_expr(false)
                        } else {
                            None
                        };
                        otherwise_hold = Some((code, carrying));
                    }
                    break;
                }
                if let TokenKind::Ident(word) = &self.peek().kind {
                    let word = word.clone();
                    if self.is_preposition_word(&word) {
                        self.advance();
                        // Allow optional `bounded` qualifier right after `over` (e.g., `over bounded H`).
                        if word == "over" {
                            let _ = self.consume_ident("bounded");
                        }
                        if let Some(arg) = self.parse_expr(false) {
                            prepositions.push((word, arg));
                        }
                        continue;
                    }
                    if self.is_adverb_word(&word) {
                        self.advance();
                        adverbs.push(word);
                        continue;
                    }
                    if word == "and" || word == "then" {
                        break;
                    }
                    // Unknown trailing modifier — keep as adverb so checker emits exact lexicon diagnostic.
                    self.advance();
                    adverbs.push(word);
                    continue;
                }
                break;
            }

            if matches!(self.peek().kind, TokenKind::Newline) {
                self.advance();
            }

            // Check whether the next line continues this same action clause (`yielding`, `otherwise hold`, or a preposition).
            if self.is_ident("yielding")
                || (self.is_ident("otherwise") && self.is_ident_at(1, "hold"))
                || (matches!(&self.peek().kind, TokenKind::Ident(w) if self.is_preposition_word(w))
                    && !(self.is_ident("for") && self.is_ident_at(1, "each")))
            {
                continue;
            }
            break;
        }

        Some(ActionClause {
            verb,
            direct_object,
            prepositions,
            adverbs,
            otherwise_hold,
            yields,
            line,
        })
    }

    fn at_clause_stop(&self) -> bool {
        matches!(
            self.peek().kind,
            TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
        ) || self.is_ident("yielding")
            || (self.is_ident("otherwise") && self.is_ident_at(1, "hold"))
    }

    fn starts_action_modifier(&self) -> bool {
        match &self.peek().kind {
            TokenKind::Ident(w) => self.is_preposition_word(w) || self.is_adverb_word(w),
            _ => false,
        }
    }

    fn parse_binding_list(&mut self) -> Vec<BindingDecl> {
        let mut out = Vec::new();
        loop {
            let line = self.peek().line;
            let mut words = Vec::new();
            while let TokenKind::Ident(w) = &self.peek().kind {
                if w == "and" || w == "then" || w == "otherwise" {
                    break;
                }
                words.push(w.clone());
                self.advance();
            }
            if words.len() >= 2 {
                let name = words.pop().unwrap();
                let noun_type = words.pop().unwrap();
                out.push(BindingDecl {
                    adjectives: words,
                    noun_type,
                    name,
                    line,
                });
            } else if words.len() == 1 {
                self.error(
                    "MalformedBinding",
                    RuleAnchor::Ci7AnchorsPrecise,
                    line,
                    1,
                    format!(
                        "Yield binding '{}' requires an explicit noun type: '<noun_type> <name>'.",
                        words[0]
                    ),
                );
            }
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
            } else {
                break;
            }
        }
        out
    }

    fn parse_expr(&mut self, allow_logic_and_in: bool) -> Option<Expr> {
        self.parse_or(allow_logic_and_in)
    }

    fn parse_or(&mut self, allow_logic_and_in: bool) -> Option<Expr> {
        let mut left = self.parse_and(allow_logic_and_in)?;
        while allow_logic_and_in && self.consume_ident("or") {
            let right = self.parse_and(allow_logic_and_in)?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Some(left)
    }

    fn parse_and(&mut self, allow_logic_and_in: bool) -> Option<Expr> {
        let mut left = self.parse_comparison(allow_logic_and_in)?;
        while allow_logic_and_in && self.consume_ident("and") {
            let right = self.parse_comparison(allow_logic_and_in)?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Some(left)
    }

    fn parse_comparison(&mut self, allow_logic_and_in: bool) -> Option<Expr> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match &self.peek().kind {
                TokenKind::EqEq => Some(BinaryOp::Eq),
                TokenKind::NotEq => Some(BinaryOp::NotEq),
                TokenKind::Lt => Some(BinaryOp::Lt),
                TokenKind::LtEq => Some(BinaryOp::LtEq),
                TokenKind::Gt => Some(BinaryOp::Gt),
                TokenKind::GtEq => Some(BinaryOp::GtEq),
                TokenKind::Ident(s) if allow_logic_and_in && s == "in" => Some(BinaryOp::In),
                _ => None,
            };
            if let Some(op) = op {
                self.advance();
                let right = self.parse_additive()?;
                left = Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Some(left)
    }

    fn parse_additive(&mut self) -> Option<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => Some(BinaryOp::Add),
                TokenKind::Minus => Some(BinaryOp::Sub),
                _ => None,
            };
            if let Some(op) = op {
                self.advance();
                let right = self.parse_multiplicative()?;
                left = Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Some(left)
    }

    fn parse_multiplicative(&mut self) -> Option<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => Some(BinaryOp::Mul),
                TokenKind::Slash => Some(BinaryOp::Div),
                _ => None,
            };
            if let Some(op) = op {
                self.advance();
                let right = self.parse_unary()?;
                left = Expr::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        if matches!(self.peek().kind, TokenKind::Minus) {
            self.advance();
            let operand = self.parse_unary()?;
            return Some(Expr::Unary {
                op: UnaryOp::Neg,
                operand: Box::new(operand),
            });
        }
        if self.consume_ident("not") {
            let operand = self.parse_unary()?;
            return Some(Expr::Unary {
                op: UnaryOp::Not,
                operand: Box::new(operand),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Option<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            if matches!(self.peek().kind, TokenKind::Dot) {
                self.advance();
                let (field, _) = self.expect_ident("field access")?;
                expr = Expr::Field {
                    base: Box::new(expr),
                    field,
                };
            } else {
                break;
            }
        }
        Some(expr)
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Some(Expr::Int(n))
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr::Str(s))
            }
            TokenKind::Hinge0H => {
                self.advance();
                Some(Expr::Hinge0H)
            }
            TokenKind::Dwell0D => {
                self.advance();
                Some(Expr::Dwell0D)
            }
            TokenKind::Vertex0000 => {
                self.advance();
                Some(Expr::Vertex0000)
            }
            TokenKind::Anchor00_8 => {
                self.advance();
                Some(Expr::Anchor00_8)
            }
            TokenKind::ScopeB0 => {
                self.advance();
                Some(Expr::ScopeB0)
            }
            TokenKind::FoundationGlyph(_) => {
                self.advance();
                Some(Expr::FoundationNull)
            }
            TokenKind::Ident(s) => {
                self.advance();
                if s == "null" {
                    return Some(Expr::Null);
                }
                if s == "Null" || s == "null_infinity" {
                    return Some(Expr::FoundationNull);
                }
                if matches!(s.as_str(), "inf" | "infinity" | "Infinity" | "INF") {
                    self.error(
                        "IllicitNullInfinityCoercion",
                        RuleAnchor::Rf1DistinctionPrecedes,
                        tok.line,
                        tok.column,
                        format!(
                            "Machine/numeric infinity '{}' is forbidden; bind 'foundation Null ≡ ∞' at the ontological boundary without numeric coercion.",
                            s
                        ),
                    );
                    return Some(Expr::FoundationNull);
                }
                if s == "true" {
                    return Some(Expr::Bool(true));
                }
                if s == "false" {
                    return Some(Expr::Bool(false));
                }
                if matches!(self.peek().kind, TokenKind::LParen) {
                    self.advance();
                    let mut args = Vec::new();
                    if !matches!(self.peek().kind, TokenKind::RParen) {
                        loop {
                            if let Some(a) = self.parse_expr(true) {
                                args.push(a);
                            } else {
                                break;
                            }
                            if matches!(self.peek().kind, TokenKind::Comma) {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect_kind(&TokenKind::RParen, "')' after call arguments");
                    return Some(Expr::Call { callee: s, args });
                }
                Some(Expr::Ident(s))
            }
            TokenKind::LParen => {
                self.advance();
                if matches!(self.peek().kind, TokenKind::RParen) {
                    self.advance();
                    return Some(Expr::Tuple(Vec::new()));
                }
                let first = self.parse_expr(true)?;
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    let mut items = vec![first];
                    loop {
                        if matches!(self.peek().kind, TokenKind::RParen | TokenKind::RBracket) {
                            break;
                        }
                        if let Some(e) = self.parse_expr(true) {
                            items.push(e);
                        } else {
                            break;
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    // Half-open window literal `(u, v]`!
                    if items.len() == 2 && matches!(self.peek().kind, TokenKind::RBracket) {
                        self.advance();
                        let end = items.pop().unwrap();
                        let start = items.pop().unwrap();
                        return Some(Expr::Window {
                            start: Box::new(start),
                            end: Box::new(end),
                        });
                    }
                    self.expect_kind(&TokenKind::RParen, "')' closing tuple");
                    return Some(Expr::Tuple(items));
                }
                self.expect_kind(&TokenKind::RParen, "')' closing expression");
                Some(first)
            }
            TokenKind::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek().kind, TokenKind::RBracket) {
                    loop {
                        if let Some(e) = self.parse_expr(true) {
                            items.push(e);
                        } else {
                            break;
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                self.expect_kind(&TokenKind::RBracket, "']' closing list");
                Some(Expr::List(items))
            }
            TokenKind::LBrace => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek().kind, TokenKind::RBrace) {
                    loop {
                        if let Some(e) = self.parse_expr(true) {
                            items.push(e);
                        } else {
                            break;
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                self.expect_kind(&TokenKind::RBrace, "'}' closing set");
                Some(Expr::Set(items))
            }
            _ => {
                self.error(
                    "ExpectedExpression",
                    RuleAnchor::Ci7AnchorsPrecise,
                    tok.line,
                    tok.column,
                    format!("Expected expression, found {:?}.", tok.kind),
                );
                None
            }
        }
    }
}

pub fn collect_stmt_idents(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for st in stmts {
        match st {
            Stmt::Quarantine { body, .. } => collect_stmt_idents(body, out),
            Stmt::When {
                branches,
                otherwise,
                ..
            } => {
                for (cond, body, _) in branches {
                    cond.collect_root_idents(out);
                    collect_stmt_idents(body, out);
                }
                if let Some(ob) = otherwise {
                    collect_stmt_idents(ob, out);
                }
            }
            Stmt::ForEach {
                iter,
                body,
                otherwise_hold,
                ..
            } => {
                iter.collect_root_idents(out);
                collect_stmt_idents(body, out);
                if let Some((_, Some(c))) = otherwise_hold {
                    c.collect_root_idents(out);
                }
            }
            Stmt::WhileLoop { cond, body, .. } => {
                cond.collect_root_idents(out);
                collect_stmt_idents(body, out);
            }
            Stmt::Hold { carrying, .. } => {
                if let Some(c) = carrying {
                    c.collect_root_idents(out);
                }
            }
            Stmt::ActionChain { clauses, .. } => {
                for (_, cl) in clauses {
                    if let Some(d) = &cl.direct_object {
                        d.collect_root_idents(out);
                    }
                    for (_, arg) in &cl.prepositions {
                        arg.collect_root_idents(out);
                    }
                    if let Some((_, Some(c))) = &cl.otherwise_hold {
                        c.collect_root_idents(out);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use cicode_core::lexicon::LexiconRegistry;

    use super::parse_source;

    #[test]
    fn terminates_cleanly_on_top_level_and_nested_malformed_indentation() {
        let reg = LexiconRegistry::with_builtins().unwrap();

        // 1. Top-level leading indentation (`TokenKind::Indent` followed by `TokenKind::Dedent`)
        let (_, diags_top) = parse_source("top_indent.ci", "  unexpected_indented_line\n", &reg);
        assert!(
            diags_top.iter().any(|d| d.code == "UnexpectedTopLevelItem"),
            "diags={:?}",
            diags_top
        );
        assert!(
            diags_top.len() <= 4,
            "must not spin emitting unbounded diagnostics: {:?}",
            diags_top
        );

        // 2. Unrecognized nested indented blocks inside `scope`, `declaration`, `define noun`, `falsify when`, and `step`
        let nested_scope = concat!(
            "scope probe_ok:\n",
            "  target: \"x86_64-linux\"\n",
            "  entrypoint main() -> Int:\n",
            "    emit 42\n",
        );
        let (prog, diags_scope) = parse_source("nested_scope.ci", nested_scope, &reg);
        assert_eq!(prog.scopes.len(), 1);
        assert_eq!(prog.scopes[0].name, "probe_ok");
        assert!(
            diags_scope.iter().any(|d| d.code == "UnexpectedScopeItem"),
            "diags={:?}",
            diags_scope
        );
        assert!(
            !diags_scope
                .iter()
                .any(|d| d.code == "UnexpectedTopLevelItem"),
            "nested Dedent inside scope must not leak to parse_program: {:?}",
            diags_scope
        );

        // 3. Hostile corpus covering declaration, define noun, step non-ident statements, and inconsistent multi-level dedents
        for (tag, bad_src) in [
            (
                "decl_nested",
                "declaration bad.decl version 1:\n    bogus_header:\n        nested_item 1\n            deeply_nested 2\n",
            ),
            (
                "noun_nested",
                "define noun BadNoun:\n    123: bad\n        nested_field: int\n",
            ),
            (
                "step_non_ident_and_nested",
                "scope s frozen:\n    step a:\n        123\n        : bogus\n        when :\n            compute x from 1\n        for each 99:\n            compute y from 2\n",
            ),
            (
                "falsify_nested",
                "scope s frozen:\n    falsify when:\n        :\n            nested_junk\n",
            ),
            (
                "malformed_headers_with_blocks",
                "scope 123:\n    step 456:\n        emit 1\ndeclaration 789:\n    owner \"a\"\ndefine 000:\n    x: int\n",
            ),
            (
                "inconsistent_dedent_cascade",
                "    level4\n        level8\n      level6\n  level2\n",
            ),
        ] {
            let (_, diags) = parse_source(tag, bad_src, &reg);
            assert!(!diags.is_empty(), "{} must report diagnostics", tag);
            assert!(
                diags.len() < 32,
                "{} emitted too many diagnostics: {:?}",
                tag,
                diags
            );
        }
    }
}
