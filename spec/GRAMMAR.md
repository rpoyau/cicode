# `cicode` Grammar & Parts-of-Speech Specification (`spec/GRAMMAR.md`)

## 1. Lexical Discipline
- **Indentation:** 4-space significant indentation (`INDENT` / `DEDENT` tokens). Leading tabs are compile errors (`TabIndentationForbidden`).
- **Comments:** `# ...` to end of line.
- **Exact Numerics Only:** Signed integers (`0`, `-1`, `256`) and exact rationals (`1/3`, `61/52`). IEEE-754 floating-point literals (`1.5`, `.5`, `1e-3`) are rejected during lexing (`FloatLiteralForbidden`).
- **Structural & Ontological Literals:** `null`, `0_H` (structural hinge zero), `0_D` (dwell zero), `true`, `false`, quoted strings `"..."`.
- **Window & Collection Literals:** Half-open windows `(u, v]`, sets `{e1, e2}`, lists `[e1, e2]`, tuples `(e1, e2)`.

## 2. Parts of Speech (POS) to Formal Semantics
Every non-literal token in strict mode must resolve in `lexicon/core.lex` or an explicitly imported domain pack (`use lexicon <pack>`):
1. **Nouns (`noun`)** — nominal entity/artifact/scope/witness types. Pronouns (`it`, `this`, `that`, `they`, `something`, ...) are forbidden (`DanglingPronounForbidden`).
2. **Adjectives (`adjective`)** — type refinements, effect qualifiers (`passive`), and provenance states (`proposed`, `quarantined`, `fenced`, `verified`, `admitted`, `retained`, `removed`, `counterfactual`). Unformalized subjective adjectives (`good`, `clean`, `smart`, `best`, `optimal`, ...) are forbidden (`WishyWashyTermForbidden`).
3. **Verbs (`verb`)** — DAG operation constructors tagged with one of five effect classes (`pure`, `passive`, `transition`, `quarantined`, `gate`) and declared required/optional prepositional slots. Catch-all vague verbs (`handle`, `fix`, `improve`, `try`, `ensure`, ...) are forbidden.
4. **Adverbs (`adverb`)** — formal execution/scheduling/safety modifiers (`passively`, `deterministically`, `atomically`, `exhaustively`, `strictly`, `structurally`, `fail-closed`, `offline`, `in-parallel`, `sequentially`, `without-back-reaction`) checked for compatibility with the verb's effect class.
5. **Prepositions (`preposition`)** — named role slot binders (`from`, `to`, `into`, `on`, `in`, `within`, `at`, `over`, `under`, `with`, `without`, `against`, `via`, `by`, `after`, `before`, `carrying`, `as`).

## 3. Core EBNF
```ebnf
program        := { use_decl | noun_def | scope_decl } EOF ;
use_decl       := "use" ("lexicon" IDENT | "scope" PATH) NEWLINE ;
noun_def       := "define" "noun" IDENT ( "=" expr NEWLINE
                                        | ":" NEWLINE INDENT { field_decl } DEDENT ) ;
field_decl     := IDENT ":" type_ref NEWLINE ;

scope_decl     := "scope" IDENT [ "frozen" ] ":" NEWLINE INDENT
                    { given_decl }
                    { step_decl }
                    [ emit_decl ]
                    [ falsify_decl ]
                  DEDENT ;

given_decl     := "given" { ADJ } NOUN_TYPE IDENT [ "in" expr ] [ "=" expr ] NEWLINE ;

step_decl      := "step" IDENT [ "passively" | "quarantined" ]
                  [ "after" IDENT { "," IDENT } ] ":" NEWLINE
                  INDENT { stmt } DEDENT ;

stmt           := quarantine_blk
                | when_stmt
                | for_each_stmt
                | hold_stmt
                | action_chain ;

quarantine_blk := "quarantine" IDENT ":" NEWLINE INDENT { stmt } DEDENT ;

when_stmt      := "when" expr ":" NEWLINE INDENT { stmt } DEDENT
                  { "when" expr ":" NEWLINE INDENT { stmt } DEDENT }
                  "otherwise" ":" NEWLINE INDENT { stmt } DEDENT ;

for_each_stmt  := "for" "each" [ NOUN_TYPE ] IDENT "over" "bounded" expr
                  [ "at" "most" INT ] ":" NEWLINE
                  INDENT { stmt } DEDENT
                  [ "otherwise" "hold" "with" HOLD_CODE [ "carrying" expr ] NEWLINE ] ;

hold_stmt      := "hold" "with" HOLD_CODE [ "carrying" expr ] NEWLINE ;

action_chain   := action_clause { ("and" | "then") action_clause } ;
action_clause  := VERB [ direct_obj ] { PREP expr | ADVERB }
                  [ "otherwise" "hold" "with" HOLD_CODE [ "carrying" expr ] ]
                  [ "yielding" binding_list ] NEWLINE ;

binding_list   := binding { "," binding } ;
binding        := { ADJ } NOUN_TYPE IDENT ;

emit_decl      := "emit" expr { "," expr } NEWLINE ;
falsify_decl   := "falsify" "when" ":" NEWLINE INDENT { expr NEWLINE } DEDENT ;
```
