# Declarative Lexicon Format (`spec/LEXICON_FORMAT.md`)

Every `.lex` file is a flat, line-oriented, deterministic UTF-8 text specification whose SHA-256 digest is pinned directly in `cicode.dag.v1`.

## Header
```text
lexicon <name> version <positive_int>
```

## Entry Kinds
- `noun <ident>` — registers a valid nominal entity/type identifier.
- `adjective <ident> (effect=<eff> | qualifier=<q> | state=<s>)` — registers a typed qualifier or provenance state.
- `verb <ident> effect=<pure|passive|transition|quarantined|gate> req=<csv_or_empty> opt=<csv_or_empty>` — registers an effect-typed verb and its required/optional prepositional role slots.
- `adverb <ident> compat=<csv_effects>` — registers a formal modifier and the verb effect classes it may modify.
- `preposition <ident> role=<role_name>` — registers a role-slot binder.
- `pronoun <ident> hint=<text>` — registers a banned dangling pronoun and its constructive diagnostic hint.
- `weasel_adj <ident> hint=<text>` — registers a banned subjective adjective.
- `weasel_adv <ident> hint=<text>` — registers a banned vague adverb.
- `weasel_verb <ident> hint=<text>` — registers a banned catch-all verb.

Blank lines and `#` comment lines are ignored. Duplicate declarations of conflicting entries within a lexicon fail closed on load.
