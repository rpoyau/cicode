# Compile-Time Firewalls, 8-Bit CI Convergence Rubric, & Stratified Inquiry Gate

`cicode` generalizes `rpoyau/aod-lint`'s Axiomatic Fundamentalism compiler rules into six fail-closed compile-time firewalls, an objective 8-bit convergence bitmask (`CiRubric`), and a typed Stratified Inquiry Gate.

## 1. The Six Compile-Time Firewalls
1. **Zero-Ambiguity & Anti-Weasel Lexicon Firewall (`CI2`):**
   - Dangling pronouns (`it`, `this`, `that`, `they`, `something`, `stuff`, `thing`) fail with `DanglingPronounForbidden`.
   - Subjective/wishy-washy terms (`good`, `clean`, `carefully`, `cleanly`, `handle`, `fix`, `try`, `ensure`, ...) fail in strict mode with `WishyWashyTermForbidden` and hoist in diagnostic decompiler mode with concrete canonical rewrites.
   - Undeclared verbs/nouns/adjectives/adverbs fail with `UnknownLexiconTerm`.
2. **Strict Acyclic Causal DAG Firewall (`CI1`, `CI8`):**
   - All `given` premises must precede all `step` blocks (`MidstreamPremiseForbidden`).
   - Duplicate step/binding names, forward references to downstream bindings, unresolved identifiers, and cyclic `after` / data dependencies fail closed (`CycleDetected`, `UnboundIdentifier`, `ForwardReferenceForbidden`).
   - Independent DAG nodes are ordered canonically by `(topological_rank, step_id)` so execution schedules never drift.
3. **Five-Class Effect & Passive Zero-Back-Reaction Firewall (`CI4`, `CI5`):**
   - `Pure`: deterministic value computation.
   - `Passive`: read-only inspection/observation (`read`, `inspect`, `observe`, `measure`, `query`, `count`, `audit`, `recall`).
   - `Transition`: scoped state/artifact update (`step`, `walk`, `evolve`, `commit`, `write`, `patch`, `remove`, `execute`, ...).
   - `QuarantinedExternal`: non-deterministic CI/external calls (`propose`, `infer`, `forecast`, `ask`, `touch`, `sample`).
   - `Gate`: fail-closed certification (`verify`, `admit`, `warrant`, `falsify`, `require`, `hold`, `reject`).
   - **Enforced Laws:**
     - Inside a `step ... passively:` block, ONLY `Pure`, `Passive`, or `Gate` verbs may appear; `Transition` or `QuarantinedExternal` triggers `PassiveBackReactionForbidden` (`CI5`).
     - Any `QuarantinedExternal` verb MUST sit inside an explicit `quarantine <zone>:` block inside a `step ... quarantined:` step (`UnquarantinedExternalCall`, `CI4`).
     - Any binding yielded inside `quarantine` (or tagged `proposed` / `quarantined`) is tainted until passed through a `Gate` verb (`verify`, `admit`, `warrant`, `fence_check`); feeding it directly into a `Transition` or `emit` triggers `UnadmittedQuarantineLeak` (`CI4`).
     - Adverbs must be effect-compatible with their verb (e.g., `passively` on `write` triggers `IncompatibleAdverbEffect`, `CI5`).
4. **Exhaustive Branching & Bounded Iteration Firewall (`CI3`):**
   - Every `when` chain must end in an `otherwise:` block (`NonExhaustiveBranch`).
   - Every `for each` must carry `over bounded <expr>` (and `while`/`loop`/`until` are rejected as `UnboundedIteration`).
5. **Structural Removal vs. Zero & Provenance Firewall (`CI7`, `CI8`):**
   - `null`, `Removed` (produced by `remove ... structurally without inserting_zero`), `0_D`, and `0_H` are strictly distinct runtime and static representations.
   - Missing required prepositional role slots or undeclared prepositions fail with `MissingRequiredRoleSlot` / `UndeclaredRoleSlot` (`CI7`).
6. **Exact Core Numerics Firewall (`CI3`):**
   - IEEE-754 float literals (`1.5`, `.5`, `1e3`) fail during lexing (`FloatLiteralForbidden`). Exact integers and rationals (`p/q`) are used throughout core calculations.

## 2. The 8-Bit CI Convergence Rubric (`CiRubric(u8)`)
Directly inheriting `aod-lint`'s `Section8Rubric(u8)`, convergence (`Omega`) requires `0b1111_1111` (`0xFF`):
- Bit 0 (`C1_PREMISES_FIXED`): Scope, lexicons, and `given` premises stated upfront; no midstream smuggling.
- Bit 1 (`C2_LEXICON_CLEAN`): Zero dangling pronouns, zero wishy-washy terms, all POS entries resolved.
- Bit 2 (`C3_CHOICES_BOUNDED`): Exhaustive branches, bounded loops, zero core floats.
- Bit 3 (`C4_QUARANTINE_GATED`): All external/CI proposals quarantined and verified before downstream transition/emit.
- Bit 4 (`C5_PASSIVE_ISOLATED`): Zero observer back-reaction; compatible adverbs; `passive` scopes strictly read-only.
- Bit 5 (`C6_FALSIFICATION_TIED`): At least one concrete verification/falsification hook (`verify` / `require` / `falsify when`) and typed `HOLD_*` exit bound to the scope.
- Bit 6 (`C7_ANCHORS_PRECISE`): Unique step/noun anchors and valid prepositional role slots.
- Bit 7 (`C8_DAG_CLOSED`): Acyclic causal DAG, zero unbound variables, frozen-core hashes intact.

## 3. Two-Pass Prompt Decompiler & Stratified Inquiry Gate
When running `cicode decompile` or `cicode inquire` on free-form English prose:
- **Pass 1 (Hoisting):** Scans raw prose for weasel adjectives/adverbs/verbs, dangling pronouns, unanchored references, implicit write scopes, unquarantined LLM/external actions, unbounded retries (`keep trying`, `until it works`), float literals, and missing falsifiers — emitting a **Bill of Materials** + **CI Liability Receipt**.
- **Pass 2 (Stratified Inquiry):** Emits structured Inquiry Tickets pinned strictly to one of six rungs (never open-ended vibes):
  1. `NOUN_DISTINCTION` — unresolved entity or pronoun referent.
  2. `PREPOSITION_RELATION` — missing source, target, oracle, or causal edge.
  3. `ADJECTIVE_QUALIFIER` — subjective adjective requiring an exact predicate/qualifier.
  4. `VERB_EFFECT` — vague or conflated verb requiring separation of `propose` / `verify` / `commit`.
  5. `BOUND_GATE` — unbounded iteration or missing `verify` / `HOLD_*` gate.
  6. `SCOPE_FENCE` — missing pinned repository, domain, or write-fence boundary.
