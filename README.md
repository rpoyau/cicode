# `rpoyau/cicode` — Controlled-English Deterministic Instruction Language & `CI-DAG` Compiler

> **Replacing wishy-washy prompt engineering with statically verified, content-addressed instruction DAGs for Computational Intelligence (CI).**

`cicode` takes `rpoyau/aod-lint` to the next level: generalizing Axiomatic Fundamentalism's two-pass hoisting decompiler, 8-bit convergence rubric (`0xFF`), frozen-core SHA-256 guards, blast-radius `digest`/`slice` bundler, and stratified inquiry gate from scientific manuscripts into a **full controlled-English intermediate programming language and deterministic DAG compiler** for any Computational Intelligence runtime.

## Architecture (100% `std`-only 6-Crate Rust Workspace)

- **Zero external `crates.io` dependencies** (`cargo test --workspace --offline`).
- **`#![forbid(unsafe_code)]`** enforced across all 6 crates.
- **Zero IEEE-754 floating-point types or literals** anywhere in core (`Rational` exact `p / q` arithmetic and strict float-free canonical JSON).
- **Parts of Speech as Formal Compiler Primitives:**
  - **Nouns** → nominal entities, artifacts, scopes, witnesses, states (zero dangling pronouns: `it`/`this`/`that`/`they` rejected).
  - **Adjectives** → type refinements, effect qualifiers (`passive`), and provenance states (`proposed`, `quarantined`, `fenced`, `verified`, `admitted`, `retained`, `removed`, `counterfactual`).
  - **Verbs** → 5-class effect-typed DAG operations (`pure`, `passive`, `transition`, `quarantined`, `gate`) with declared required/optional prepositional role slots.
  - **Adverbs** → formal execution/safety modifiers checked for verb-effect compatibility (`passively`, `deterministically`, `atomically`, `strictly`, `structurally`, `fail-closed`, `offline`, `without-back-reaction`).
  - **Prepositions** → named role slot binders (`from`, `to`, `into`, `on`, `in`, `within`, `at`, `over`, `under`, `with`, `without`, `against`, `via`, `by`, `after`, `before`, `carrying`, `as`).
- **Six Compile-Time Firewalls + 8-Bit CI Convergence Rubric (`0b11111111`):**
  1. Zero-Ambiguity & Anti-Weasel Lexicon Firewall (`CI2`)
  2. Strict Acyclic Causal DAG & Upfront Premises Firewall (`CI1` / `AF4` / `CI8` / `RF1–RF3`)
  3. Five-Class Effect, Passive Zero-Back-Reaction, & Quarantine→Verify→Admit Firewall (`CI4`, `CI5`)
  4. Exhaustive Branching & Finite Bounded Iteration Firewall (`CI3`)
  5. Exact Prepositional Role Slots & Structural Removal vs. Zero (`CI7`)
  6. Mandatory Verification/Falsification Hooks & Typed `HOLD_*` Gates (`CI6` / `AF7`)

### Workspace Crates (`cicode-core` → `cicode-front` → `cicode-graph` → `cicode-engine` → `cicode-backends` → `cicode-cli`)

- [`crates/cicode-core`](crates/cicode-core): exact `Rational`, pure-`std` FIPS 180-4 `Sha256`, float-free canonical `JsonValue`, `RuleAnchor`/`Diagnostic`/`InquiryTicket`/`LiabilityRecord`, 8-bit `CiRubric`, declarative `.lex` parser/registry with SHA-256 pinning, and `cicode.dag.v1` IR.
- [`crates/cicode-front`](crates/cicode-front): indentation-structured controlled-English lexer/parser, canonical idempotent formatter (`fmt`), 6-firewall semantic checker + topological DAG builder (`check`), and Two-Pass Prompt Decompiler + Stratified Inquiry Gate (`decompile`, `inquire`).
- [`crates/cicode-graph`](crates/cicode-graph): multi-file `digest` manifest (`cicode.manifest.v1`), frozen-baseline SHA-256 guard, blast-radius `slice` bundler (`cicode.context_bundle.v1`), and Mermaid/DOT renderers.
- [`crates/cicode-engine`](crates/cicode-engine): deterministic offline `CI-DAG` executor (`run`) with fail-closed quarantine receipt replay, runtime passive zero-back-reaction digest checks, and provenance-bound controlled-English trace explainer (`explain`).
- [`crates/cicode-backends`](crates/cicode-backends): pluggable deterministic lowering over `cicode.dag.v1` (`--target prompt`, `--target uow`, `--target aod-dec`, `--target mermaid`, `--target dot`, `--target dag`).
- [`crates/cicode-cli`](crates/cicode-cli): single static `cicode` CLI binary.

## CLI Usage

```bash
# Strict 6-firewall & 8-bit convergence check (0xFF required)
cargo run --bin cicode -- check --strict examples/01_repo_patch_workflow.ci
cargo run --bin cicode -- check --strict --json examples/02_q4_hinge_walk_audit.ci

# Two-Pass Prompt Decompiler, Stratified Inquiry Gate, & M5 NL-to-cicode Compactor
cargo run --bin cicode -- decompile tests/decompile/wishy_washy_prompt.txt
cargo run --bin cicode -- inquire --json tests/decompile/wishy_washy_prompt.txt
cargo run --bin cicode -- compact examples/app_schedule_timeline/messy_request.txt --answers examples/app_schedule_timeline/compact_answers.json -o /tmp/compacted.ci

# Schedule Timeline + Spatial Map Application (valid recurring vs travel conflict vs past tamper)
cargo run --bin cicode -- explain examples/app_schedule_timeline/timeline_app.ci \
  --inputs examples/app_schedule_timeline/inputs.json \
  --receipts examples/app_schedule_timeline/receipt_valid_recurring.json
cargo run --bin cicode -- explain examples/app_schedule_timeline/timeline_app.ci \
  --inputs examples/app_schedule_timeline/inputs.json \
  --receipts examples/app_schedule_timeline/receipt_travel_conflict.json
cargo run --bin cicode -- explain examples/app_schedule_timeline/timeline_app.ci \
  --inputs examples/app_schedule_timeline/inputs.json \
  --receipts examples/app_schedule_timeline/receipt_past_tamper.json

# Canonical formatter, CI-DAG v1 IR emission, and graph visualization
cargo run --bin cicode -- fmt examples/01_repo_patch_workflow.ci
cargo run --bin cicode -- dag examples/03_channel_operativity.ci
cargo run --bin cicode -- graph --format mermaid examples/04_active_inquiry_round.ci

# Multi-file digest manifest, frozen baseline SHA-256 guard, & blast-radius slice
cargo run --bin cicode -- digest --strict examples -o /tmp/cicode-manifest.json
cargo run --bin cicode -- slice --manifest /tmp/cicode-manifest.json --files 02_q4_hinge_walk_audit.ci --hops 2 --json

# Offline deterministic execution, receipt replay, & provenance-bound English readout
cargo run --bin cicode -- run --mock-receipts examples/01_repo_patch_workflow.ci
cargo run --bin cicode -- explain --mock-receipts examples/02_q4_hinge_walk_audit.ci

# Compile converged CI-DAG to concrete target implementations (incl. schema-exact rpoyau/uow & Pure-Wave aod-dec)
cargo run --bin cicode -- compile --target prompt examples/app_schedule_timeline/timeline_app.ci
cargo run --bin cicode -- compile --target uow examples/app_schedule_timeline/timeline_app.ci
cargo run --bin cicode -- compile --target aod-dec examples/02_q4_hinge_walk_audit.ci

# Emit a living pure-num .dec entry for the two-square Manual I example.
cargo run --bin cicode -- compile --target dec-native-manual crates/cicode-cli/tests/native_manual/manual_one.ci -o /tmp/manual_one.dec

# Run directory test suites (positive 0xFF + sibling .expect_error negative controls)
cargo run --bin cicode -- test examples
cargo run --bin cicode -- test tests/negative_controls
```

`dec-native-manual` accepts the two frozen reader scopes in `crates/cicode-cli/tests/native_manual/`. It validates the setup guard, ordered passive observations and terminal reports, then emits calls to the corresponding volume-owned view. Stage that module and its pinned dependencies beside the generated entry before compiling with D.E.C. The two-scope profile currently supports four observables.

## Specifications & Backport RFC

- [`spec/GRAMMAR.md`](spec/GRAMMAR.md) — Formal EBNF and POS-to-semantics contract.
- [`spec/FIREWALLS_AND_RUBRIC.md`](spec/FIREWALLS_AND_RUBRIC.md) — All 6 compile-time firewalls, 8-bit `CiRubric`, and Stratified Inquiry Gate.
- [`spec/CI_DAG_V1.md`](spec/CI_DAG_V1.md) — Canonical `cicode.dag.v1`, `cicode.manifest.v1`, and `cicode.context_bundle.v1` contracts.
- [`spec/LEXICON_FORMAT.md`](spec/LEXICON_FORMAT.md) — Declarative `.lex` format for `core`, `banned_vague`, and domain packs (`ci_agent`, `ci_causal`, `aod`).
- [`docs/AOD_DEC_BACKPORT_RFC.md`](docs/AOD_DEC_BACKPORT_RFC.md) — Minimal orthogonal POS & qualifier concepts recommended for downstream `aod-dec` adoption.
