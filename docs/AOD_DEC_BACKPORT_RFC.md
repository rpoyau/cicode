# RFC: Minimal Orthogonal `cicode` POS & Qualifier Backports for `aod-dec`

**Status:** Draft (maintained independently in `rpoyau/cicode` while `rpoyau/aod-dec` consolidates its `dev` branch).

## Principle
`cicode` owns full controlled-English phrasing, two-pass prompt decompilation, wishy-washy term banning, and stratified inquiry tickets. Only the **minimal orthogonal semantic primitives** that genuinely sharpen `aod-dec`'s syntax and firewalls should be proposed downstream into `aod-dec`:

1. **Typed Adjective Effect Modifiers on Declarations:**
   - Unify `passive` directly with `aod-dec`'s `Effect::ReadOnlyObserver` / `ReadOnly<T>` firewall (`dec observe_boundary passive (...) -> ...:`), replacing ad-hoc observer-only special forms with one composable effect modifier.
   - Unify `quarantined` directly with `quarantine Q_ext` (`Effect::QExt`).
2. **First-Class Verb Effect Classes (`pure | passive | transition | gate`):**
   - Allow optional explicit effect declarations on `dec` blocks so static callers and `aodc audit-dec` can verify zero-back-reaction and quarantine isolation across module boundaries without heuristics.
3. **Generalized Prepositional Named Role Clauses:**
   - `aod-dec` already uses proto-prepositional syntax in `prepare X in Y`, `inject ... at ... dir ... orient ... shells ...`, and `simulate P over 12 ticks with CoreTracer`.
   - Generalizing named prepositional argument clauses (`from`, `to`, `at`, `in`, `within`, `over`, `under`, `with`, `without`) removes positional-argument ambiguity on high-arity AOD physics/apparatus calls (`compare_polyrhythm`, `make_carrier`, `tunnel_clip`) and makes `cicode --target aod-dec` lowering near 1-to-1.
4. **First-Class Structural Removal vs. Zero:**
   - Distinguish `Removed` (counterfactual excision $S_k^{+,-e}$ in Main §6) from `null`, `0_D`, and `0_H` at the type/stdlib level so Operative Self interventions cannot accidentally insert numeric zero.

## Non-Goals for `aod-dec`
- Do **not** import natural-English prompt decompilation, pronoun banning, or general LLM/UOW orchestration packs into `aod-dec`. Those live cleanly in `rpoyau/cicode`.
