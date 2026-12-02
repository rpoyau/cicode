# Canonical `CI-DAG v1` IR, Manifest, & Slicing Contract (`spec/CI_DAG_V1.md`)

## 1. `cicode.dag.v1` Canonical JSON Schema
All JSON emitted by `cicode` is strictly **float-free**, **key-sorted**, and **deterministic** across platforms and runs.

Top-level object fields:
- `schema`: `"cicode.dag.v1"`
- `source_file`: relative or declared path string
- `source_sha256`: SHA-256 hex digest of source bytes
- `scope`: scope identifier
- `frozen`: boolean (`true` if `scope <name> frozen:`)
- `lexicon_pins`: sorted map `{ lexicon_name -> sha256_hex }`
- `rubric`: `{ "bits": "11111111", "value": 255, "converged": true }`
- `premises`: ordered list of `{ "name", "noun_type", "adjectives", "domain_expr", "default_expr", "line" }`
- `nodes`: topologically sorted list of DAG nodes:
  - `id`: canonical step name
  - `rank`: integer topological depth (`0..`)
  - `mode`: `"normal" | "passive" | "quarantined"`
  - `effects`: sorted list of effect classes present in the step
  - `actions`: ordered list of structured POS actions (`verb`, `effect`, `direct_object`, `prepositions`, `adverbs`, `hold_code`, `yields`, `in_quarantine`)
  - `depends_on_data`: sorted list of upstream step IDs feeding bound nouns
  - `depends_on_order`: sorted list of explicit `after` step IDs
  - `outputs`: list of `{ "name", "noun_type", "adjectives", "tainted" }`
  - `hold_codes`: sorted list of typed `HOLD_*` codes reachable from this node
  - `line`: 1-based source line
- `quarantine_zones`: list of `{ "zone", "step", "verbs", "outputs", "gated_by" }`
- `emits`: list of canonical output expression strings
- `falsifiers`: list of canonical falsification condition strings
- `graph_sha256`: SHA-256 hex digest of the canonical payload excluding `source_file` and `source_sha256` (whitespace/comment invariant).

## 2. `cicode.manifest.v1` (`cicode digest`)
Indexes an entire directory of `.ci` scopes and `.lex` lexicons:
- `files`: `{ "path", "kind", "frozen", "sha256", "line_count", "lexicons", "scopes", "steps", "nouns" }`
- `edges`: `{ "origin", "target", "kind": "LexiconUse | ScopeImport | DataFlow | OrderAfter" }`
- `cycles`: any cross-file or intra-scope cycle paths
- `firewall_violations`: diagnostics failing strict checks
- `--baseline <manifest.json>`: hard-rejects any SHA-256 change to files marked `frozen: true` (including pinned lexicons and frozen scopes).

## 3. `cicode.context_bundle.v1` (`cicode slice`)
Given a manifest and either `--diff <unified.diff>`, `--files <path...>`, or `--steps <step...>`, traverses `hops` edges upstream (premises/lexicons/producers) and downstream (gates/consumers/falsifiers) to emit the minimal verified subgraph excerpt required by a CI agent or reviewer.
