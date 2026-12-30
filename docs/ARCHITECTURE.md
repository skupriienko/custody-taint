# custody-taint Architecture

`custody-taint` (v0.1.0, Apache-2.0) proves evidentiary provenance across chain-of-custody graphs, media Edit-DAGs, and independent corroboration networks.
The engine combines zero-dependency Python 3.10+ modules with a Pure Safe Rust (`#![forbid(unsafe_code)]`) stdio worker.
Passing `--no-rust` runs the pure-Python kernel and produces identical canonical JSON and SHA-256 receipts.

## Acyclic Module Topology

The package enforces strict one-way dependencies with zero circular imports and cyclomatic complexity `<= 10` per function.

```text
+-------------------------------------------------------------------------+
|                    CLI (cli.py)   &   MCP (mcp_server.py)               |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|                   Unified Pipeline (pipeline.py)                        |
|             Monochrome B/W Certificate Renderer (report.py)             |
+-------------------------------------------------------------------------+
          |                         |                         |
          v                         v                         v
+-------------------+     +-------------------+     +---------------------+
|  GREEN: taint_dag |     | BLUE-1: manifest  |     | BLUE-2: crossword   |
|  (taint_dag.py)   |     | (verify_manifest) |     | (crossword_corrob.py|
+-------------------+     +-------------------+     +---------------------+
          \                         |                         /
           +------------------------+------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|             Shared Core (contracts.py, _graph.py, rust_bridge.py)       |
|       4 MiB Cap | BiDi/NUL Filter | Pure Safe Rust Worker (rust/)       |
+-------------------------------------------------------------------------+
```

## Formal Mathematical Invariants

### 1. GREEN Plane (`custody_taint.taint_dag`)

Models evidence collection and custody transfers as a directed acyclic graph `G = (V, E)` terminating at `e*`.

- **Berkeley-Protocol Digest Continuity**: Every handoff verifies lowercase 64-hex SHA-256 continuity via constant-time byte comparison:
  `SHA256("BERKELEY_CUSTODY_V1:" + src + "->" + dst + ":" + src_payload_sha256 + ":" + custodian)`.
- **Admissibility Invariant**:
  `CustodySHA256Valid(e*) AND (Reach(R_lawful, e*, G \ V_contaminated) OR (not Gafgen(Anc(e*)) AND ValidException(e*)))`.
- **Fundamental-Rights Bar**: Any ancestor flagged `FUNDAMENTAL_RIGHTS_GAFGEN` blocks `good_faith`, `attenuation`, and `inevitable_discovery` overrides unconditionally.
- **Constructive Witness**: On `BLACK`, node-split Dinic max-flow + Complementary-Slackness reduction emits the lexicographically minimal taint cut `C*`.

### 2. BLUE-1 Plane (`verify_manifest` / `isolate_tamper_window`)

Audits C2PA-style content-credential ingredient Edit-DAGs against the Liars-Dividend and unattested generative splicing.

- **RFC-6962 Domain Separation**: Capture payloads hash with `0x00` (`SHA256(0x00 || bytes)`).
  Ingredient assertion edges hash with `0x01` (`SHA256(0x01 || parent_sha || ":" || child_sha || ":" || op)`).
- **Monotonic Edit Invariant**: Every ancestor edge `(u, v)` satisfies `t_u <= t_v + max_skew_ms` and `op in AllowedNonGen`.
- **Sidecar Recovery**: Metadata-stripped social uploads verify pre-upload `0x01 || "sidecar:"` digests against `trusted_sidecar_anchors`.
- **Constructive Witness**: On `BLACK`, the verifier emits `(parent_id, child_id, reason)` tuples and isolates `verified_prefix_nodes`.

### 3. BLUE-2 Plane (`custody_taint.crossword_corrob`)

Operationalizes Susan Haack's Foundherentist Crossword epistemology using Menger's Theorem (1927) and exact rational arithmetic.

- **Mandatory 2-Node Split**: Every non-claim `"origin"` and `"relay"` node splits into `v_in -> v_out` with capacity `1`.
  Ten outlets reposting one shared relay yield `disjoint_paths == 1`.
- **Checked `i128` Rational Warrant**: Combines the top `k = disjoint_paths` grounded origin clue ratios `(s_i * sec_i)` via:
  `Warrant_Q = (1 - prod_{i=1..k} (1 - q_i)) * comprehensiveness`.
  Pre-multiplication GCD cancellation prevents 64-bit overflow and floating-point ULP drift.
- **Constructive Witness**: On `BLACK`, emits the lexicographically minimal vertex-cut relay bottleneck `V_cut*`.

## Wire Bounds and Subprocess Hardening

| Boundary | Limit / Policy | Enforcement Location |
| :--- | :--- | :--- |
| Maximum input payload | `4,194,304` bytes (`4 MiB`) | `contracts.py`, `cli.py`, `mcp_server.py`, `rust/src/main.rs` |
| Maximum DAG vertex count | `50,000` nodes | `taint_dag`, `verify_manifest`, `crossword_corrob`, `rust/` |
| Maximum MCP wire response | `8,000` characters | `mcp_server._compact_wire_payload()` |
| Unicode BiDi & NUL filter | Rejects `0x00`, `U+202A..202E`, `U+2066..2069` | `sanitize_text_fail_closed()` and `rust/src/json_io.rs` |
| Rust worker IPC | `shell=False`, bounded stdin pipe, `15s` timeout | `rust_bridge.call_rust_worker()` |
| Report color palette | Strict monochrome `#000000` and `#FFFFFF` only | `report.render_certificate()` |

## AIAG-VDA 2019 FMEA and Tier-5 Poka-Yoke Matrix

High-severity failure modes (`S >= 9, O >= 2`) carry `MEDIUM (M)` Action Priority and dedicated Tier-5 tests.

| Mode ID | Failure Mode | S | O | D | Action Priority | Mitigation & Tier-5 Poka-Yoke Test |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FM-TAINT-01` | Good-faith or attenuation override applied to coerced node | 10 | 2 | 1 | `MEDIUM (M)` | Hardcoded `GAFGEN` bar (`test_poka_yoke_fmea_348_01_gafgen_fundamental_rights_blocks_exception_override`) |
| `FM-TAINT-02` | Downstream fork after taint disguised as independent source | 9 | 3 | 1 | `MEDIUM (M)` | Full forward taint-cone removal + `in_degree == 0` root rule (`test_poka_yoke_fmea_348_02_downstream_fork_rejected_as_pseudo_independent`) |
| `FM-TAINT-03` | Mixed-case hex digest mismatch or cyclic custody loop | 9 | 2 | 1 | `MEDIUM (M)` | Strict 64-lowercase-hex + constant-time compare + Kahn sort (`test_poka_yoke_fmea_348_03_digest_compare_and_cycle_guard`) |
| `FM-MANIF-01` | Screen re-photographing ("analog hole") at hardware root | 9 | 3 | 2 | `MEDIUM (M)` | Scope `WHITE` to manifest continuity + flag single root (`test_poka_yoke_fmea_349_01_single_capture_root_requires_corrob_label`) |
| `FM-MANIF-02` | Leaf vs assertion edge second-preimage hash confusion | 9 | 2 | 1 | `MEDIUM (M)` | RFC-6962 `0x00` leaf vs `0x01` edge domain prefixes (`test_poka_yoke_fmea_349_02_domain_separated_ingredient_hash_binding`) |
| `FM-MANIF-03` | Social-platform metadata strip breaks provenance chain | 7 | 3 | 1 | `LOW (L)` | Pre-upload sidecar anchor check + verified prefix witness (`test_poka_yoke_fmea_349_03_sidecar_anchor_vs_unanchored_hop_witness`) |
| `FM-CORROB-01` | Edge-disjoint flow counts one shared relay multiple times | 9 | 2 | 1 | `MEDIUM (M)` | Mandatory `v_in -> v_out = 1` vertex split (`test_poka_yoke_single_relay_diamond_fanout_rejected_black`) |
| `FM-CORROB-02` | 64-bit integer overflow or float rounding at proof boundary | 9 | 2 | 1 | `MEDIUM (M)` | Checked `i128` / `Fraction` GCD reduction (`test_poka_yoke_i128_gcd_rational_threshold_boundary_exact`) |
| `FM-CORROB-03` | Mutual citation ring (`A -> B -> A`) inflates flow | 8 | 3 | 2 | `LOW (L)` | Kahn cycle rejection + grounded origin check (`test_poka_yoke_cyclic_citation_ring_fails_closed_black`) |
