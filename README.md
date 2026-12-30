# custody-taint

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## About

Zero-dependency Python and Pure Safe Rust evidentiary provenance prover: exclusionary taint dominator/min-cut analyzer, C2PA-style media edit-DAG tamper-window verifier, and Menger vertex-disjoint independent corroboration engine.

- **Package**: `custody-taint` (`custody_taint`, v0.1.0, Apache-2.0).
- **Runtime**: Python `>=3.10` (`dependencies = []`) + Pure Safe Rust (`#![forbid(unsafe_code)]`, 0 external crates).
- **Topics**: `chain-of-custody`, `content-provenance`, `corroboration`, `digital-forensics`, `evidence`, `graph-algorithms`, `legaltech`, `mcp`, `model-context-protocol`, `osint`, `python`, `rust`, `zero-dependency`.

## Core Problem

Forensic archives, war-crimes OSINT teams, and compliance auditors face three structural failures in multi-hop evidence graphs.

1. **Poisoned Lineage**: One unlawful acquisition or broken SHA-256 handoff taints downstream exhibits without an independent source.
2. **The Liars-Dividend**: Litigants dismiss cropped or redacted citizen media as fabricated, while attackers splice unattested edits.
3. **Rumor Echo Chambers**: Ten secondary outlets repost one unverified source and create an illusion of independent corroboration.

`custody-taint` solves all three problems offline with deterministic graph cuts, domain-separated SHA-256 proofs, and exact rational arithmetic.

```text
  [Acquisition Roots] ---> (GREEN: taint_dag) --------> Taint Min-Cut C* & Custody SHA-256
  [Capture Edit-DAG]  ---> (BLUE-1: verify_manifest) -> RFC-6962 0x00/0x01 Tamper Windows
  [Citation Network]  ---> (BLUE-2: crossword_corrob) -> Node-Split Menger Cut V_cut* & Q
                                       |
                                       v
                     (pipeline.certify_dossier + report.py)
                     WHITE / BLACK Verdict + SHA-256 Receipt
```

## Three Verification Planes

| Plane | Module | Formal Invariant | Constructive `BLACK` Witness |
| :--- | :--- | :--- | :--- |
| **GREEN** | `custody_taint.taint_dag` | Unbroken Berkeley-Protocol SHA-256 chain + independent path or non-*Gafgen* exception | Lexicographic taint min-cut `C*` + `broken_custody_path` |
| **BLUE-1** | `custody_taint` (`verify_manifest`) | Acyclic signed root + RFC-6962 `0x00`/`0x01` bindings + monotonic clock + non-generative ops | `(parent_id, child_id, HASH_GAP \| CLOCK_INVERSION \| FORBIDDEN_GENERATIVE_OP \| UNANCHORED_HOP)` |
| **BLUE-2** | `custody_taint.crossword_corrob` | Node-split Menger flow `k >= k_std` + exact rational Haack warrant `>= tau_std` + `0` active rebuttals | Lexicographic vertex-cut relay bottleneck `V_cut*` |

## Installation

Install the Python package and compile the Pure Safe Rust worker:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/custody-taint-worker src/custody_taint/_bin/custody-taint-worker
chmod +x src/custody_taint/_bin/custody-taint-worker
```

Install optional development tools for testing and linting:

```bash
pip install -e ".[dev]"
```

## Quickstart

### Python API and Contract Decorators

```python
from custody_taint import (
    certify_dossier,
    compute_custody_link_sha256,
    invariant_contract,
    prove_admissibility,
    prove_corroboration,
    rule_contract,
    sha256_text,
)


@invariant_contract(require_berkeley_sha256=True, forbid_gafgen_override=True)
@rule_contract(admissibility_policy="strict_exclusionary_mincut")
def check_exhibit() -> dict[str, object]:
    h_root = sha256_text("field-capture-tar")
    h_ex = sha256_text("disk-partition-img")
    dag = {
        "target_exhibit": "ex1",
        "nodes": [
            {"id": "r1", "kind": "root", "taint": "NONE", "payload_sha256": h_root},
            {"id": "ex1", "kind": "exhibit", "taint": "NONE", "payload_sha256": h_ex},
        ],
        "edges": [
            {
                "src": "r1",
                "dst": "ex1",
                "custodian": "forensic-lab",
                "custody_sha256": compute_custody_link_sha256("r1", "ex1", h_root, "forensic-lab"),
            }
        ],
    }
    return prove_admissibility(dag)
```

### Command-Line Interface (`custody-taint`)

Every subcommand supports `--json` and `--no-rust` (`1:1` pure-Python parity):

```bash
# Prove Berkeley-Protocol SHA-256 chain continuity and exclusionary-taint admissibility
custody-taint prove-admissibility path/to/custody_dag.json --json

# Compute lexicographically minimal taint-dominator vertex cut C*
custody-taint compute-mincut path/to/custody_dag.json --json

# Verify C2PA-style media capture-manifest Edit-DAG continuity
custody-taint verify-manifest path/to/manifest.json --json

# Prove Menger vertex-disjoint independent corroboration across statutory thresholds
custody-taint prove-corroboration path/to/corrob_dag.json --standard clear_and_convincing --json

# Run unified 3-plane forensic dossier certification
custody-taint certify-dossier path/to/dossier.json --json

# Render stark monochrome (#000000 / #FFFFFF) certificate in ascii, svg, or html
custody-taint render-report path/to/dossier.json --format svg --output certificate.svg --json

# Inspect Python runtime and Pure Safe Rust worker health
custody-taint doctor --json
```

### Stdio MCP Server (`custody-taint-mcp`)

Run the built-in self-test verifying all 7 JSON-RPC 2.0 MCP tools within the `8,000`-character wire cap:

```bash
custody-taint-mcp --self-test
```

| MCP Tool Name | Responsibility |
| :--- | :--- |
| `custody_taint_prove_admissibility` | Prove SHA-256 custody continuity, statutory exceptions, and *Gafgen* bar |
| `custody_taint_compute_taint_mincut` | Compute lexicographic taint-dominator min-cut `C*` |
| `custody_taint_verify_manifest` | Verify RFC-6962 `0x00`/`0x01` media Edit-DAGs and sidecar anchors |
| `custody_taint_isolate_tamper_window` | Pinpoint exact tamper-window edge tuples and verified pre-upload prefixes |
| `custody_taint_prove_corroboration` | Compute Menger vertex-disjoint flow, `V_cut*`, and exact rational warrant |
| `custody_taint_certify_dossier` | Execute unified GREEN + BLUE-1 + BLUE-2 dossier certification |
| `custody_taint_doctor` | Report Python and Pure Safe Rust worker health |

## Statutory Proof Standards (`crossword_corrob`)

| Standard Key | Minimum Disjoint Paths (`k_std`) | Exact Rational Bound (`tau_std`) | Active Rebuttals |
| :--- | :--- | :--- | :--- |
| `preponderance` | `1` | `Warrant_Q > 1/2` (strict) | `0` |
| `clear_and_convincing` | `2` | `Warrant_Q >= 3/4` | `0` |
| `beyond_reasonable_doubt` | `3` | `Warrant_Q >= 19/20` | `0` |

## Scope Boundaries

- **Not a physical scene truth oracle**: Cryptographic manifests prove capture-to-edit continuity; pair single-root captures with multi-source `crossword_corrob`.
- **Not an online X.509 OCSP client**: `custody-taint` executes 100% offline with zero network calls.
- **Not an unstructured NLP entity extractor**: Tokenize raw transcripts into structured node-edge JSON DAGs upstream.

## Documentation

- [Architecture Specification](docs/ARCHITECTURE.md): Module DAG, mathematical invariants, Rust IPC protocol, and AIAG-VDA 2019 FMEA table.
- [Competitive Research](docs/COMPETITIVE_RESEARCH.md): Feature comparison against `c2pa-rs`, `OpenTimestamps`, `CASE/UCO`, `Carneades`, and `NetworkX`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
