"""Zero-dependency Python & Pure Safe Rust evidentiary provenance prover."""

from __future__ import annotations

from custody_taint.contracts import (
    MAX_DAG_NODES,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    canonical_json,
    invariant_contract,
    rule_contract,
    sanitize_text_fail_closed,
    sha256_domain_hex,
    sha256_text,
)
from custody_taint.crossword_corrob import PROOF_STANDARDS, prove_corroboration
from custody_taint.manifest_liar import (
    DEFAULT_ALLOWED_OPS,
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
    compute_sidecar_anchor_sha256,
    isolate_tamper_window,
    verify_manifest,
)
from custody_taint.pipeline import certify_dossier
from custody_taint.report import render_certificate
from custody_taint.taint_dag import (
    compute_custody_link_sha256,
    compute_taint_mincut,
    prove_admissibility,
)

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_ALLOWED_OPS",
    "MAX_DAG_NODES",
    "MAX_STDIN_BYTES",
    "MAX_WIRE_CHARS",
    "PROOF_STANDARDS",
    "__version__",
    "canonical_json",
    "certify_dossier",
    "compute_capture_leaf_sha256",
    "compute_custody_link_sha256",
    "compute_ingredient_edge_sha256",
    "compute_sidecar_anchor_sha256",
    "compute_taint_mincut",
    "invariant_contract",
    "isolate_tamper_window",
    "prove_admissibility",
    "prove_corroboration",
    "render_certificate",
    "rule_contract",
    "sanitize_text_fail_closed",
    "sha256_domain_hex",
    "sha256_text",
    "verify_manifest",
]
