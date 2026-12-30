"""Tier-1 unit tests for contracts, acyclic imports, taint_dag, manifest_liar, corrob, report."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from custody_taint.contracts import (
    canonical_json,
    invariant_contract,
    rule_contract,
    sha256_text,
)
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import (
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
    isolate_tamper_window,
    verify_manifest,
)
from custody_taint.report import render_certificate
from custody_taint.taint_dag import (
    compute_custody_link_sha256,
    compute_taint_mincut,
    prove_admissibility,
)


def test_contract_decorators_preserve_metadata_and_behavior() -> None:
    """Verify @invariant_contract and @rule_contract attach declarative records."""

    @invariant_contract("x >= 0", forbid_gafgen_override=True)
    @rule_contract("strict_exclusionary", modality="MUST")
    def identity_fn(val: int) -> int:
        return val + 1

    assert identity_fn(4) == 5
    invs = identity_fn._invariant_contracts
    rule = identity_fn._rule_contract
    assert invs[0]["expression"] == "x >= 0"
    assert invs[0]["forbid_gafgen_override"] is True
    assert rule["expression"] == "strict_exclusionary"
    assert rule["modality"] == "MUST"


def test_module_import_graph_is_strictly_acyclic() -> None:
    """Verify May (1972) modularity: zero circular imports inside custody_taint."""
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "custody_taint"
    adj: dict[str, set[str]] = {}
    for py_file in sorted(pkg_dir.glob("*.py")):
        mod_name = py_file.stem
        if mod_name == "__init__":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                parts = node.module.split(".")
                if parts[0] == "custody_taint" and len(parts) > 1:
                    deps.add(parts[1])
        adj[mod_name] = deps

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(u: str) -> None:
        assert u not in visiting, f"Circular import detected at {u}"
        if u in visited:
            return
        visiting.add(u)
        for v in adj.get(u, ()):
            if v in adj:
                dfs(v)
        visiting.remove(u)
        visited.add(u)

    for m in adj:
        dfs(m)


def test_taint_dag_untainted_and_four_statutory_exceptions() -> None:
    """Verify untainted chain plus independent_source, inevitable_discovery, attenuation, Leon."""
    h_r = sha256_text("lawful-warrant-capture")
    h_t = sha256_text("unlawful-entry")
    h_e = sha256_text("target-disk-image")
    commit = sha256_text("pre-committed-search-grid")
    warrant = sha256_text("magistrate-warrant-001")

    # 1. Independent source survives parallel tainted branch
    dag_indep: dict[str, Any] = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "r_clean", "kind": "root", "taint": "NONE", "payload_sha256": h_r},
            {
                "id": "r_taint",
                "kind": "root",
                "taint": "WARRANTLESS_INTRUSION",
                "payload_sha256": h_t,
            },
            {"id": "ex", "kind": "exhibit", "payload_sha256": h_e},
        ],
        "edges": [
            {
                "src": "r_clean",
                "dst": "ex",
                "custodian": "lab",
                "custody_sha256": compute_custody_link_sha256("r_clean", "ex", h_r, "lab"),
            },
            {
                "src": "r_taint",
                "dst": "ex",
                "custodian": "field",
                "custody_sha256": compute_custody_link_sha256("r_taint", "ex", h_t, "field"),
            },
        ],
    }
    res_ind = prove_admissibility(dag_indep)
    assert res_ind["verdict"] == "WHITE"
    assert res_ind["reason"] == "ADMISSIBLE_INDEPENDENT_SOURCE"
    assert res_ind["clean_independent_path"] == ["r_clean", "ex"]

    # 2. Inevitable discovery with pre-taint timestamped lawful search root
    dag_inev: dict[str, Any] = {
        "target_exhibit": "ex",
        "nodes": [
            {
                "id": "r_grid",
                "kind": "root",
                "taint": "NONE",
                "timestamp_ms": 100,
                "payload_sha256": h_r,
            },
            {
                "id": "r_taint",
                "kind": "root",
                "taint": "WARRANTLESS_INTRUSION",
                "timestamp_ms": 500,
                "payload_sha256": h_t,
            },
            {
                "id": "ex",
                "kind": "exhibit",
                "payload_sha256": h_e,
                "exception": {
                    "kind": "inevitable_discovery",
                    "pre_taint_root_id": "r_grid",
                    "commitment_sha256": commit,
                },
            },
        ],
        "edges": [{"src": "r_taint", "dst": "ex"}],
    }
    assert prove_admissibility(dag_inev)["verdict"] == "WHITE"

    # 3. Attenuation across >= 3 intervening hops
    dag_att: dict[str, Any] = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "t0", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {"id": "h1", "kind": "intermediate"},
            {"id": "h2", "kind": "intermediate"},
            {
                "id": "ex",
                "kind": "exhibit",
                "exception": {
                    "kind": "attenuation",
                    "attenuation_hops": 3,
                    "commitment_sha256": commit,
                },
            },
        ],
        "edges": [
            {"src": "t0", "dst": "h1"},
            {"src": "h1", "dst": "h2"},
            {"src": "h2", "dst": "ex"},
        ],
    }
    assert prove_admissibility(dag_att)["verdict"] == "WHITE"

    # 4. Good-faith warrant rejected in strict_echr_cpc, accepted in us_leon_good_faith
    dag_gf: dict[str, Any] = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "t0", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {
                "id": "ex",
                "kind": "exhibit",
                "exception": {"kind": "good_faith", "warrant_digest_sha256": warrant},
            },
        ],
        "edges": [{"src": "t0", "dst": "ex"}],
    }
    assert prove_admissibility(dag_gf, policy_profile="strict_echr_cpc")["verdict"] == "BLACK"
    assert prove_admissibility(dag_gf, policy_profile="us_leon_good_faith")["verdict"] == "WHITE"


def test_taint_mincut_isolates_shared_chokepoint() -> None:
    """Two tainted roots converging on choke_node yield C* = ['choke_node'] of size 1."""
    dag = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "t_root_1", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {"id": "t_root_2", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {"id": "choke_node", "kind": "intermediate"},
            {"id": "ex", "kind": "exhibit"},
        ],
        "edges": [
            {"src": "t_root_1", "dst": "choke_node"},
            {"src": "t_root_2", "dst": "choke_node"},
            {"src": "choke_node", "dst": "ex"},
        ],
    }
    res = compute_taint_mincut(dag)
    assert res["mincut_size"] == 1
    assert res["taint_mincut"] == ["choke_node"]
    assert "choke_node" in res["taint_dominators"]


def test_manifest_liar_detects_clock_inversion_and_generative_op() -> None:
    """Verify CLOCK_INVERSION and FORBIDDEN_GENERATIVE_OP tamper-window isolation."""
    h0 = compute_capture_leaf_sha256(b"frame-0")
    h1 = compute_capture_leaf_sha256(b"frame-1")
    sig = sha256_text("camera-enclave-key")
    bind_inpaint = compute_ingredient_edge_sha256(h0, h1, "generative_inpaint")
    manifest = {
        "target_exhibit": "n1",
        "nodes": [
            {
                "id": "n0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 5000,
                "content_sha256": h0,
                "signature_sha256": sig,
            },
            {"id": "n1", "timestamp_ms": 4000, "content_sha256": h1},
        ],
        "edges": [
            {
                "parent_id": "n0",
                "child_id": "n1",
                "op": "generative_inpaint",
                "ingredient_binding_sha256": bind_inpaint,
            }
        ],
    }
    res = isolate_tamper_window(manifest)
    assert res["verdict"] == "BLACK"
    assert ["n0", "n1", "CLOCK_INVERSION"] in res["tamper_windows"]
    assert ["n0", "n1", "FORBIDDEN_GENERATIVE_OP"] in res["tamper_windows"]
    assert verify_manifest(manifest, use_rust=False) == res


def test_crossword_corrob_three_standards_and_active_rebuttal() -> None:
    """Verify preponderance, clear_and_convincing, beyond_reasonable_doubt, and rebuttals."""
    dag = {
        "claim_id": "claim",
        "nodes": [
            {"id": "o1", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "o2", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "o3", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "claim", "kind": "claim"},
        ],
        "edges": [
            {"src": "o1", "dst": "claim"},
            {"src": "o2", "dst": "claim"},
            {"src": "o3", "dst": "claim"},
        ],
    }
    # 1 - (1/4)^3 = 63/64 >= 19/20 (63*20=1260 >= 19*64=1216)
    res_brd = prove_corroboration(dag, standard="beyond_reasonable_doubt")
    assert res_brd["verdict"] == "WHITE"
    assert res_brd["disjoint_paths"] == 3
    assert res_brd["warrant_ratio"] == "63/64"

    # Active unrefuted rebuttal forces BLACK even when 63/64 >= 19/20
    dag_rebutted = {**dag, "rebuttals": [{"id": "alibi-gps", "defeated": False}]}
    res_reb = prove_corroboration(dag_rebutted, standard="beyond_reasonable_doubt")
    assert res_reb["verdict"] == "BLACK"
    assert res_reb["reason"] == "ACTIVE_UNREFUTED_REBUTTAL"

    # Defeated rebuttal restores WHITE
    dag_defeated = {**dag, "rebuttals": [{"id": "alibi-gps", "defeated": True}]}
    assert (
        prove_corroboration(dag_defeated, standard="beyond_reasonable_doubt")["verdict"] == "WHITE"
    )


def test_report_renderer_strictly_monochrome_black_and_white() -> None:
    """Verify ASCII, SVG, and HTML renderers emit strictly #000000 and #FFFFFF hex colors."""
    sample = {
        "verdict": "BLACK",
        "dossier_id": "case-<01>",
        "reason": "INADMISSIBLE_TAINT_DOMINATED",
        "taint_mincut": ["lead_a"],
        "tamper_windows": [["m0", "m1", "HASH_GAP"]],
        "vertex_cut": ["relay_1"],
        "warrant_ratio": "1/2",
        "receipt_sha256": sha256_text(canonical_json({"case": 1})),
    }
    ascii_cert = render_certificate(sample, fmt="ascii")
    svg_cert = render_certificate(sample, fmt="svg")
    html_cert = render_certificate(sample, fmt="html")

    assert "CUSTODY-TAINT FORENSIC PROVENANCE CERTIFICATE" in ascii_cert
    assert "case-&lt;01&gt;" in svg_cert
    assert "case-&lt;01&gt;" in html_cert
    for doc in (svg_cert, html_cert):
        colors = {c.upper() for c in re.findall(r"#[0-9a-fA-F]{6}", doc)}
        assert colors <= {"#000000", "#FFFFFF"}


def test_manifest_multi_root_attestation_and_clock_skew_allowance() -> None:
    """Two signed capture roots remove single-root warning; max_skew_ms allows bounded drift."""
    h_a = compute_capture_leaf_sha256(b"cam-a")
    h_b = compute_capture_leaf_sha256(b"cam-b")
    h_m = compute_capture_leaf_sha256(b"composite-split-screen")
    sig = sha256_text("device-attestation")
    manifest = {
        "target_exhibit": "merged",
        "nodes": [
            {
                "id": "a0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 1005,
                "content_sha256": h_a,
                "signature_sha256": sig,
            },
            {
                "id": "b0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 1000,
                "content_sha256": h_b,
                "signature_sha256": sig,
            },
            {"id": "merged", "timestamp_ms": 1002, "content_sha256": h_m},
        ],
        "edges": [
            {
                "parent_id": "a0",
                "child_id": "merged",
                "op": "lossless_crop",
                "ingredient_binding_sha256": compute_ingredient_edge_sha256(
                    h_a, h_m, "lossless_crop"
                ),
            },
            {
                "parent_id": "b0",
                "child_id": "merged",
                "op": "lossless_crop",
                "ingredient_binding_sha256": compute_ingredient_edge_sha256(
                    h_b, h_m, "lossless_crop"
                ),
            },
        ],
    }
    assert verify_manifest(manifest, max_skew_ms=0)["verdict"] == "BLACK"
    ok_res = verify_manifest(manifest, max_skew_ms=10)
    assert ok_res == verify_manifest(manifest, max_skew_ms=10, use_rust=False)
    assert ok_res["verdict"] == "WHITE"
    assert ok_res["requires_external_corroboration"] is False
    assert ok_res["corroboration_label"] == "MULTI_CAPTURE_ROOT_ATTESTED"


def test_corroboration_ungrounded_relays_rejected() -> None:
    """Relay-only DAG without any grounded primary origin node fails closed BLACK."""
    dag = {
        "claim_id": "c",
        "standard": "preponderance",
        "nodes": [
            {"id": "r1", "kind": "relay"},
            {"id": "r2", "kind": "relay"},
            {"id": "c", "kind": "claim"},
        ],
        "edges": [{"src": "r1", "dst": "r2"}, {"src": "r2", "dst": "c"}],
    }
    res = prove_corroboration(dag, use_rust=True)
    assert res == prove_corroboration(dag, use_rust=False)
    assert res["verdict"] == "BLACK"
    assert res["reason"] == "NO_GROUNDED_PRIMARY_ORIGIN"


def test_custody_gap_node_emits_broken_custody_path() -> None:
    """CUSTODY_GAP node taint marks exhibit BLACK and populates broken_custody_path."""
    dag = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "r0", "kind": "root", "taint": "NONE"},
            {"id": "evidence_locker_gap", "kind": "intermediate", "taint": "CUSTODY_GAP"},
            {"id": "ex", "kind": "exhibit", "taint": "NONE"},
        ],
        "edges": [
            {"src": "r0", "dst": "evidence_locker_gap"},
            {"src": "evidence_locker_gap", "dst": "ex"},
        ],
    }
    res = prove_admissibility(dag, use_rust=True)
    assert res == prove_admissibility(dag, use_rust=False)
    assert res["verdict"] == "BLACK"
    assert res["broken_custody_path"] == ["evidence_locker_gap", "ex"]
