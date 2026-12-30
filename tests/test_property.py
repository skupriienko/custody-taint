"""Tier-3 property-based tests: max-flow min-cut duality, Menger invariance, Rust/Python parity."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from custody_taint._graph import reachable_from_set
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import (
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
    verify_manifest,
)
from custody_taint.taint_dag import compute_taint_mincut, prove_admissibility


def _build_layered_taint_dag(
    num_internal: int,
    taint_mask: int,
    edge_bits: int,
) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    for i in range(num_internal):
        is_tainted = ((taint_mask >> i) & 1) == 1
        nodes.append(
            {
                "id": f"n{i:02d}",
                "kind": "root" if i < 2 else "intermediate",
                "taint": "WARRANTLESS_INTRUSION" if is_tainted else "NONE",
            }
        )
    nodes.append({"id": "target", "kind": "exhibit", "taint": "NONE"})
    edges: list[dict[str, str]] = []
    bit_idx = 0
    for i in range(num_internal):
        for j in range(i + 1, num_internal + 1):
            dst = "target" if j == num_internal else f"n{j:02d}"
            if ((edge_bits >> bit_idx) & 1) == 1:
                edges.append({"src": f"n{i:02d}", "dst": dst})
            bit_idx += 1
    return {"target_exhibit": "target", "nodes": nodes, "edges": edges}


@settings(max_examples=40, deadline=None, database=None)
@given(
    num_internal=st.integers(min_value=2, max_value=7),
    taint_mask=st.integers(min_value=0, max_value=127),
    edge_bits=st.integers(min_value=0, max_value=(1 << 28) - 1),
)
def test_property_maxflow_mincut_duality_and_rust_parity(
    num_internal: int,
    taint_mask: int,
    edge_bits: int,
) -> None:
    """Prove |C*| == mincut_size, C* disconnects taint, no k-1 subset suffices, and 1:1 parity."""
    dag = _build_layered_taint_dag(num_internal, taint_mask, edge_bits)
    res_rust = compute_taint_mincut(dag, use_rust=True)
    res_py = compute_taint_mincut(dag, use_rust=False)
    assert res_rust == res_py

    adm_rust = prove_admissibility(dag, use_rust=True)
    adm_py = prove_admissibility(dag, use_rust=False)
    assert adm_rust == adm_py

    cut = set(res_rust["taint_mincut"])
    assert len(cut) == res_rust["mincut_size"]

    all_ids = {n["id"] for n in dag["nodes"]}
    taint_ids = {n["id"] for n in dag["nodes"] if n["taint"] != "NONE"}
    pairs = [(e["src"], e["dst"]) for e in dag["edges"]]

    # Removing C* leaves target unreachable from taint_ids
    surviving = all_ids - cut
    reach_after_cut = reachable_from_set(taint_ids, surviving, pairs)
    assert "target" not in reach_after_cut

    # Removing any proper subset omitting 1 element of C* still reaches target
    for omitted in cut:
        smaller_cut = cut - {omitted}
        reach_smaller = reachable_from_set(taint_ids, all_ids - smaller_cut, pairs)
        assert "target" in reach_smaller


@settings(max_examples=30, deadline=None, database=None)
@given(
    num_origins=st.integers(min_value=1, max_value=5),
    fanout_branches=st.integers(min_value=1, max_value=8),
)
def test_property_menger_single_relay_invariance(
    num_origins: int,
    fanout_branches: int,
) -> None:
    """Arbitrary fan-out downstream of one shared relay never exceeds disjoint_paths == 1."""
    nodes: list[dict[str, Any]] = [
        {"id": f"orig_{i}", "kind": "origin", "support_num": 9, "support_den": 10}
        for i in range(num_origins)
    ]
    nodes.append({"id": "shared_relay", "kind": "relay"})
    for b in range(fanout_branches):
        nodes.append({"id": f"repost_{b}", "kind": "relay"})
    nodes.append({"id": "claim", "kind": "claim"})

    edges = [{"src": f"orig_{i}", "dst": "shared_relay"} for i in range(num_origins)]
    for b in range(fanout_branches):
        edges.append({"src": "shared_relay", "dst": f"repost_{b}"})
        edges.append({"src": f"repost_{b}", "dst": "claim"})

    dag = {"claim_id": "claim", "standard": "clear_and_convincing", "nodes": nodes, "edges": edges}
    r_rust = prove_corroboration(dag, use_rust=True)
    r_py = prove_corroboration(dag, use_rust=False)
    assert r_rust == r_py
    assert r_rust["disjoint_paths"] == 1
    assert r_rust["verdict"] == "BLACK"
    if num_origins >= 2 and fanout_branches >= 2:
        assert r_rust["vertex_cut"] == ["shared_relay"]


@settings(max_examples=30, deadline=None, database=None)
@given(
    timestamps=st.lists(st.integers(min_value=0, max_value=100_000), min_size=2, max_size=6),
    corrupt_idx=st.integers(min_value=-1, max_value=5),
)
def test_property_manifest_edit_chain_rust_python_parity(
    timestamps: list[int],
    corrupt_idx: int,
) -> None:
    """Rust and --no-rust produce identical verdicts, tamper windows, and SHA-256 receipts."""
    sig = "a" * 64
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    digests = [compute_capture_leaf_sha256(f"frame-{i}".encode()) for i in range(len(timestamps))]
    for i, ts in enumerate(timestamps):
        nodes.append(
            {
                "id": f"m{i}",
                "is_capture_root": i == 0,
                "signed_attestation": i == 0,
                "timestamp_ms": ts,
                "content_sha256": digests[i],
                "signature_sha256": sig if i == 0 else "",
            }
        )
        if i > 0:
            bind = compute_ingredient_edge_sha256(digests[i - 1], digests[i], "lossless_crop")
            if corrupt_idx == i:
                bind = "f" * 64
            edges.append(
                {
                    "parent_id": f"m{i - 1}",
                    "child_id": f"m{i}",
                    "op": "lossless_crop",
                    "ingredient_binding_sha256": bind,
                }
            )
    manifest = {"target_exhibit": f"m{len(timestamps) - 1}", "nodes": nodes, "edges": edges}
    assert verify_manifest(manifest, use_rust=True) == verify_manifest(manifest, use_rust=False)
