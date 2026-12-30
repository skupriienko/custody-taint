"""Tier-5 AIAG-VDA FMEA Poka-Yoke tests covering all 9 locked failure modes."""

from __future__ import annotations

from typing import Any

from custody_taint.contracts import sha256_text
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import (
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
    compute_sidecar_anchor_sha256,
    verify_manifest,
)
from custody_taint.pipeline import certify_dossier
from custody_taint.taint_dag import compute_custody_link_sha256, prove_admissibility


def test_poka_yoke_fmea_348_01_gafgen_fundamental_rights_blocks_exception_override() -> None:
    """FM-TAINT-01 [MEDIUM (M)]: Gafgen fundamental-rights breach blocks all exception overrides."""
    commit = sha256_text("pre-taint-search-plan")
    warrant = sha256_text("technical-warrant")
    for exc in (
        {"kind": "good_faith", "warrant_digest_sha256": warrant},
        {"kind": "attenuation", "attenuation_hops": 5, "commitment_sha256": commit},
        {
            "kind": "inevitable_discovery",
            "pre_taint_root_id": "r_grid",
            "commitment_sha256": commit,
        },
        {"kind": "independent_source"},
    ):
        dag: dict[str, Any] = {
            "target_exhibit": "ex",
            "nodes": [
                {"id": "r_grid", "kind": "root", "taint": "NONE", "timestamp_ms": 10},
                {
                    "id": "r_coerced",
                    "kind": "root",
                    "taint": "FUNDAMENTAL_RIGHTS_GAFGEN",
                    "timestamp_ms": 100,
                },
                {"id": "h1", "kind": "intermediate"},
                {"id": "h2", "kind": "intermediate"},
                {"id": "ex", "kind": "exhibit", "exception": exc},
            ],
            "edges": [
                {"src": "r_coerced", "dst": "h1"},
                {"src": "h1", "dst": "h2"},
                {"src": "h2", "dst": "ex"},
            ],
        }
        for profile in ("strict_echr_cpc", "us_leon_good_faith"):
            res_r = prove_admissibility(dag, policy_profile=profile, use_rust=True)
            res_p = prove_admissibility(dag, policy_profile=profile, use_rust=False)
            assert res_r == res_p
            assert res_r["verdict"] == "BLACK"
            assert res_r["gafgen_blocked"] is True
            assert res_r["reason"] == "GAFGEN_FUNDAMENTAL_RIGHTS_ABSOLUTE_BAR"


def test_poka_yoke_fmea_348_02_downstream_fork_rejected_as_pseudo_independent() -> None:
    """FM-TAINT-02 [MEDIUM (M)]: Parallel branches splitting downstream of taint are rejected."""
    dag: dict[str, Any] = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "tainted_wiretap", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {"id": "shared_lead", "kind": "root", "taint": "NONE"},
            {"id": "branch_a", "kind": "intermediate"},
            {"id": "branch_b", "kind": "intermediate"},
            {
                "id": "ex",
                "kind": "exhibit",
                "exception": {"kind": "independent_source"},
            },
        ],
        "edges": [
            {"src": "tainted_wiretap", "dst": "shared_lead"},
            {"src": "shared_lead", "dst": "branch_a"},
            {"src": "shared_lead", "dst": "branch_b"},
            {"src": "branch_a", "dst": "ex"},
            {"src": "branch_b", "dst": "ex"},
        ],
    }
    res_r = prove_admissibility(dag, use_rust=True)
    res_p = prove_admissibility(dag, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["reason"] == "INADMISSIBLE_PSEUDO_INDEPENDENT_FORK"
    assert res_r["clean_independent_path"] == []
    assert res_r["mincut_size"] == 1


def test_poka_yoke_fmea_348_03_digest_compare_and_cycle_guard() -> None:
    """FM-TAINT-03 [MEDIUM (M)]: Reject uppercase/mismatched SHA-256 digests and cyclic DAGs."""
    h_root = sha256_text("raw-pcap")
    h_ex = sha256_text("carved-payload")
    upper_link = compute_custody_link_sha256("r0", "ex", h_root, "analyst").upper()
    dag_bad_hex = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "r0", "kind": "root", "payload_sha256": h_root},
            {"id": "ex", "kind": "exhibit", "payload_sha256": h_ex},
        ],
        "edges": [{"src": "r0", "dst": "ex", "custodian": "analyst", "custody_sha256": upper_link}],
    }
    res_hex = prove_admissibility(dag_bad_hex, use_rust=True)
    assert res_hex == prove_admissibility(dag_bad_hex, use_rust=False)
    assert res_hex["verdict"] == "BLACK"
    assert res_hex["reason"] == "BROKEN_CUSTODY_SHA256"
    assert res_hex["broken_custody_path"] == ["r0", "ex"]

    dag_cycle = {
        "target_exhibit": "b",
        "nodes": [{"id": "a", "kind": "root"}, {"id": "b", "kind": "exhibit"}],
        "edges": [{"src": "a", "dst": "b"}, {"src": "b", "dst": "a"}],
    }
    res_cyc = prove_admissibility(dag_cycle, use_rust=True)
    assert res_cyc == prove_admissibility(dag_cycle, use_rust=False)
    assert res_cyc["verdict"] == "BLACK"
    assert res_cyc["reason"] == "CYCLIC_CUSTODY_DAG"


def test_poka_yoke_fmea_349_01_single_capture_root_requires_corrob_label() -> None:
    """FM-MANIF-01 [MEDIUM (M)]: Scope WHITE to manifest continuity; flag single-root hole."""
    h0 = compute_capture_leaf_sha256(b"oled-rephotographed-scene")
    sig = sha256_text("hardware-sensor-attestation")
    manifest = {
        "target_exhibit": "m0",
        "nodes": [
            {
                "id": "m0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 1000,
                "content_sha256": h0,
                "signature_sha256": sig,
            }
        ],
        "edges": [],
    }
    res = verify_manifest(manifest, use_rust=True)
    assert res == verify_manifest(manifest, use_rust=False)
    assert res["verdict"] == "WHITE"
    assert res["provenance_scope"] == "CRYPTOGRAPHIC_MANIFEST_CONTINUITY"
    assert res["requires_external_corroboration"] is True
    assert res["corroboration_label"] == "SINGLE_CAPTURE_ROOT_REQUIRES_CORROBORATION"

    # In strict multi-source mode, a single-source dossier is blocked
    dossier = {
        "dossier_id": "analog-hole-check",
        "custody_dag": {
            "target_exhibit": "e0",
            "nodes": [{"id": "e0", "kind": "root", "taint": "NONE"}],
            "edges": [],
        },
        "media_manifest": manifest,
        "corroboration_dag": {
            "claim_id": "c",
            "standard": "preponderance",
            "nodes": [
                {"id": "only_one", "kind": "origin", "support_num": 9, "support_den": 10},
                {"id": "c", "kind": "claim"},
            ],
            "edges": [{"src": "only_one", "dst": "c"}],
        },
    }
    cert = certify_dossier(dossier, require_multi_source_for_media=True)
    assert cert["verdict"] == "BLACK"
    assert cert["reason"] == "SINGLE_ROOT_MEDIA_UNCORROBORATED"


def test_poka_yoke_fmea_349_02_domain_separated_ingredient_hash_binding() -> None:
    """FM-MANIF-02 [MEDIUM (M)]: RFC-6962 0x00 vs 0x01 prefixes block leaf/edge confusion."""
    h0 = compute_capture_leaf_sha256(b"raw-capture")
    h1 = compute_capture_leaf_sha256(b"cropped-capture")
    sig = sha256_text("enclave-sig")
    # Forger substitutes 0x00 leaf hash of concatenated text instead of 0x01 ingredient edge hash
    confused_0x00_bind = compute_capture_leaf_sha256(f"{h0}:{h1}:lossless_crop".encode())
    manifest = {
        "target_exhibit": "m1",
        "nodes": [
            {
                "id": "m0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 100,
                "content_sha256": h0,
                "signature_sha256": sig,
            },
            {"id": "m1", "timestamp_ms": 200, "content_sha256": h1},
        ],
        "edges": [
            {
                "parent_id": "m0",
                "child_id": "m1",
                "op": "lossless_crop",
                "ingredient_binding_sha256": confused_0x00_bind,
            }
        ],
    }
    res_bad = verify_manifest(manifest, use_rust=True)
    assert res_bad == verify_manifest(manifest, use_rust=False)
    assert res_bad["verdict"] == "BLACK"
    assert res_bad["primary_tamper_window"] == ["m0", "m1", "HASH_GAP"]

    # Correct 0x01 edge binding passes
    manifest["edges"][0]["ingredient_binding_sha256"] = compute_ingredient_edge_sha256(
        h0, h1, "lossless_crop"
    )
    assert verify_manifest(manifest, use_rust=True)["verdict"] == "WHITE"


def test_poka_yoke_fmea_349_03_sidecar_anchor_vs_unanchored_hop_witness() -> None:
    """FM-MANIF-03 [LOW (L)]: Localize verified prefix vs unanchored social upload hop."""
    h0 = compute_capture_leaf_sha256(b"citizen-raw")
    h1 = compute_capture_leaf_sha256(b"citizen-blurred")
    h2 = compute_capture_leaf_sha256(b"platform-reencoded")
    sig = sha256_text("phone-keystore-sig")
    bind01 = compute_ingredient_edge_sha256(h0, h1, "redact_pii")
    sidecar12 = compute_sidecar_anchor_sha256(h1, h2)

    base_manifest: dict[str, Any] = {
        "target_exhibit": "m2",
        "nodes": [
            {
                "id": "m0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 100,
                "content_sha256": h0,
                "signature_sha256": sig,
            },
            {"id": "m1", "timestamp_ms": 200, "content_sha256": h1},
            {"id": "m2", "timestamp_ms": 300, "content_sha256": h2},
        ],
        "edges": [
            {
                "parent_id": "m0",
                "child_id": "m1",
                "op": "redact_pii",
                "ingredient_binding_sha256": bind01,
            },
            {
                "parent_id": "m1",
                "child_id": "m2",
                "op": "metadata_strip_sidecar",
                "metadata_stripped": True,
                "sidecar_anchor_sha256": sidecar12,
            },
        ],
    }
    # Without pre-upload ledger anchor -> BLACK with UNANCHORED_HOP and prefix [m0, m1]
    res_unanchored = verify_manifest(base_manifest, trusted_sidecar_anchors=[], use_rust=True)
    assert res_unanchored == verify_manifest(
        base_manifest, trusted_sidecar_anchors=[], use_rust=False
    )
    assert res_unanchored["verdict"] == "BLACK"
    assert res_unanchored["primary_tamper_window"] == ["m1", "m2", "UNANCHORED_HOP"]
    assert res_unanchored["verified_prefix_nodes"] == ["m0", "m1"]

    # With pre-upload Berkeley-Protocol sidecar ledger anchor -> WHITE
    res_anchored = verify_manifest(
        base_manifest, trusted_sidecar_anchors=[sidecar12], use_rust=True
    )
    assert res_anchored == verify_manifest(
        base_manifest, trusted_sidecar_anchors=[sidecar12], use_rust=False
    )
    assert res_anchored["verdict"] == "WHITE"
    assert res_anchored["verified_prefix_nodes"] == ["m0", "m1", "m2"]


def test_poka_yoke_single_relay_diamond_fanout_rejected_black() -> None:
    """FM-CORROB-01 [MEDIUM (M)]: Node-split v_in->v_out=1 blocks single-relay echo chamber."""
    dag = {
        "claim_id": "disputed_claim",
        "standard": "clear_and_convincing",
        "nodes": [
            {"id": "origin_alpha", "kind": "origin", "support_num": 9, "support_den": 10},
            {"id": "origin_beta", "kind": "origin", "support_num": 9, "support_den": 10},
            {"id": "aggregator_bot", "kind": "relay"},
            {"id": "outlet_1", "kind": "relay"},
            {"id": "outlet_2", "kind": "relay"},
            {"id": "outlet_3", "kind": "relay"},
            {"id": "disputed_claim", "kind": "claim"},
        ],
        "edges": [
            {"src": "origin_alpha", "dst": "aggregator_bot"},
            {"src": "origin_beta", "dst": "aggregator_bot"},
            {"src": "aggregator_bot", "dst": "outlet_1"},
            {"src": "aggregator_bot", "dst": "outlet_2"},
            {"src": "aggregator_bot", "dst": "outlet_3"},
            {"src": "outlet_1", "dst": "disputed_claim"},
            {"src": "outlet_2", "dst": "disputed_claim"},
            {"src": "outlet_3", "dst": "disputed_claim"},
        ],
    }
    res_r = prove_corroboration(dag, use_rust=True)
    res_p = prove_corroboration(dag, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["reason"] == "INSUFFICIENT_DISJOINT_PATHS"
    assert res_r["disjoint_paths"] == 1
    assert res_r["vertex_cut"] == ["aggregator_bot"]


def test_poka_yoke_i128_gcd_rational_threshold_boundary_exact() -> None:
    """FM-CORROB-02 [MEDIUM (M)]: Checked i128 GCD resolves exact statutory boundaries."""
    # 1. Preponderance (> 1/2 strict): exact 1/2 is BLACK, 500000000000000001/10^18 is WHITE
    big_den = 1_000_000_000_000_000_000
    for num, expected in ((big_den // 2, "BLACK"), (big_den // 2 + 1, "WHITE")):
        dag_p = {
            "claim_id": "c",
            "standard": "preponderance",
            "nodes": [
                {"id": "o1", "kind": "origin", "support_num": num, "support_den": big_den},
                {"id": "c", "kind": "claim"},
            ],
            "edges": [{"src": "o1", "dst": "c"}],
        }
        r_rust = prove_corroboration(dag_p, use_rust=True)
        r_py = prove_corroboration(dag_p, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] == expected

    # 2. Clear and convincing (>= 3/4) with large 64-bit denominators exceeding i64 on cross-mul
    # Two sources with q1 = 1/2, q2 = 1/2 -> 1 - (1/2)*(1/2) = 3/4 exact WHITE;
    # comprehensiveness = (10^18 - 1) / 10^18 drops 3/4 * (1 - 10^-18) strictly below 3/4 -> BLACK!
    for comp_num, expected in ((big_den, "WHITE"), (big_den - 1, "BLACK")):
        dag_cc = {
            "claim_id": "c",
            "standard": "clear_and_convincing",
            "comprehensiveness": {"num": comp_num, "den": big_den},
            "nodes": [
                {"id": "o1", "kind": "origin", "support_num": 1, "support_den": 2},
                {"id": "o2", "kind": "origin", "support_num": 1, "support_den": 2},
                {"id": "c", "kind": "claim"},
            ],
            "edges": [{"src": "o1", "dst": "c"}, {"src": "o2", "dst": "c"}],
        }
        r_rust = prove_corroboration(dag_cc, use_rust=True)
        r_py = prove_corroboration(dag_cc, use_rust=False)
        assert r_rust == r_py
        assert r_rust["verdict"] == expected

    # 3. Beyond reasonable doubt (>= 19/20): 1 - (1/2)*(2/5)*(1/4) = 19/20 exact WHITE
    dag_brd = {
        "claim_id": "c",
        "standard": "beyond_reasonable_doubt",
        "nodes": [
            {"id": "o1", "kind": "origin", "support_num": 1, "support_den": 2},
            {"id": "o2", "kind": "origin", "support_num": 3, "support_den": 5},
            {"id": "o3", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "c", "kind": "claim"},
        ],
        "edges": [
            {"src": "o1", "dst": "c"},
            {"src": "o2", "dst": "c"},
            {"src": "o3", "dst": "c"},
        ],
    }
    res_brd = prove_corroboration(dag_brd, use_rust=True)
    assert res_brd == prove_corroboration(dag_brd, use_rust=False)
    assert res_brd["warrant_ratio"] == "19/20"
    assert res_brd["verdict"] == "WHITE"


def test_poka_yoke_cyclic_citation_ring_fails_closed_black() -> None:
    """FM-CORROB-03 [LOW (L)]: Mutual citation loop A -> B -> A fails closed via Kahn check."""
    dag = {
        "claim_id": "claim",
        "standard": "preponderance",
        "nodes": [
            {"id": "blog_a", "kind": "relay"},
            {"id": "blog_b", "kind": "relay"},
            {"id": "claim", "kind": "claim"},
        ],
        "edges": [
            {"src": "blog_a", "dst": "blog_b"},
            {"src": "blog_b", "dst": "blog_a"},
            {"src": "blog_b", "dst": "claim"},
        ],
    }
    res_r = prove_corroboration(dag, use_rust=True)
    res_p = prove_corroboration(dag, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["reason"] == "CYCLIC_CITATION_RING"
    assert res_r["disjoint_paths"] == 0
