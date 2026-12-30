"""Tier-2 integration tests for pipeline, SCI-R001 falsifiability, CLI, and MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from custody_taint.cli import main as cli_main
from custody_taint.contracts import MAX_WIRE_CHARS, sha256_text
from custody_taint.manifest_liar import (
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
)
from custody_taint.mcp_server import TOOLS, handle_request, run_self_test
from custody_taint.pipeline import certify_dossier
from custody_taint.taint_dag import compute_custody_link_sha256


def _make_valid_dossier() -> dict[str, Any]:
    hr1 = sha256_text("root-doc-1")
    hexh = sha256_text("exhibit-doc")
    link1 = compute_custody_link_sha256("r1", "ex1", hr1, "clerk")
    custody_dag = {
        "target_exhibit": "ex1",
        "nodes": [
            {"id": "r1", "kind": "root", "taint": "NONE", "payload_sha256": hr1},
            {"id": "ex1", "kind": "exhibit", "taint": "NONE", "payload_sha256": hexh},
        ],
        "edges": [{"src": "r1", "dst": "ex1", "custodian": "clerk", "custody_sha256": link1}],
    }
    m0_h = compute_capture_leaf_sha256(b"raw-video")
    m1_h = compute_capture_leaf_sha256(b"redacted-faces-video")
    sig = sha256_text("capture-device-cert")
    bind = compute_ingredient_edge_sha256(m0_h, m1_h, "redact_pii")
    media_manifest = {
        "target_exhibit": "v1",
        "nodes": [
            {
                "id": "v0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 1000,
                "content_sha256": m0_h,
                "signature_sha256": sig,
            },
            {"id": "v1", "timestamp_ms": 1500, "content_sha256": m1_h},
        ],
        "edges": [
            {
                "parent_id": "v0",
                "child_id": "v1",
                "op": "redact_pii",
                "ingredient_binding_sha256": bind,
            }
        ],
    }
    corroboration_dag = {
        "claim_id": "incident_claim",
        "standard": "clear_and_convincing",
        "nodes": [
            {"id": "witness_a", "kind": "origin", "support_num": 4, "support_den": 5},
            {"id": "satellite_b", "kind": "origin", "support_num": 4, "support_den": 5},
            {"id": "incident_claim", "kind": "claim"},
        ],
        "edges": [
            {"src": "witness_a", "dst": "incident_claim"},
            {"src": "satellite_b", "dst": "incident_claim"},
        ],
    }
    return {
        "dossier_id": "dossier-alpha",
        "custody_dag": custody_dag,
        "media_manifest": media_manifest,
        "corroboration_dag": corroboration_dag,
    }


def test_unified_certify_dossier_white_and_rust_python_parity() -> None:
    """Unified 3-plane dossier certifies WHITE with identical Rust and Python receipts."""
    dossier = _make_valid_dossier()
    res_rust = certify_dossier(dossier, require_multi_source_for_media=True, use_rust=True)
    res_py = certify_dossier(dossier, require_multi_source_for_media=True, use_rust=False)
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["analog_hole_corroborated"] is True
    assert res_rust == res_py


def test_sci_r001_falsifiability_across_all_three_planes() -> None:
    """Popperian SCI-R001: single fault in any plane flips unified dossier from WHITE to BLACK."""
    # Plane 1 fault: tainted root without independent source -> 0% tainted leak rate
    d1 = _make_valid_dossier()
    d1["custody_dag"]["nodes"][0]["taint"] = "WARRANTLESS_INTRUSION"
    r1 = certify_dossier(d1)
    assert r1["verdict"] == "BLACK"
    assert r1["reason"].startswith("TAINT_DAG:")

    # Plane 2 fault: tampered ingredient digest -> 0% forged branch escape rate
    d2 = _make_valid_dossier()
    d2["media_manifest"]["edges"][0]["ingredient_binding_sha256"] = "0" * 64
    r2 = certify_dossier(d2)
    assert r2["verdict"] == "BLACK"
    assert r2["reason"] == "MANIFEST_LIAR:HASH_GAP"

    # Plane 3 fault: collapse 2 independent origins through 1 rumor relay -> BLACK
    d3 = _make_valid_dossier()
    d3["corroboration_dag"]["nodes"].append({"id": "rumor_hub", "kind": "relay"})
    d3["corroboration_dag"]["edges"] = [
        {"src": "witness_a", "dst": "rumor_hub"},
        {"src": "satellite_b", "dst": "rumor_hub"},
        {"src": "rumor_hub", "dst": "incident_claim"},
    ]
    r3 = certify_dossier(d3)
    assert r3["verdict"] == "BLACK"
    assert r3["reason"] == "CROSSWORD_CORROB:INSUFFICIENT_DISJOINT_PATHS"
    assert r3["vertex_cut"] == ["rumor_hub"]


def test_cli_all_seven_subcommands_rust_and_no_rust(tmp_path: Path, capsys: Any) -> None:
    """Exercise all 7 CLI subcommands with --json and --no-rust parity."""
    dossier = _make_valid_dossier()
    p_custody = tmp_path / "custody.json"
    p_manifest = tmp_path / "manifest.json"
    p_corrob = tmp_path / "corrob.json"
    p_dossier = tmp_path / "dossier.json"
    p_svg = tmp_path / "cert.svg"

    p_custody.write_text(json.dumps(dossier["custody_dag"]), encoding="utf-8")
    p_manifest.write_text(json.dumps(dossier["media_manifest"]), encoding="utf-8")
    p_corrob.write_text(json.dumps(dossier["corroboration_dag"]), encoding="utf-8")
    p_dossier.write_text(json.dumps(dossier), encoding="utf-8")

    assert cli_main(["doctor", "--json"]) == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["ok"] is True and doc_out["rust_worker_healthy"] is True

    assert cli_main(["doctor", "--no-rust", "--json"]) == 0
    doc_py = json.loads(capsys.readouterr().out)
    assert doc_py["backend_mode"] == "pure-python-fallback"

    for extra_flags in (["--json"], ["--json", "--no-rust"]):
        assert cli_main(["prove-admissibility", str(p_custody), *extra_flags]) == 0
        assert json.loads(capsys.readouterr().out)["verdict"] == "WHITE"

        assert cli_main(["compute-mincut", str(p_custody), *extra_flags]) == 0
        assert json.loads(capsys.readouterr().out)["mincut_size"] == 0

        assert cli_main(["verify-manifest", str(p_manifest), *extra_flags]) == 0
        assert json.loads(capsys.readouterr().out)["verdict"] == "WHITE"

        assert cli_main(["prove-corroboration", str(p_corrob), *extra_flags]) == 0
        assert json.loads(capsys.readouterr().out)["verdict"] == "WHITE"

        assert cli_main(["certify-dossier", str(p_dossier), *extra_flags]) == 0
        assert json.loads(capsys.readouterr().out)["verdict"] == "WHITE"

    assert (
        cli_main(
            ["render-report", str(p_dossier), "--format", "svg", "--output", str(p_svg), "--json"]
        )
        == 0
    )
    rep_out = json.loads(capsys.readouterr().out)
    assert rep_out["ok"] is True
    assert p_svg.read_text(encoding="utf-8").startswith("<svg")


def test_mcp_server_all_seven_tools_and_wire_budget() -> None:
    """Verify MCP --self-test, 7 tool schemas, and <= 8,000-char wire compaction."""
    assert len(TOOLS) == 7
    assert run_self_test() == 0

    # Force a large node-ID dossier to test wire compaction <= 8,000 chars
    dossier = _make_valid_dossier()
    dossier["custody_dag"]["nodes"][0]["taint"] = "WARRANTLESS_INTRUSION"
    for idx in range(250):
        nid = f"auxiliary_untainted_lineage_node_{idx:04d}_padding"
        dossier["custody_dag"]["nodes"].append({"id": nid, "kind": "root", "taint": "WARRANTLESS"})
        dossier["custody_dag"]["edges"].append({"src": nid, "dst": "ex1"})

    resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "custody_taint_prove_admissibility",
                "arguments": {"dag": dossier["custody_dag"]},
            },
        }
    )
    wire_text = resp["result"]["content"][0]["text"]
    assert len(wire_text) <= MAX_WIRE_CHARS
    decoded = json.loads(wire_text)
    assert decoded["verdict"] == "BLACK"


def test_mcp_unknown_method_and_unknown_tool_error_codes() -> None:
    """Verify JSON-RPC 2.0 error framing for unknown methods and unknown tool names."""
    r_method = handle_request({"jsonrpc": "2.0", "id": 7, "method": "unknown/method"})
    assert r_method["error"]["code"] == -32601

    r_tool = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        }
    )
    assert r_tool["error"]["code"] == -32000


def test_cli_black_verdict_returns_exit_code_1_and_bad_input_returns_2(
    tmp_path: Path, capsys: Any
) -> None:
    """CLI exits 1 on BLACK forensic verdict and 2 on invalid schema or missing file."""
    bad_dag = {
        "target_exhibit": "ex",
        "nodes": [
            {"id": "r0", "kind": "root", "taint": "WARRANTLESS_INTRUSION"},
            {"id": "ex", "kind": "exhibit"},
        ],
        "edges": [{"src": "r0", "dst": "ex"}],
    }
    p_bad = tmp_path / "black.json"
    p_bad.write_text(json.dumps(bad_dag), encoding="utf-8")
    assert cli_main(["prove-admissibility", str(p_bad), "--json"]) == 1
    out_black = json.loads(capsys.readouterr().out)
    assert out_black["verdict"] == "BLACK"

    assert cli_main(["prove-admissibility", str(tmp_path / "missing.json"), "--json"]) == 2
    out_err = json.loads(capsys.readouterr().out)
    assert out_err["ok"] is False


def test_cli_render_report_ascii_and_html_modes(tmp_path: Path, capsys: Any) -> None:
    """CLI render-report outputs deterministic ASCII and HTML certificates."""
    dossier = _make_valid_dossier()
    p_dossier = tmp_path / "dossier.json"
    p_dossier.write_text(json.dumps(dossier), encoding="utf-8")

    assert cli_main(["render-report", str(p_dossier), "--format", "ascii"]) == 0
    ascii_out = capsys.readouterr().out
    assert "OVERALL_VERDICT: WHITE" in ascii_out

    assert cli_main(["render-report", str(p_dossier), "--format", "html"]) == 0
    html_out = capsys.readouterr().out
    assert "<!DOCTYPE html>" in html_out
