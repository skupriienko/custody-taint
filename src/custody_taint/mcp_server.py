"""Stdio JSON-RPC 2.0 MCP server for custody-taint."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from typing import Any

from custody_taint.cli import run_doctor
from custody_taint.contracts import (
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    sanitize_text_fail_closed,
    sha256_text,
)
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import (
    compute_capture_leaf_sha256,
    compute_ingredient_edge_sha256,
    isolate_tamper_window,
    verify_manifest,
)
from custody_taint.pipeline import certify_dossier
from custody_taint.taint_dag import (
    compute_custody_link_sha256,
    compute_taint_mincut,
    prove_admissibility,
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "custody_taint_prove_admissibility",
        "description": (
            "Prove Berkeley-Protocol SHA-256 chain-of-custody continuity and "
            "exclusionary-taint admissibility with Gafgen fundamental-rights bar."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dag": {"type": "object"},
                "target_exhibit": {"type": "string"},
                "policy_profile": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["dag"],
        },
    },
    {
        "name": "custody_taint_compute_taint_mincut",
        "description": "Compute lexicographically minimal taint-dominator vertex cut C*.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dag": {"type": "object"},
                "target_exhibit": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["dag"],
        },
    },
    {
        "name": "custody_taint_verify_manifest",
        "description": (
            "Verify C2PA-style capture-manifest Edit-DAG RFC-6962 0x00/0x01 hashes, "
            "monotonic timestamps, and non-generative operations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "target_exhibit": {"type": "string"},
                "allowed_ops": {"type": "array", "items": {"type": "string"}},
                "trusted_sidecar_anchors": {"type": "array", "items": {"type": "string"}},
                "max_skew_ms": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "custody_taint_isolate_tamper_window",
        "description": (
            "Isolate exact tamper-window edge tuples (HASH_GAP, CLOCK_INVERSION, "
            "FORBIDDEN_GENERATIVE_OP, UNANCHORED_HOP) and verified prefix nodes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "target_exhibit": {"type": "string"},
                "trusted_sidecar_anchors": {"type": "array", "items": {"type": "string"}},
                "max_skew_ms": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "custody_taint_prove_corroboration",
        "description": (
            "Prove Menger node-split vertex-disjoint independent corroboration "
            "and exact rational Haack Foundherentist warrant across legal standards."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "dag": {"type": "object"},
                "claim_id": {"type": "string"},
                "standard": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["dag"],
        },
    },
    {
        "name": "custody_taint_certify_dossier",
        "description": "Certify a unified 3-plane evidentiary dossier (GREEN + BLUE-1 + BLUE-2).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dossier": {"type": "object"},
                "require_multi_source_for_media": {"type": "boolean"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["dossier"],
        },
    },
    {
        "name": "custody_taint_doctor",
        "description": "Report Python runtime and Pure Safe Rust worker health.",
        "inputSchema": {
            "type": "object",
            "properties": {"use_rust": {"type": "boolean"}},
        },
    },
]


def _compact_wire_payload(data: dict[str, Any]) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) <= MAX_WIRE_CHARS:
        return encoded
    summary: dict[str, Any] = {
        "ok": data.get("ok", True),
        "primary_tamper_window": data.get("primary_tamper_window"),
        "reason": data.get("reason"),
        "receipt_sha256": data.get("receipt_sha256"),
        "taint_mincut": list(data.get("taint_mincut", []))[:16],
        "truncated": True,
        "verdict": data.get("verdict"),
        "vertex_cut": list(data.get("vertex_cut", []))[:16],
        "warrant_ratio": data.get("warrant_ratio"),
    }
    return json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _tool_prove_admissibility(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_admissibility(
        dict(args["dag"]),
        target_exhibit=args.get("target_exhibit"),
        policy_profile=args.get("policy_profile"),
        use_rust=use_rust,
    )


def _tool_compute_mincut(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return compute_taint_mincut(
        dict(args["dag"]),
        target_exhibit=args.get("target_exhibit"),
        use_rust=use_rust,
    )


def _tool_verify_manifest(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return verify_manifest(
        dict(args["manifest"]),
        target_exhibit=args.get("target_exhibit"),
        allowed_ops=args.get("allowed_ops"),
        trusted_sidecar_anchors=args.get("trusted_sidecar_anchors"),
        max_skew_ms=args.get("max_skew_ms"),
        use_rust=use_rust,
    )


def _tool_isolate_window(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return isolate_tamper_window(
        dict(args["manifest"]),
        target_exhibit=args.get("target_exhibit"),
        trusted_sidecar_anchors=args.get("trusted_sidecar_anchors"),
        max_skew_ms=args.get("max_skew_ms"),
        use_rust=use_rust,
    )


def _tool_prove_corrob(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_corroboration(
        dict(args["dag"]),
        claim_id=args.get("claim_id"),
        standard=args.get("standard"),
        use_rust=use_rust,
    )


def _tool_certify_dossier(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return certify_dossier(
        dict(args["dossier"]),
        require_multi_source_for_media=args.get("require_multi_source_for_media"),
        use_rust=use_rust,
    )


def _tool_doctor(_args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return run_doctor(use_rust=use_rust)


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any], bool], dict[str, Any]]] = {
    "custody_taint_prove_admissibility": _tool_prove_admissibility,
    "custody_taint_compute_taint_mincut": _tool_compute_mincut,
    "custody_taint_verify_manifest": _tool_verify_manifest,
    "custody_taint_isolate_tamper_window": _tool_isolate_window,
    "custody_taint_prove_corroboration": _tool_prove_corrob,
    "custody_taint_certify_dossier": _tool_certify_dossier,
    "custody_taint_doctor": _tool_doctor,
}


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "custody-taint", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        return _handle_tool_call(req_id, req.get("params") or {})
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _handle_tool_call(req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    tool_name = str(params.get("name", ""))
    tool_args = dict(params.get("arguments") or {})
    handler = _TOOL_HANDLERS.get(tool_name)
    if handler is None:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32000, "message": f"Unknown tool: {tool_name}"},
        }
    try:
        res = handler(tool_args, bool(tool_args.get("use_rust", True)))
        wire = _compact_wire_payload(res)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": wire}]},
        }
    except (ValueError, KeyError, FileNotFoundError, TypeError) as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def _build_self_test_fixtures() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    h_r = sha256_text("root-evidence")
    h_e = sha256_text("exhibit-evidence")
    link = compute_custody_link_sha256("r0", "e0", h_r, "archivist")
    custody_dag = {
        "target_exhibit": "e0",
        "nodes": [
            {"id": "r0", "kind": "root", "taint": "NONE", "payload_sha256": h_r},
            {"id": "e0", "kind": "exhibit", "taint": "NONE", "payload_sha256": h_e},
        ],
        "edges": [{"src": "r0", "dst": "e0", "custodian": "archivist", "custody_sha256": link}],
    }
    c0_h = compute_capture_leaf_sha256(b"raw-sensor-bytes")
    c1_h = compute_capture_leaf_sha256(b"cropped-bytes")
    sig_h = sha256_text("sensor-key-sig")
    bind_h = compute_ingredient_edge_sha256(c0_h, c1_h, "lossless_crop")
    manifest = {
        "target_exhibit": "m1",
        "nodes": [
            {
                "id": "m0",
                "is_capture_root": True,
                "signed_attestation": True,
                "timestamp_ms": 100,
                "content_sha256": c0_h,
                "signature_sha256": sig_h,
            },
            {"id": "m1", "timestamp_ms": 200, "content_sha256": c1_h},
        ],
        "edges": [
            {
                "parent_id": "m0",
                "child_id": "m1",
                "op": "lossless_crop",
                "ingredient_binding_sha256": bind_h,
            }
        ],
    }
    corrob_dag = {
        "claim_id": "c",
        "standard": "clear_and_convincing",
        "nodes": [
            {"id": "s1", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "s2", "kind": "origin", "support_num": 3, "support_den": 4},
            {"id": "c", "kind": "claim"},
        ],
        "edges": [{"src": "s1", "dst": "c"}, {"src": "s2", "dst": "c"}],
    }
    return custody_dag, manifest, corrob_dag


def run_self_test() -> int:
    """Verify initialize, tools/list, and all 7 MCP tools within <= 8,000-char wire budget."""
    init_r = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    list_r = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = list_r["result"]["tools"]
    custody_dag, manifest, corrob_dag = _build_self_test_fixtures()
    dossier = {
        "dossier_id": "selftest-001",
        "custody_dag": custody_dag,
        "media_manifest": manifest,
        "corroboration_dag": corrob_dag,
    }
    calls: list[tuple[str, dict[str, Any]]] = [
        ("custody_taint_prove_admissibility", {"dag": custody_dag}),
        ("custody_taint_compute_taint_mincut", {"dag": custody_dag}),
        ("custody_taint_verify_manifest", {"manifest": manifest}),
        ("custody_taint_isolate_tamper_window", {"manifest": manifest}),
        ("custody_taint_prove_corroboration", {"dag": corrob_dag}),
        ("custody_taint_certify_dossier", {"dossier": dossier}),
        ("custody_taint_doctor", {}),
    ]
    all_ok = init_r["result"]["serverInfo"]["name"] == "custody-taint" and len(tools) == 7
    for idx, (tool_name, tool_args) in enumerate(calls, start=3):
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }
        )
        wire_text = resp["result"]["content"][0]["text"]
        decoded = json.loads(wire_text)
        all_ok = all_ok and (len(wire_text) <= MAX_WIRE_CHARS) and bool(decoded.get("ok"))
    print(json.dumps({"ok": all_ok, "tools": len(tools)}, sort_keys=True))
    return 0 if all_ok else 1


def serve_stdio() -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP requests over stdio with 4 MiB guard."""
    while True:
        raw_line = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIN_BYTES:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "TOO_LARGE"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        try:
            stripped = sanitize_text_fail_closed(
                raw_line.decode("utf-8"), label="mcp_stdin"
            ).strip()
            if not stripped:
                continue
            resp = handle_request(json.loads(stripped))
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for custody-taint-mcp."""
    parser = argparse.ArgumentParser(prog="custody-taint-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
