"""CLI entrypoint for custody-taint."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from custody_taint.contracts import MAX_STDIN_BYTES, sanitize_text_fail_closed
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import verify_manifest
from custody_taint.pipeline import certify_dossier
from custody_taint.report import render_certificate
from custody_taint.rust_bridge import find_worker_binary, ping_rust_worker
from custody_taint.taint_dag import compute_taint_mincut, prove_admissibility


def _read_bounded_json(path_str: str) -> dict[str, Any]:
    if path_str == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw_bytes) > MAX_STDIN_BYTES:
            raise ValueError(f"PAYLOAD_TOO_LARGE: stdin exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(raw_bytes.decode("utf-8"), label="stdin")
    else:
        path = Path(path_str)
        if path.stat().st_size > MAX_STDIN_BYTES:
            raise ValueError(f"PAYLOAD_TOO_LARGE: {path} exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(path.read_text(encoding="utf-8"), label=str(path))
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object")
    return data


def _add_common_flags(sub_p: argparse.ArgumentParser) -> None:
    sub_p.add_argument("--json", action="store_true", dest="as_json")
    sub_p.add_argument("--no-rust", action="store_true")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="custody-taint",
        description=(
            "Evidentiary provenance prover: exclusionary taint min-cut, "
            "C2PA-style edit-DAG verifier, and Menger corroboration engine."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_adm = sub.add_parser("prove-admissibility", help="Prove custody SHA-256 and taint rules.")
    p_adm.add_argument("input_json", help="Path to custody DAG JSON or '-' for stdin.")
    p_adm.add_argument("--target-exhibit", default=None)
    p_adm.add_argument("--policy-profile", default=None)
    _add_common_flags(p_adm)

    p_cut = sub.add_parser("compute-mincut", help="Compute lexicographic taint-dominator min-cut.")
    p_cut.add_argument("input_json", help="Path to custody DAG JSON or '-' for stdin.")
    p_cut.add_argument("--target-exhibit", default=None)
    _add_common_flags(p_cut)

    p_man = sub.add_parser("verify-manifest", help="Verify capture-manifest Edit-DAG continuity.")
    p_man.add_argument("input_json", help="Path to media manifest JSON or '-' for stdin.")
    p_man.add_argument("--target-exhibit", default=None)
    p_man.add_argument("--max-skew-ms", type=int, default=None)
    _add_common_flags(p_man)

    p_cor = sub.add_parser("prove-corroboration", help="Prove vertex-disjoint Menger warrant.")
    p_cor.add_argument("input_json", help="Path to corroboration DAG JSON or '-' for stdin.")
    p_cor.add_argument("--claim-id", default=None)
    p_cor.add_argument("--standard", default=None)
    _add_common_flags(p_cor)

    p_cert = sub.add_parser("certify-dossier", help="Run unified 3-plane dossier certification.")
    p_cert.add_argument("input_json", help="Path to unified dossier JSON or '-' for stdin.")
    p_cert.add_argument("--require-multi-source-for-media", action="store_true")
    _add_common_flags(p_cert)

    p_rep = sub.add_parser("render-report", help="Render monochrome B/W forensic certificate.")
    p_rep.add_argument("input_json", help="Path to verdict or dossier JSON, or '-' for stdin.")
    p_rep.add_argument("--format", choices=("ascii", "svg", "html"), default="ascii")
    p_rep.add_argument("--output", default=None)
    _add_common_flags(p_rep)

    p_doc = sub.add_parser("doctor", help="Check Python runtime and Pure Safe Rust worker health.")
    _add_common_flags(p_doc)
    return parser


def run_doctor(*, use_rust: bool = True) -> dict[str, Any]:
    """Return runtime and Pure Safe Rust worker health status."""
    worker = find_worker_binary() if use_rust else None
    ping = ping_rust_worker() if (use_rust and worker is not None) else None
    ver = sys.version_info
    return {
        "backend_mode": "pure-safe-rust" if (ping and ping.get("ok")) else "pure-python-fallback",
        "ok": True,
        "python_version": f"{ver.major}.{ver.minor}.{ver.micro}",
        "rust_worker_healthy": bool(ping and ping.get("ok")),
        "rust_worker_path": str(worker) if worker else None,
        "version": "0.1.0",
    }


def _dispatch(args: argparse.Namespace) -> tuple[dict[str, Any], str | None]:
    use_rust = not bool(getattr(args, "no_rust", False))
    cmd = str(args.command)
    if cmd == "doctor":
        return run_doctor(use_rust=use_rust), None
    payload = _read_bounded_json(str(args.input_json))
    if cmd == "prove-admissibility":
        res = prove_admissibility(
            payload,
            target_exhibit=args.target_exhibit,
            policy_profile=args.policy_profile,
            use_rust=use_rust,
        )
        return res, None
    if cmd == "compute-mincut":
        return compute_taint_mincut(
            payload, target_exhibit=args.target_exhibit, use_rust=use_rust
        ), None
    if cmd == "verify-manifest":
        return verify_manifest(
            payload,
            target_exhibit=args.target_exhibit,
            max_skew_ms=args.max_skew_ms,
            use_rust=use_rust,
        ), None
    if cmd == "prove-corroboration":
        return prove_corroboration(
            payload,
            claim_id=args.claim_id,
            standard=args.standard,
            use_rust=use_rust,
        ), None
    if cmd == "certify-dossier":
        req_multi = True if args.require_multi_source_for_media else None
        return certify_dossier(
            payload, require_multi_source_for_media=req_multi, use_rust=use_rust
        ), None
    return _dispatch_render_report(payload, args, use_rust=use_rust)


def _dispatch_render_report(
    payload: dict[str, Any],
    args: argparse.Namespace,
    *,
    use_rust: bool,
) -> tuple[dict[str, Any], str | None]:
    cert_input = (
        certify_dossier(payload, use_rust=use_rust)
        if ("custody_dag" in payload and "verdict" not in payload)
        else payload
    )
    rendered = render_certificate(cert_input, fmt=str(args.format))
    if args.output:
        Path(str(args.output)).write_text(rendered, encoding="utf-8")
    summary = {
        "format": str(args.format),
        "ok": True,
        "output_path": str(args.output) if args.output else None,
        "receipt_sha256": cert_input.get("receipt_sha256"),
        "rendered": rendered,
        "verdict": cert_input.get("verdict", "BLACK"),
    }
    return summary, (None if args.as_json else rendered)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for custody-taint."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        result, raw_text = _dispatch(args)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc), "ok": False}, sort_keys=True))
        return 2
    if raw_text is not None:
        print(raw_text)
    else:
        print(json.dumps(result, sort_keys=True))
    verdict = result.get("verdict")
    if verdict is not None and verdict != "WHITE" and args.command != "render-report":
        return 1
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
