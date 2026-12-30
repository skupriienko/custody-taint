"""Unified forensic dossier certification pipeline chaining GREEN + BLUE-1 + BLUE-2."""

from __future__ import annotations

from typing import Any

from custody_taint.contracts import (
    invariant_contract,
    rule_contract,
    seal_core_result,
    validate_payload_dict,
)
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.manifest_liar import verify_manifest
from custody_taint.taint_dag import prove_admissibility


def _decide_pipeline_verdict(
    taint_res: dict[str, Any],
    manifest_res: dict[str, Any],
    corrob_res: dict[str, Any],
    *,
    require_multi_source_for_media: bool,
) -> tuple[str, str, bool]:
    disjoint_k = int(corrob_res.get("disjoint_paths", 0))
    needs_corrob = bool(manifest_res.get("requires_external_corroboration", True))
    analog_hole_corroborated = (not needs_corrob) or (disjoint_k >= 2)

    if taint_res.get("verdict") != "WHITE":
        return "BLACK", f"TAINT_DAG:{taint_res.get('reason')}", analog_hole_corroborated
    if manifest_res.get("verdict") != "WHITE":
        return "BLACK", f"MANIFEST_LIAR:{manifest_res.get('reason')}", analog_hole_corroborated
    if corrob_res.get("verdict") != "WHITE":
        return "BLACK", f"CROSSWORD_CORROB:{corrob_res.get('reason')}", analog_hole_corroborated
    if require_multi_source_for_media and not analog_hole_corroborated:
        return "BLACK", "SINGLE_ROOT_MEDIA_UNCORROBORATED", analog_hole_corroborated
    return "WHITE", "DOSSIER_CERTIFIED", analog_hole_corroborated


@invariant_contract("verdict in ('WHITE', 'BLACK')")
@rule_contract(
    "WHITE iff taint_dag == WHITE and manifest_liar == WHITE and crossword_corrob == WHITE"
)
def certify_dossier(
    dossier: dict[str, Any],
    *,
    require_multi_source_for_media: bool | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Certify a 3-plane evidentiary dossier across taint, manifest, and Menger flow."""
    validate_payload_dict(dossier, label="dossier")
    dossier_id = str(dossier.get("dossier_id", "dossier-001"))
    custody_dag = dossier.get("custody_dag")
    media_manifest = dossier.get("media_manifest")
    corroboration_dag = dossier.get("corroboration_dag")
    if not isinstance(custody_dag, dict):
        raise ValueError("dossier missing custody_dag object")
    if not isinstance(media_manifest, dict):
        raise ValueError("dossier missing media_manifest object")
    if not isinstance(corroboration_dag, dict):
        raise ValueError("dossier missing corroboration_dag object")

    strict_media = (
        require_multi_source_for_media
        if require_multi_source_for_media is not None
        else bool(dossier.get("require_multi_source_for_media", False))
    )

    taint_res = prove_admissibility(custody_dag, use_rust=use_rust)
    manifest_res = verify_manifest(media_manifest, use_rust=use_rust)
    corrob_res = prove_corroboration(corroboration_dag, use_rust=use_rust)

    verdict, reason, analog_ok = _decide_pipeline_verdict(
        taint_res,
        manifest_res,
        corrob_res,
        require_multi_source_for_media=strict_media,
    )
    core: dict[str, Any] = {
        "analog_hole_corroborated": analog_ok,
        "dossier_id": dossier_id,
        "planes": {
            "crossword_corrob": corrob_res,
            "manifest_liar": manifest_res,
            "taint_dag": taint_res,
        },
        "reason": reason,
        "tamper_windows": manifest_res.get("tamper_windows", []),
        "taint_mincut": taint_res.get("taint_mincut", []),
        "verdict": verdict,
        "vertex_cut": corrob_res.get("vertex_cut", []),
        "warrant_ratio": corrob_res.get("warrant_ratio", "0/1"),
    }
    return seal_core_result(core)
