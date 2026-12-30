"""BLUE-1: Cryptographic Capture-Manifest & Liar's-Dividend Edit-DAG Tamper-Window Verifier."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from custody_taint._graph import ancestors_of, kahn_topological_order, reachable_from_set
from custody_taint.contracts import (
    MAX_DAG_NODES,
    ct_hex_eq,
    invariant_contract,
    is_lower_hex64,
    rule_contract,
    seal_core_result,
    sha256_domain_hex,
    validate_payload_dict,
)
from custody_taint.rust_bridge import call_rust_worker

DEFAULT_ALLOWED_OPS: tuple[str, ...] = (
    "capture",
    "container_transcode",
    "lossless_crop",
    "metadata_strip_sidecar",
    "redact_pii",
)


@dataclass(frozen=True)
class _MediaNode:
    id: str
    is_capture_root: bool
    signed_attestation: bool
    timestamp_ms: int
    content_sha256: str
    signature_sha256: str
    raw_payload: str | None


@dataclass(frozen=True)
class _EditEdge:
    parent_id: str
    child_id: str
    op: str
    ingredient_binding_sha256: str
    metadata_stripped: bool
    sidecar_anchor_sha256: str


@dataclass(frozen=True)
class _ParsedManifest:
    nodes: dict[str, _MediaNode]
    edges: list[_EditEdge]
    target: str
    allowed_ops: set[str]
    trusted_sidecars: list[str]
    max_skew_ms: int


def compute_capture_leaf_sha256(payload: bytes | str) -> str:
    """Compute RFC-6962 0x00 domain-separated SHA-256 digest of raw capture bytes."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return sha256_domain_hex(0x00, raw)


def compute_ingredient_edge_sha256(parent_sha256: str, child_sha256: str, op: str) -> str:
    """Compute RFC-6962 0x01 domain-separated SHA-256 parent-child ingredient binding."""
    msg = f"{parent_sha256}:{child_sha256}:{op}".encode()
    return sha256_domain_hex(0x01, msg)


def compute_sidecar_anchor_sha256(parent_sha256: str, child_sha256: str) -> str:
    """Compute RFC-6962 0x01 domain-separated Berkeley-Protocol pre-upload sidecar anchor."""
    msg = f"sidecar:{parent_sha256}:{child_sha256}".encode()
    return sha256_domain_hex(0x01, msg)


def _to_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("integer timestamp expected")
    return val


def _parse_media_node(obj: dict[str, Any]) -> _MediaNode:
    nid = str(obj.get("id", ""))
    if not nid:
        raise ValueError("manifest node id must be non-empty")
    raw_val = obj.get("raw_payload")
    raw_str = str(raw_val) if isinstance(raw_val, str) else None
    content_sha = str(obj.get("content_sha256", ""))
    if not content_sha and raw_str is not None:
        content_sha = compute_capture_leaf_sha256(raw_str)
    return _MediaNode(
        id=nid,
        is_capture_root=bool(obj.get("is_capture_root", False)),
        signed_attestation=bool(obj.get("signed_attestation", False)),
        timestamp_ms=_to_int(obj.get("timestamp_ms"), 0),
        content_sha256=content_sha,
        signature_sha256=str(obj.get("signature_sha256", "")),
        raw_payload=raw_str,
    )


def _parse_manifest_nodes(m_obj: dict[str, Any]) -> dict[str, _MediaNode]:
    raw_nodes = m_obj.get("nodes")
    if not isinstance(raw_nodes, list) or not (1 <= len(raw_nodes) <= MAX_DAG_NODES):
        raise ValueError("manifest nodes count out of bounds")
    nodes: dict[str, _MediaNode] = {}
    for item in raw_nodes:
        if not isinstance(item, dict):
            raise ValueError("manifest node must be object")
        node = _parse_media_node(item)
        if node.id in nodes:
            raise ValueError("duplicate manifest node id")
        nodes[node.id] = node
    return nodes


def _resolve_manifest_options(
    m_obj: dict[str, Any],
    allowed_override: Sequence[str] | None,
    sidecars_override: Sequence[str] | None,
    skew_override: int | None,
) -> tuple[set[str], list[str], int]:
    raw_ops = allowed_override if allowed_override is not None else m_obj.get("allowed_ops")
    allowed = {str(x) for x in raw_ops} if raw_ops is not None else set(DEFAULT_ALLOWED_OPS)
    raw_sc = (
        sidecars_override
        if sidecars_override is not None
        else m_obj.get("trusted_sidecar_anchors")
    )
    sidecars = [str(x) for x in raw_sc] if raw_sc is not None else []
    skew = skew_override if skew_override is not None else _to_int(m_obj.get("max_skew_ms"), 0)
    if skew < 0:
        raise ValueError("max_skew_ms must be >= 0")
    return allowed, sidecars, skew


def _parse_manifest(
    manifest: dict[str, Any],
    target_override: str | None,
    allowed_override: Sequence[str] | None,
    sidecars_override: Sequence[str] | None,
    skew_override: int | None,
) -> _ParsedManifest:
    inner = manifest.get("manifest")
    m_obj = inner if isinstance(inner, dict) else manifest
    nodes = _parse_manifest_nodes(m_obj)
    edges = _parse_manifest_edges(m_obj, nodes)
    t_raw = target_override if target_override is not None else manifest.get("target_exhibit")
    target = str(t_raw if t_raw is not None else m_obj.get("target_exhibit", ""))
    if target not in nodes:
        raise ValueError("target_exhibit missing from manifest")
    allowed, sidecars, skew = _resolve_manifest_options(
        m_obj, allowed_override, sidecars_override, skew_override
    )
    return _ParsedManifest(nodes, edges, target, allowed, sidecars, skew)


def _parse_manifest_edges(
    m_obj: dict[str, Any],
    nodes: dict[str, _MediaNode],
) -> list[_EditEdge]:
    edges: list[_EditEdge] = []
    for item in m_obj.get("edges", []) or []:
        if not isinstance(item, dict):
            raise ValueError("manifest edge must be object")
        parent_id = str(item.get("parent_id") or item.get("src", ""))
        child_id = str(item.get("child_id") or item.get("dst", ""))
        if parent_id not in nodes or child_id not in nodes:
            raise ValueError("manifest edge endpoint missing")
        edges.append(
            _EditEdge(
                parent_id=parent_id,
                child_id=child_id,
                op=str(item.get("op", "")),
                ingredient_binding_sha256=str(item.get("ingredient_binding_sha256", "")),
                metadata_stripped=bool(item.get("metadata_stripped", False)),
                sidecar_anchor_sha256=str(item.get("sidecar_anchor_sha256", "")),
            )
        )
    edges.sort(key=lambda e: (e.parent_id, e.child_id, e.op))
    return edges


def _check_root_violations(root: _MediaNode) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if (
        not is_lower_hex64(root.content_sha256)
        or root.raw_payload is not None
        and not ct_hex_eq(root.content_sha256, compute_capture_leaf_sha256(root.raw_payload))
    ):
        out.append(("<root>", root.id, "HASH_GAP"))
    if (
        not root.is_capture_root
        or not root.signed_attestation
        or not is_lower_hex64(root.signature_sha256)
    ):
        out.append(("<unanchored>", root.id, "UNANCHORED_HOP"))
    return out


def _check_edge_violations(
    edge: _EditEdge,
    parent: _MediaNode,
    child: _MediaNode,
    pm: _ParsedManifest,
) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if child.timestamp_ms + pm.max_skew_ms < parent.timestamp_ms:
        out.append((edge.parent_id, edge.child_id, "CLOCK_INVERSION"))
    if edge.op not in pm.allowed_ops:
        out.append((edge.parent_id, edge.child_id, "FORBIDDEN_GENERATIVE_OP"))
    if not is_lower_hex64(parent.content_sha256) or not is_lower_hex64(child.content_sha256):
        out.append((edge.parent_id, edge.child_id, "HASH_GAP"))
        return out
    out.extend(_check_edge_hash_or_sidecar(edge, parent, child, pm.trusted_sidecars))
    return out


def _check_edge_hash_or_sidecar(
    edge: _EditEdge,
    parent: _MediaNode,
    child: _MediaNode,
    trusted_sidecars: list[str],
) -> list[tuple[str, str, str]]:
    if edge.metadata_stripped:
        expected = compute_sidecar_anchor_sha256(parent.content_sha256, child.content_sha256)
        ok = (
            is_lower_hex64(edge.sidecar_anchor_sha256)
            and ct_hex_eq(edge.sidecar_anchor_sha256, expected)
            and any(ct_hex_eq(edge.sidecar_anchor_sha256, anchor) for anchor in trusted_sidecars)
        )
        return [] if ok else [(edge.parent_id, edge.child_id, "UNANCHORED_HOP")]
    if not edge.ingredient_binding_sha256:
        return [(edge.parent_id, edge.child_id, "UNANCHORED_HOP")]
    expected_bind = compute_ingredient_edge_sha256(
        parent.content_sha256, child.content_sha256, edge.op
    )
    valid_bind = is_lower_hex64(edge.ingredient_binding_sha256) and ct_hex_eq(
        edge.ingredient_binding_sha256, expected_bind
    )
    return [] if valid_bind else [(edge.parent_id, edge.child_id, "HASH_GAP")]


def _verify_manifest_py(
    manifest: dict[str, Any],
    target_exhibit: str | None,
    allowed_ops: Sequence[str] | None,
    trusted_sidecar_anchors: Sequence[str] | None,
    max_skew_ms: int | None,
) -> dict[str, Any]:
    pm = _parse_manifest(
        manifest, target_exhibit, allowed_ops, trusted_sidecar_anchors, max_skew_ms
    )
    pair_edges = [(e.parent_id, e.child_id) for e in pm.edges]
    if kahn_topological_order(set(pm.nodes), pair_edges) is None:
        win = ["<cycle>", pm.target, "HASH_GAP"]
        return seal_core_result(
            {
                "corroboration_label": "SINGLE_CAPTURE_ROOT_REQUIRES_CORROBORATION",
                "distinct_capture_roots": [],
                "primary_tamper_window": win,
                "provenance_scope": "CRYPTOGRAPHIC_MANIFEST_CONTINUITY",
                "reason": "CYCLIC_MANIFEST_DAG",
                "requires_external_corroboration": True,
                "tamper_windows": [win],
                "target_exhibit": pm.target,
                "verdict": "BLACK",
                "verified_prefix_nodes": [],
            }
        )
    anc = ancestors_of(pm.target, pair_edges)
    in_deg = {nid: 0 for nid in anc}
    for u, v in pair_edges:
        if u in anc and v in anc:
            in_deg[v] += 1
    roots = sorted(nid for nid, deg in in_deg.items() if deg == 0)
    windows: set[tuple[str, str, str]] = set()
    valid_roots: set[str] = set()
    for rid in roots:
        r_viols = _check_root_violations(pm.nodes[rid])
        if not r_viols:
            valid_roots.add(rid)
        else:
            windows.update(r_viols)
    clean_edges, tainted_children = _evaluate_anc_edges(pm, anc, windows)
    bad_cone = reachable_from_set(tainted_children, anc, pair_edges)
    verified_prefix = sorted(reachable_from_set(valid_roots, anc - bad_cone, clean_edges))
    return _assemble_manifest_result(
        pm.target, sorted(windows), sorted(valid_roots), verified_prefix
    )


def _evaluate_anc_edges(
    pm: _ParsedManifest,
    anc: set[str],
    windows: set[tuple[str, str, str]],
) -> tuple[list[tuple[str, str]], set[str]]:
    clean_edges: list[tuple[str, str]] = []
    tainted_children: set[str] = set()
    for edge in pm.edges:
        if edge.parent_id in anc and edge.child_id in anc:
            viols = _check_edge_violations(
                edge, pm.nodes[edge.parent_id], pm.nodes[edge.child_id], pm
            )
            if not viols:
                clean_edges.append((edge.parent_id, edge.child_id))
            else:
                tainted_children.add(edge.child_id)
                windows.update(viols)
    return clean_edges, tainted_children


def _assemble_manifest_result(
    target: str,
    win_list: list[tuple[str, str, str]],
    valid_roots: list[str],
    verified_prefix: list[str],
) -> dict[str, Any]:
    req_corrob = len(valid_roots) < 2
    label = (
        "SINGLE_CAPTURE_ROOT_REQUIRES_CORROBORATION"
        if req_corrob
        else "MULTI_CAPTURE_ROOT_ATTESTED"
    )
    win_json = [[p, c, r] for p, c, r in win_list]
    if not win_json:
        verdict = "WHITE"
        reason = "MANIFEST_PROVENANCE_VERIFIED"
        primary: list[str] | None = None
    else:
        verdict = "BLACK"
        reason = win_json[0][2]
        primary = win_json[0]
    return seal_core_result(
        {
            "corroboration_label": label,
            "distinct_capture_roots": valid_roots,
            "primary_tamper_window": primary,
            "provenance_scope": "CRYPTOGRAPHIC_MANIFEST_CONTINUITY",
            "reason": reason,
            "requires_external_corroboration": req_corrob,
            "tamper_windows": win_json,
            "target_exhibit": target,
            "verdict": verdict,
            "verified_prefix_nodes": verified_prefix,
        }
    )


@rule_contract(allow_ops=DEFAULT_ALLOWED_OPS)
@invariant_contract(monotonic_timestamps=True, max_skew_ms=0)
def verify_manifest(
    manifest: dict[str, Any],
    *,
    target_exhibit: str | None = None,
    allowed_ops: Sequence[str] | None = None,
    trusted_sidecar_anchors: Sequence[str] | None = None,
    max_skew_ms: int | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Verify C2PA-style capture-manifest Edit-DAG continuity and anti-Liar's-Dividend rules."""
    validate_payload_dict(manifest, label="media_manifest")
    if use_rust:
        req: dict[str, Any] = {"cmd": "verify_manifest", "manifest": manifest}
        if target_exhibit is not None:
            req["target_exhibit"] = target_exhibit
        if allowed_ops is not None:
            req["allowed_ops"] = list(allowed_ops)
        if trusted_sidecar_anchors is not None:
            req["trusted_sidecar_anchors"] = list(trusted_sidecar_anchors)
        if max_skew_ms is not None:
            req["max_skew_ms"] = max_skew_ms
        rust_res = call_rust_worker(req)
        if rust_res is not None:
            return rust_res
    return _verify_manifest_py(
        manifest, target_exhibit, allowed_ops, trusted_sidecar_anchors, max_skew_ms
    )


@invariant_contract("verdict == 'WHITE' or primary_tamper_window is not None")
def isolate_tamper_window(
    manifest: dict[str, Any],
    *,
    target_exhibit: str | None = None,
    allowed_ops: Sequence[str] | None = None,
    trusted_sidecar_anchors: Sequence[str] | None = None,
    max_skew_ms: int | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Isolate exact tamper-window edge tuples and verified pre-upload prefix nodes."""
    return verify_manifest(
        manifest,
        target_exhibit=target_exhibit,
        allowed_ops=allowed_ops,
        trusted_sidecar_anchors=trusted_sidecar_anchors,
        max_skew_ms=max_skew_ms,
        use_rust=use_rust,
    )
