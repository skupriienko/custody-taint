"""BLUE-2: Susan Haack Foundherentist Vertex-Disjoint Corroboration & Rational Prover."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from custody_taint._graph import ancestors_of, kahn_topological_order, min_lex_vertex_cut
from custody_taint.contracts import (
    MAX_DAG_NODES,
    invariant_contract,
    rule_contract,
    seal_core_result,
    validate_payload_dict,
)
from custody_taint.rust_bridge import call_rust_worker

_I128_MAX = (1 << 127) - 1

PROOF_STANDARDS: dict[str, tuple[int, Fraction, bool]] = {
    "preponderance": (1, Fraction(1, 2), True),
    "clear_and_convincing": (2, Fraction(3, 4), False),
    "beyond_reasonable_doubt": (3, Fraction(19, 20), False),
}


@dataclass(frozen=True)
class _CorrobNode:
    id: str
    kind: str
    clue_warrant: Fraction


@dataclass(frozen=True)
class _ParsedCorrob:
    nodes: dict[str, _CorrobNode]
    edges: list[tuple[str, str]]
    claim_id: str
    standard: str
    k_required: int
    threshold: Fraction
    strict_gt: bool
    comprehensiveness: Fraction
    active_rebuttals: int


def _fmt_rat(val: Fraction) -> str:
    return f"{val.numerator}/{val.denominator}"


def _checked_unit_rat(num: int, den: int) -> Fraction:
    if den <= 0:
        raise ValueError("denominator must be > 0")
    if num < 0 or num > den:
        raise ValueError("probability ratio must lie in [0, 1]")
    res = Fraction(num, den)
    if res.numerator > _I128_MAX or res.denominator > _I128_MAX:
        raise ValueError("RATIONAL_ARITHMETIC_OVERFLOW")
    return res


def _checked_mul(lhs: Fraction, rhs: Fraction) -> Fraction:
    res = lhs * rhs
    if res.numerator > _I128_MAX or res.denominator > _I128_MAX:
        raise ValueError("RATIONAL_ARITHMETIC_OVERFLOW")
    return res


def _req_int(val: Any, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("integer ratio component expected")
    return val


def _parse_corrob_node(obj: dict[str, Any]) -> _CorrobNode:
    nid = str(obj.get("id", ""))
    if not nid:
        raise ValueError("corroboration node id must be non-empty")
    sup = _checked_unit_rat(
        _req_int(obj.get("support_num"), 4), _req_int(obj.get("support_den"), 5)
    )
    sec = _checked_unit_rat(
        _req_int(obj.get("security_num"), 1), _req_int(obj.get("security_den"), 1)
    )
    return _CorrobNode(
        id=nid,
        kind=str(obj.get("kind", "relay")).lower(),
        clue_warrant=_checked_mul(sup, sec),
    )


def _parse_corrob_nodes(c_obj: dict[str, Any]) -> dict[str, _CorrobNode]:
    raw_nodes = c_obj.get("nodes")
    if not isinstance(raw_nodes, list) or not (1 <= len(raw_nodes) <= MAX_DAG_NODES):
        raise ValueError("corroboration nodes count out of bounds")
    nodes: dict[str, _CorrobNode] = {}
    for item in raw_nodes:
        if not isinstance(item, dict):
            raise ValueError("corroboration node must be object")
        node = _parse_corrob_node(item)
        if node.id in nodes:
            raise ValueError("duplicate corroboration node id")
        nodes[node.id] = node
    return nodes


def _resolve_field_str(
    override: str | None,
    outer: dict[str, Any],
    inner: dict[str, Any],
    key: str,
    default: str = "",
) -> str:
    if override is not None:
        return override
    val = outer.get(key)
    if val is not None:
        return str(val)
    return str(inner.get(key, default))


def _parse_corrob(
    dag: dict[str, Any],
    claim_override: str | None,
    standard_override: str | None,
) -> _ParsedCorrob:
    inner = dag.get("dag")
    c_obj = inner if isinstance(inner, dict) else dag
    nodes = _parse_corrob_nodes(c_obj)
    edges = _parse_corrob_edges(c_obj, nodes)
    claim_id = _resolve_field_str(claim_override, dag, c_obj, "claim_id")
    if claim_id not in nodes:
        raise ValueError("claim_id missing from corroboration nodes")
    std_raw = (
        _resolve_field_str(standard_override, dag, c_obj, "standard", "clear_and_convincing")
        .strip()
        .lower()
    )
    if std_raw not in PROOF_STANDARDS:
        raise ValueError(f"unsupported proof standard: {std_raw}")
    k_req, thresh, strict_gt = PROOF_STANDARDS[std_raw]
    comp = _parse_comprehensiveness(dag, c_obj)
    active_rebs = _count_active_rebuttals(dag, c_obj)
    return _ParsedCorrob(
        nodes, edges, claim_id, std_raw, k_req, thresh, strict_gt, comp, active_rebs
    )


def _parse_corrob_edges(
    c_obj: dict[str, Any],
    nodes: dict[str, _CorrobNode],
) -> list[tuple[str, str]]:
    edge_set: set[tuple[str, str]] = set()
    for item in c_obj.get("edges", []) or []:
        if not isinstance(item, dict):
            raise ValueError("edge must be object")
        src = str(item.get("src", ""))
        dst = str(item.get("dst", ""))
        if src not in nodes or dst not in nodes:
            raise ValueError("edge endpoint missing from corroboration nodes")
        edge_set.add((src, dst))
    return sorted(edge_set)


def _parse_comprehensiveness(dag: dict[str, Any], c_obj: dict[str, Any]) -> Fraction:
    comp_obj = c_obj.get("comprehensiveness") or dag.get("comprehensiveness")
    if isinstance(comp_obj, dict):
        return _checked_unit_rat(_req_int(comp_obj.get("num"), 1), _req_int(comp_obj.get("den"), 1))
    return _checked_unit_rat(
        _req_int(c_obj.get("comprehensiveness_num"), 1),
        _req_int(c_obj.get("comprehensiveness_den"), 1),
    )


def _count_active_rebuttals(dag: dict[str, Any], c_obj: dict[str, Any]) -> int:
    rebs = c_obj.get("rebuttals") if "rebuttals" in c_obj else dag.get("rebuttals", [])
    if not isinstance(rebs, list):
        return 0
    return sum(
        1 for item in rebs if isinstance(item, dict) and not bool(item.get("defeated", False))
    )


def _compute_warrant(
    origins: list[str],
    nodes: dict[str, _CorrobNode],
    disjoint_k: int,
    comprehensiveness: Fraction,
) -> Fraction:
    if disjoint_k <= 0 or not origins:
        return Fraction(0, 1)
    clues = sorted((nodes[oid].clue_warrant for oid in origins), reverse=True)
    unexplained = Fraction(1, 1)
    for q in clues[:disjoint_k]:
        unexplained = _checked_mul(unexplained, Fraction(1, 1) - q)
    combined = Fraction(1, 1) - unexplained
    return _checked_mul(combined, comprehensiveness)


def _prove_corroboration_py(
    dag: dict[str, Any],
    claim_id: str | None,
    standard: str | None,
) -> dict[str, Any]:
    pc = _parse_corrob(dag, claim_id, standard)
    if kahn_topological_order(set(pc.nodes), pc.edges) is None:
        return _empty_corrob_failure(pc, "CYCLIC_CITATION_RING")
    anc = ancestors_of(pc.claim_id, pc.edges)
    anc_edges = [(u, v) for u, v in pc.edges if u in anc and v in anc]
    origins = sorted(nid for nid in anc if nid != pc.claim_id and pc.nodes[nid].kind == "origin")
    if not origins:
        return _empty_corrob_failure(pc, "NO_GROUNDED_PRIMARY_ORIGIN")
    disjoint_paths, cut = min_lex_vertex_cut(
        anc, set(origins), pc.claim_id, anc_edges, unit_source_edges=True
    )
    warrant = _compute_warrant(origins, pc.nodes, max(disjoint_paths, 0), pc.comprehensiveness)
    if warrant.numerator * pc.threshold.denominator > _I128_MAX:
        raise ValueError("RATIONAL_ARITHMETIC_OVERFLOW")
    thresh_ok = warrant > pc.threshold if pc.strict_gt else warrant >= pc.threshold
    verdict, reason = _decide_corrob_verdict(pc, disjoint_paths, thresh_ok)
    return seal_core_result(
        {
            "active_rebuttals": pc.active_rebuttals,
            "claim_id": pc.claim_id,
            "disjoint_paths": disjoint_paths,
            "grounded_origins": origins,
            "k_required": pc.k_required,
            "reason": reason,
            "standard": pc.standard,
            "threshold_ratio": _fmt_rat(pc.threshold),
            "verdict": verdict,
            "vertex_cut": cut,
            "warrant_ratio": _fmt_rat(warrant),
        }
    )


def _empty_corrob_failure(pc: _ParsedCorrob, reason: str) -> dict[str, Any]:
    return seal_core_result(
        {
            "active_rebuttals": pc.active_rebuttals,
            "claim_id": pc.claim_id,
            "disjoint_paths": 0,
            "grounded_origins": [],
            "k_required": pc.k_required,
            "reason": reason,
            "standard": pc.standard,
            "threshold_ratio": _fmt_rat(pc.threshold),
            "verdict": "BLACK",
            "vertex_cut": [],
            "warrant_ratio": "0/1",
        }
    )


def _decide_corrob_verdict(
    pc: _ParsedCorrob,
    disjoint_paths: int,
    thresh_ok: bool,
) -> tuple[str, str]:
    if pc.active_rebuttals > 0:
        return "BLACK", "ACTIVE_UNREFUTED_REBUTTAL"
    if disjoint_paths < pc.k_required:
        return "BLACK", "INSUFFICIENT_DISJOINT_PATHS"
    if not thresh_ok:
        return "BLACK", "WARRANT_BELOW_STANDARD_THRESHOLD"
    return "WHITE", "CORROBORATION_PROVEN"


@invariant_contract(
    "support_denominator > 0 and threshold_denominator > 0 and input_bytes <= 4194304"
)
@rule_contract(
    "WHITE iff disjoint_source_paths >= k_standard and rational_warrant >= standard_bound "
    "and active_fatal_rebuttals == 0 else BLACK(min_vertex_cut_witness)"
)
def prove_corroboration(
    dag: dict[str, Any],
    *,
    claim_id: str | None = None,
    standard: str | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove Menger vertex-disjoint independent corroboration and exact rational warrant."""
    validate_payload_dict(dag, label="corroboration_dag")
    if use_rust:
        req: dict[str, Any] = {"cmd": "prove_corroboration", "dag": dag}
        if claim_id is not None:
            req["claim_id"] = claim_id
        if standard is not None:
            req["standard"] = standard
        rust_res = call_rust_worker(req)
        if rust_res is not None:
            return rust_res
    return _prove_corroboration_py(dag, claim_id, standard)
