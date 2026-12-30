"""GREEN Anchor: Berkeley-Protocol SHA-256 Chain-of-Custody & Taint Dominator/Min-Cut Prover."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from custody_taint._graph import (
    ancestors_of,
    compute_dag_dominators,
    kahn_topological_order,
    min_lex_vertex_cut,
    reachable_from_set,
    shortest_lex_path,
)
from custody_taint.contracts import (
    MAX_DAG_NODES,
    ct_hex_eq,
    invariant_contract,
    is_lower_hex64,
    rule_contract,
    seal_core_result,
    sha256_text,
    validate_payload_dict,
)
from custody_taint.rust_bridge import call_rust_worker


@dataclass(frozen=True)
class _TaintNode:
    id: str
    kind: str
    taint: str
    timestamp_ms: int
    payload_sha256: str
    exception_kind: str
    pre_taint_root_id: str
    commitment_sha256: str
    attenuation_hops: int
    warrant_digest_sha256: str


@dataclass(frozen=True)
class _CustodyEdge:
    src: str
    dst: str
    custodian: str
    parent_sha256: str
    custody_sha256: str


def compute_custody_link_sha256(
    src: str,
    dst: str,
    src_payload_sha256: str,
    custodian: str = "",
) -> str:
    """Compute canonical Berkeley-Protocol custody handoff SHA-256 link digest."""
    return sha256_text(f"BERKELEY_CUSTODY_V1:{src}->{dst}:{src_payload_sha256}:{custodian}")


def _canonicalize_taint(raw: str) -> str:
    norm = raw.strip().upper()
    if norm in ("", "NONE"):
        return "NONE"
    if norm in ("FUNDAMENTAL_RIGHTS_GAFGEN", "GAFGEN", "TORTURE", "COERCION"):
        return "FUNDAMENTAL_RIGHTS_GAFGEN"
    if norm == "CUSTODY_GAP":
        return "CUSTODY_GAP"
    return "WARRANTLESS_INTRUSION"


def _require_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError("integer field expected")
    return val


def _parse_node(obj: dict[str, Any]) -> _TaintNode:
    node_id = str(obj.get("id", ""))
    if not node_id:
        raise ValueError("node id must be non-empty")
    payload_sha = str(obj.get("payload_sha256", ""))
    if not payload_sha and obj.get("payload"):
        payload_sha = sha256_text(str(obj["payload"]))
    exc = obj.get("exception")
    src_exc = exc if isinstance(exc, dict) else obj
    exc_key = "kind" if isinstance(exc, dict) else "exception_kind"
    return _TaintNode(
        id=node_id,
        kind=str(obj.get("kind", "intermediate")).lower(),
        taint=_canonicalize_taint(str(obj.get("taint", "NONE"))),
        timestamp_ms=_require_int(obj.get("timestamp_ms"), 0),
        payload_sha256=payload_sha,
        exception_kind=str(src_exc.get(exc_key, "NONE")).upper(),
        pre_taint_root_id=str(src_exc.get("pre_taint_root_id", "")),
        commitment_sha256=str(src_exc.get("commitment_sha256", "")),
        attenuation_hops=_require_int(src_exc.get("attenuation_hops"), 0),
        warrant_digest_sha256=str(src_exc.get("warrant_digest_sha256", "")),
    )


def _parse_taint_nodes(dag_obj: dict[str, Any]) -> dict[str, _TaintNode]:
    raw_nodes = dag_obj.get("nodes")
    if not isinstance(raw_nodes, list) or not (1 <= len(raw_nodes) <= MAX_DAG_NODES):
        raise ValueError("nodes count out of bounds")
    nodes: dict[str, _TaintNode] = {}
    for item in raw_nodes:
        if not isinstance(item, dict):
            raise ValueError("node must be object")
        parsed = _parse_node(item)
        if parsed.id in nodes:
            raise ValueError("duplicate node id")
        nodes[parsed.id] = parsed
    return nodes


def _parse_taint_edges(
    dag_obj: dict[str, Any],
    nodes: dict[str, _TaintNode],
) -> list[_CustodyEdge]:
    raw_edges = dag_obj.get("edges")
    if raw_edges is None:
        return []
    edges: list[_CustodyEdge] = []
    for item in raw_edges:
        if not isinstance(item, dict):
            raise ValueError("edge must be object")
        src = str(item.get("src", ""))
        dst = str(item.get("dst", ""))
        if src not in nodes or dst not in nodes:
            raise ValueError("edge endpoint missing from nodes")
        edges.append(
            _CustodyEdge(
                src=src,
                dst=dst,
                custodian=str(item.get("custodian", "")),
                parent_sha256=str(item.get("parent_sha256", "")),
                custody_sha256=str(item.get("custody_sha256", "")),
            )
        )
    edges.sort(key=lambda e: (e.src, e.dst, e.custodian))
    return edges


def _pick_str(
    override: str | None,
    outer: dict[str, Any],
    inner: dict[str, Any],
    key: str,
    default: str = "",
) -> str:
    if override is not None:
        return override
    val = outer.get(key)
    return str(val) if val is not None else str(inner.get(key, default))


def _parse_dag(
    dag: dict[str, Any],
    target_override: str | None,
    profile_override: str | None,
) -> tuple[dict[str, _TaintNode], list[_CustodyEdge], str, str]:
    inner = dag.get("dag")
    dag_obj = inner if isinstance(inner, dict) else dag
    nodes = _parse_taint_nodes(dag_obj)
    edges = _parse_taint_edges(dag_obj, nodes)
    target = _pick_str(target_override, dag, dag_obj, "target_exhibit")
    if target not in nodes:
        raise ValueError("target_exhibit missing from nodes")
    profile = _pick_str(profile_override, dag, dag_obj, "policy_profile", "strict_echr_cpc")
    return nodes, edges, target, profile


def _check_digest_pair(given_hex: str, expected_hex: str) -> bool:
    if not given_hex:
        return True
    if not is_lower_hex64(given_hex) or not is_lower_hex64(expected_hex):
        return False
    return ct_hex_eq(given_hex, expected_hex)


def _edge_digest_valid(e: _CustodyEdge, src_n: _TaintNode, dst_n: _TaintNode) -> bool:
    for payload_sha in (src_n.payload_sha256, dst_n.payload_sha256):
        if payload_sha and not is_lower_hex64(payload_sha):
            return False
    if not _check_digest_pair(e.parent_sha256, src_n.payload_sha256):
        return False
    if not e.custody_sha256:
        return True
    if not is_lower_hex64(src_n.payload_sha256):
        return False
    expected = compute_custody_link_sha256(e.src, e.dst, src_n.payload_sha256, e.custodian)
    return _check_digest_pair(e.custody_sha256, expected)


def _find_broken_custody_path(
    anc: set[str],
    nodes: dict[str, _TaintNode],
    edges: list[_CustodyEdge],
    anc_pairs: list[tuple[str, str]],
    target: str,
) -> list[str]:
    for node_id in sorted(anc):
        sha = nodes[node_id].payload_sha256
        if sha and not is_lower_hex64(sha):
            return shortest_lex_path({node_id}, target, anc, anc_pairs)
    for e in edges:
        if e.src in anc and e.dst in anc and not _edge_digest_valid(e, nodes[e.src], nodes[e.dst]):
            return [e.src, *shortest_lex_path({e.dst}, target, anc, anc_pairs)]
    return []


def _shortest_distance(starts: set[str], target: str, edges: list[tuple[str, str]]) -> int:
    fwd: dict[str, list[str]] = {}
    for u, v in edges:
        fwd.setdefault(u, []).append(v)
    dist: dict[str, int] = dict.fromkeys(starts, 0)
    q: deque[str] = deque(sorted(starts))
    while q:
        u = q.popleft()
        if u == target:
            return dist[u]
        for v in fwd.get(u, ()):
            if v not in dist:
                dist[v] = dist[u] + 1
                q.append(v)
    return -1


def _collect_lawful_roots(
    nodes: dict[str, _TaintNode],
    pair_edges: list[tuple[str, str]],
) -> set[str]:
    in_deg: dict[str, int] = dict.fromkeys(nodes, 0)
    for _, v in pair_edges:
        in_deg[v] += 1
    has_explicit_root = any(n.kind == "root" for n in nodes.values())
    return {
        n.id
        for n in nodes.values()
        if in_deg[n.id] == 0 and n.taint == "NONE" and (not has_explicit_root or n.kind == "root")
    }


def _eval_inevitable(
    target_node: _TaintNode,
    nodes: dict[str, _TaintNode],
    lawful_all: set[str],
    taint_nodes: set[str],
) -> tuple[bool, str]:
    rid = target_node.pre_taint_root_id
    min_ts = min((nodes[nid].timestamp_ms for nid in taint_nodes), default=0)
    ok = (
        rid in lawful_all
        and is_lower_hex64(target_node.commitment_sha256)
        and nodes[rid].timestamp_ms < min_ts
    )
    reason = "ADMISSIBLE_EXCEPTION_INEVITABLE_DISCOVERY" if ok else "INADMISSIBLE_TAINT_DOMINATED"
    return ok, reason


def _eval_attenuation(
    target_node: _TaintNode,
    has_gap: bool,
    taint_nodes: set[str],
    anc_pairs: list[tuple[str, str]],
) -> tuple[bool, str]:
    dist = _shortest_distance(taint_nodes, target_node.id, anc_pairs)
    ok = (
        not has_gap
        and target_node.attenuation_hops >= 3
        and dist >= 3
        and is_lower_hex64(target_node.commitment_sha256)
    )
    return ok, ("ADMISSIBLE_EXCEPTION_ATTENUATION" if ok else "INADMISSIBLE_TAINT_DOMINATED")


def _evaluate_exception(
    target_node: _TaintNode,
    nodes: dict[str, _TaintNode],
    lawful_all: set[str],
    taint_nodes: set[str],
    anc_pairs: list[tuple[str, str]],
    profile: str,
) -> tuple[bool, str]:
    has_gap = any(nodes[nid].taint == "CUSTODY_GAP" for nid in taint_nodes)
    kind = target_node.exception_kind
    if kind == "INEVITABLE_DISCOVERY":
        return _eval_inevitable(target_node, nodes, lawful_all, taint_nodes)
    if kind == "ATTENUATION":
        return _eval_attenuation(target_node, has_gap, taint_nodes, anc_pairs)
    if kind == "GOOD_FAITH":
        ok = (
            not has_gap
            and profile == "us_leon_good_faith"
            and is_lower_hex64(target_node.warrant_digest_sha256)
        )
        return ok, ("ADMISSIBLE_EXCEPTION_GOOD_FAITH" if ok else "INADMISSIBLE_TAINT_DOMINATED")
    if kind == "INDEPENDENT_SOURCE":
        return False, "INADMISSIBLE_PSEUDO_INDEPENDENT_FORK"
    return False, "INADMISSIBLE_TAINT_DOMINATED"


def _compute_mincut_py(dag: dict[str, Any], target_exhibit: str | None) -> dict[str, Any]:
    nodes, edges, target, _ = _parse_dag(dag, target_exhibit, None)
    pair_edges = [(e.src, e.dst) for e in edges]
    topo = kahn_topological_order(set(nodes), pair_edges)
    if topo is None:
        return seal_core_result(
            {
                "mincut_size": 0,
                "reason": "CYCLIC_CUSTODY_DAG",
                "taint_dominators": [],
                "taint_mincut": [],
                "target_exhibit": target,
            }
        )
    anc = ancestors_of(target, pair_edges)
    anc_pairs = [(u, v) for u, v in pair_edges if u in anc and v in anc]
    taint_nodes = {nid for nid in anc if nodes[nid].taint != "NONE"}
    contaminated = reachable_from_set(taint_nodes, anc, anc_pairs)
    topo_anc = [nid for nid in topo if nid in anc]
    dom = compute_dag_dominators(topo_anc, anc_pairs, target)
    flow, cut = min_lex_vertex_cut(anc, taint_nodes, target, anc_pairs, unit_source_edges=False)
    return seal_core_result(
        {
            "mincut_size": flow,
            "reason": "OK",
            "taint_dominators": sorted(nid for nid in dom if nid in contaminated),
            "taint_mincut": cut,
            "target_exhibit": target,
        }
    )


def _cyclic_admissibility_result(target: str, profile: str) -> dict[str, Any]:
    return seal_core_result(
        {
            "broken_custody_path": [],
            "clean_independent_path": [],
            "gafgen_blocked": False,
            "mincut_size": 0,
            "policy_profile": profile,
            "reason": "CYCLIC_CUSTODY_DAG",
            "taint_dominators": [],
            "taint_mincut": [],
            "target_exhibit": target,
            "verdict": "BLACK",
        }
    )


def _resolve_gap_broken_path(
    broken_path: list[str],
    verdict: str,
    taint_nodes: set[str],
    nodes: dict[str, _TaintNode],
    target: str,
    anc: set[str],
    anc_pairs: list[tuple[str, str]],
) -> list[str]:
    if broken_path or verdict != "BLACK":
        return broken_path
    gaps = {nid for nid in taint_nodes if nodes[nid].taint == "CUSTODY_GAP"}
    return shortest_lex_path(gaps, target, anc, anc_pairs) if gaps else []


def _prove_admissibility_py(
    dag: dict[str, Any],
    target_exhibit: str | None,
    policy_profile: str | None,
) -> dict[str, Any]:
    nodes, edges, target, profile = _parse_dag(dag, target_exhibit, policy_profile)
    pair_edges = [(e.src, e.dst) for e in edges]
    topo = kahn_topological_order(set(nodes), pair_edges)
    if topo is None:
        return _cyclic_admissibility_result(target, profile)
    anc = ancestors_of(target, pair_edges)
    anc_pairs = [(u, v) for u, v in pair_edges if u in anc and v in anc]
    broken_path = _find_broken_custody_path(anc, nodes, edges, anc_pairs, target)
    taint_nodes = {nid for nid in anc if nodes[nid].taint != "NONE"}
    gafgen = any(nodes[nid].taint == "FUNDAMENTAL_RIGHTS_GAFGEN" for nid in taint_nodes)
    contaminated = reachable_from_set(taint_nodes, anc, anc_pairs)
    lawful_all = _collect_lawful_roots(nodes, pair_edges)
    clean_allowed = (anc - contaminated) | (set() if target in taint_nodes else {target})
    clean_path = shortest_lex_path(lawful_all, target, clean_allowed, anc_pairs)
    dom = compute_dag_dominators([nid for nid in topo if nid in anc], anc_pairs, target)
    flow, cut = min_lex_vertex_cut(anc, taint_nodes, target, anc_pairs, unit_source_edges=False)
    verdict, reason, gafgen_blocked = _decide_admissibility(
        broken_path=broken_path,
        taint_nodes=taint_nodes,
        clean_path=clean_path,
        gafgen=gafgen,
        target_node=nodes[target],
        nodes=nodes,
        lawful_all=lawful_all,
        anc_pairs=anc_pairs,
        profile=profile,
    )
    final_broken = _resolve_gap_broken_path(
        broken_path, verdict, taint_nodes, nodes, target, anc, anc_pairs
    )
    return seal_core_result(
        {
            "broken_custody_path": final_broken,
            "clean_independent_path": clean_path,
            "gafgen_blocked": gafgen_blocked,
            "mincut_size": flow,
            "policy_profile": profile,
            "reason": reason,
            "taint_dominators": sorted(nid for nid in dom if nid in contaminated),
            "taint_mincut": cut,
            "target_exhibit": target,
            "verdict": verdict,
        }
    )


def _decide_admissibility(
    *,
    broken_path: list[str],
    taint_nodes: set[str],
    clean_path: list[str],
    gafgen: bool,
    target_node: _TaintNode,
    nodes: dict[str, _TaintNode],
    lawful_all: set[str],
    anc_pairs: list[tuple[str, str]],
    profile: str,
) -> tuple[str, str, bool]:
    if broken_path:
        return "BLACK", "BROKEN_CUSTODY_SHA256", False
    if not taint_nodes:
        if clean_path:
            return "WHITE", "ADMISSIBLE_UNTAINTED", False
        return "BLACK", "UNGROUNDED_NO_LAWFUL_ROOT", False
    if clean_path:
        return "WHITE", "ADMISSIBLE_INDEPENDENT_SOURCE", False
    if gafgen:
        return "BLACK", "GAFGEN_FUNDAMENTAL_RIGHTS_ABSOLUTE_BAR", True
    ok, reason = _evaluate_exception(
        target_node, nodes, lawful_all, taint_nodes, anc_pairs, profile
    )
    return ("WHITE" if ok else "BLACK"), reason, False


@invariant_contract(require_berkeley_sha256=True, forbid_gafgen_override=True)
@rule_contract(admissibility_policy="strict_exclusionary_mincut")
def prove_admissibility(
    dag: dict[str, Any],
    *,
    target_exhibit: str | None = None,
    policy_profile: str | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove chain-of-custody SHA-256 continuity and exclusionary-taint admissibility."""
    validate_payload_dict(dag, label="custody_dag")
    if use_rust:
        req: dict[str, Any] = {"cmd": "prove_admissibility", "dag": dag}
        if target_exhibit is not None:
            req["target_exhibit"] = target_exhibit
        if policy_profile is not None:
            req["policy_profile"] = policy_profile
        rust_res = call_rust_worker(req)
        if rust_res is not None:
            return rust_res
    return _prove_admissibility_py(dag, target_exhibit, policy_profile)


@invariant_contract("mincut_size == len(taint_mincut)")
@rule_contract(admissibility_policy="lexicographic_dinic_mincut")
def compute_taint_mincut(
    dag: dict[str, Any],
    *,
    target_exhibit: str | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Compute lexicographically minimal taint-dominator vertex cut C* for target exhibit."""
    validate_payload_dict(dag, label="custody_dag")
    if use_rust:
        req: dict[str, Any] = {"cmd": "compute_taint_mincut", "dag": dag}
        if target_exhibit is not None:
            req["target_exhibit"] = target_exhibit
        rust_res = call_rust_worker(req)
        if rust_res is not None:
            return rust_res
    return _compute_mincut_py(dag, target_exhibit)
