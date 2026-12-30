"""Deterministic pure-Python DAG traversal, dominator, and node-split Dinic engine."""

from __future__ import annotations

from collections import deque

FLOW_INF = 1_000_000


class _FlowEdge:
    __slots__ = ("cap", "rev", "to")

    def __init__(self, to: int, rev: int, cap: int) -> None:
        self.to = to
        self.rev = rev
        self.cap = cap


class Dinic:
    """Deterministic integer Dinic maximum-flow solver."""

    def __init__(self, n: int) -> None:
        self._adj: list[list[_FlowEdge]] = [[] for _ in range(n)]
        self._level: list[int] = [-1] * n
        self._ptr: list[int] = [0] * n

    def add_edge(self, u: int, v: int, cap: int) -> int:
        """Add directed edge u -> v with residual reverse edge and return forward index."""
        rev_u = len(self._adj[v])
        fwd_idx = len(self._adj[u])
        self._adj[u].append(_FlowEdge(v, rev_u, cap))
        self._adj[v].append(_FlowEdge(u, fwd_idx, 0))
        return fwd_idx

    def residual_cap(self, u: int, edge_idx: int) -> int:
        """Return remaining forward capacity on edge_idx out of u."""
        return self._adj[u][edge_idx].cap

    def _bfs(self, s: int, t: int) -> bool:
        self._level = [-1] * len(self._adj)
        self._level[s] = 0
        q: deque[int] = deque([s])
        while q:
            u = q.popleft()
            for edge in self._adj[u]:
                if edge.cap > 0 and self._level[edge.to] < 0:
                    self._level[edge.to] = self._level[u] + 1
                    q.append(edge.to)
        return self._level[t] >= 0

    def _dfs(self, u: int, t: int, pushed: int) -> int:
        if pushed == 0 or u == t:
            return pushed
        adj_u = self._adj[u]
        while self._ptr[u] < len(adj_u):
            idx = self._ptr[u]
            self._ptr[u] += 1
            edge = adj_u[idx]
            if self._level[edge.to] == self._level[u] + 1 and edge.cap > 0:
                tr = self._dfs(edge.to, t, min(pushed, edge.cap))
                if tr > 0:
                    edge.cap -= tr
                    self._adj[edge.to][edge.rev].cap += tr
                    return tr
        return 0

    def max_flow(self, s: int, t: int) -> int:
        """Compute maximum integer s-t flow."""
        flow = 0
        n = len(self._adj)
        while self._bfs(s, t):
            self._ptr = [0] * n
            while True:
                pushed = self._dfs(s, t, FLOW_INF)
                if pushed == 0:
                    break
                flow += pushed
        return flow


def _build_in_degree_and_adj(
    nodes: set[str],
    edges: list[tuple[str, str]],
) -> tuple[dict[str, int], dict[str, list[str]]]:
    in_deg: dict[str, int] = dict.fromkeys(nodes, 0)
    fwd: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    for u, v in edges:
        if u in nodes and v in nodes:
            in_deg[v] += 1
            fwd[u].append(v)
    return in_deg, fwd


def kahn_topological_order(
    nodes: set[str],
    edges: list[tuple[str, str]],
) -> list[str] | None:
    """Return lexicographically deterministic topological order, or None if cyclic."""
    in_deg, fwd = _build_in_degree_and_adj(nodes, edges)
    ready = sorted(node_id for node_id, deg in in_deg.items() if deg == 0)
    order: list[str] = []
    while ready:
        u = ready.pop(0)
        order.append(u)
        for v in fwd[u]:
            in_deg[v] -= 1
            if in_deg[v] == 0:
                ready.append(v)
                ready.sort()
    return order if len(order) == len(nodes) else None


def ancestors_of(target: str, edges: list[tuple[str, str]]) -> set[str]:
    """Return all nodes (including target) with a directed path to target."""
    rev: dict[str, list[str]] = {}
    for u, v in edges:
        rev.setdefault(v, []).append(u)
    anc: set[str] = {target}
    q: deque[str] = deque([target])
    while q:
        curr = q.popleft()
        for pred in rev.get(curr, ()):
            if pred not in anc:
                anc.add(pred)
                q.append(pred)
    return anc


def reachable_from_set(
    starts: set[str],
    allowed_nodes: set[str],
    edges: list[tuple[str, str]],
) -> set[str]:
    """Return subset of allowed_nodes reachable from starts."""
    fwd: dict[str, list[str]] = {}
    for u, v in edges:
        if u in allowed_nodes and v in allowed_nodes:
            fwd.setdefault(u, []).append(v)
    vis: set[str] = set()
    q: deque[str] = deque()
    for s in sorted(starts):
        if s in allowed_nodes and s not in vis:
            vis.add(s)
            q.append(s)
    while q:
        u = q.popleft()
        for v in fwd.get(u, ()):
            if v not in vis:
                vis.add(v)
                q.append(v)
    return vis


def _build_sorted_fwd(
    allowed_nodes: set[str],
    edges: list[tuple[str, str]],
) -> dict[str, list[str]]:
    fwd: dict[str, list[str]] = {}
    for u, v in edges:
        if u in allowed_nodes and v in allowed_nodes:
            fwd.setdefault(u, []).append(v)
    for u in fwd:
        fwd[u] = sorted(set(fwd[u]))
    return fwd


def _reconstruct_path(parent: dict[str, str | None], target: str) -> list[str]:
    if target not in parent:
        return []
    path: list[str] = []
    cur: str | None = target
    while cur is not None:
        path.append(cur)
        cur = parent[cur]
    path.reverse()
    return path


def shortest_lex_path(
    starts: set[str],
    target: str,
    allowed_nodes: set[str],
    edges: list[tuple[str, str]],
) -> list[str]:
    """Return shortest lexicographically minimal path from starts to target."""
    if target not in allowed_nodes:
        return []
    fwd = _build_sorted_fwd(allowed_nodes, edges)
    parent: dict[str, str | None] = {}
    q: deque[str] = deque()
    for s in sorted(starts & allowed_nodes):
        parent[s] = None
        q.append(s)
    while q:
        u = q.popleft()
        if u == target:
            break
        for v in fwd.get(u, ()):
            if v not in parent:
                parent[v] = u
                q.append(v)
    return _reconstruct_path(parent, target)


def compute_dag_dominators(
    topo_anc: list[str],
    edges: list[tuple[str, str]],
    target: str,
) -> set[str]:
    """Compute exact dominator set Dom(target) on a topologically sorted ancestor DAG."""
    anc_set = set(topo_anc)
    preds: dict[str, list[str]] = {}
    for u, v in edges:
        if u in anc_set and v in anc_set:
            preds.setdefault(v, []).append(u)
    dom: dict[str, set[str]] = {}
    for u in topo_anc:
        ps = preds.get(u, [])
        if ps:
            d_set = set(dom[ps[0]])
            for p in ps[1:]:
                d_set &= dom[p]
        else:
            d_set = set()
        d_set.add(u)
        dom[u] = d_set
    return dom.get(target, set())


def _wire_split_edges(
    dinic: Dinic,
    idx_map: dict[str, int],
    target: str,
    snk_idx: int,
    edges: list[tuple[str, str]],
) -> None:
    for u, v in edges:
        ui = idx_map.get(u)
        if ui is None:
            continue
        if v == target:
            dinic.add_edge(2 * ui + 1, snk_idx, FLOW_INF)
        elif v in idx_map:
            dinic.add_edge(2 * ui + 1, 2 * idx_map[v], FLOW_INF)


def _run_split_flow(
    internal_nodes: list[str],
    sources: set[str],
    target: str,
    edges: list[tuple[str, str]],
    banned: set[str],
    unit_source_edges: bool,
) -> tuple[int, set[str]]:
    k = len(internal_nodes)
    src_idx = 2 * k
    snk_idx = 2 * k + 1
    idx_map = {node_id: i for i, node_id in enumerate(internal_nodes)}
    dinic = Dinic(2 * k + 2)
    split_idx = [
        dinic.add_edge(2 * i, 2 * i + 1, 0 if node_id in banned else 1)
        for i, node_id in enumerate(internal_nodes)
    ]
    src_cap = 1 if unit_source_edges else FLOW_INF
    for s in sorted(sources & set(idx_map)):
        dinic.add_edge(src_idx, 2 * idx_map[s], src_cap)
    _wire_split_edges(dinic, idx_map, target, snk_idx, edges)
    flow = dinic.max_flow(src_idx, snk_idx)
    saturated = {
        node_id
        for i, node_id in enumerate(internal_nodes)
        if dinic.residual_cap(2 * i, split_idx[i]) == 0
    } - banned
    return flow, saturated


def min_lex_vertex_cut(
    anc_nodes: set[str],
    sources: set[str],
    target: str,
    edges: list[tuple[str, str]],
    *,
    unit_source_edges: bool,
) -> tuple[int, list[str]]:
    """Compute exact Menger vertex-disjoint max-flow and lexicographically minimal vertex cut."""
    if not sources:
        return 0, []
    if target in sources:
        return 1, [target]
    internal = sorted(node_id for node_id in anc_nodes if node_id != target)
    banned: set[str] = set()
    rem, saturated = _run_split_flow(internal, sources, target, edges, banned, unit_source_edges)
    total_flow = rem
    if rem == 0:
        return 0, []
    cut: list[str] = []
    for cand in internal:
        if rem == 0:
            break
        if cand not in saturated:
            continue
        banned.add(cand)
        next_flow, next_sat = _run_split_flow(
            internal, sources, target, edges, banned, unit_source_edges
        )
        if next_flow == rem - 1:
            cut.append(cand)
            rem = next_flow
            saturated = next_sat
        else:
            banned.remove(cand)
    return total_flow, cut
