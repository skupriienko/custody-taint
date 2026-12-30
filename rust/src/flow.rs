use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const FLOW_INF: i32 = 1_000_000;

#[derive(Clone)]
struct FlowEdge {
    to: usize,
    rev: usize,
    cap: i32,
}

pub struct Dinic {
    adj: Vec<Vec<FlowEdge>>,
    level: Vec<i32>,
    ptr: Vec<usize>,
}

impl Dinic {
    pub fn new(n: usize) -> Self {
        Self {
            adj: vec![Vec::new(); n],
            level: vec![-1; n],
            ptr: vec![0; n],
        }
    }

    pub fn add_edge(&mut self, from: usize, to: usize, cap: i32) -> usize {
        let rev_from = self.adj[to].len();
        let fwd_idx = self.adj[from].len();
        self.adj[from].push(FlowEdge {
            to,
            rev: rev_from,
            cap,
        });
        self.adj[to].push(FlowEdge {
            to: from,
            rev: fwd_idx,
            cap: 0,
        });
        fwd_idx
    }

    pub fn residual_cap(&self, u: usize, edge_idx: usize) -> i32 {
        self.adj[u][edge_idx].cap
    }

    fn bfs(&mut self, s: usize, t: usize) -> bool {
        self.level.fill(-1);
        self.level[s] = 0;
        let mut q = VecDeque::new();
        q.push_back(s);
        while let Some(u) = q.pop_front() {
            for e in &self.adj[u] {
                if e.cap > 0 && self.level[e.to] < 0 {
                    self.level[e.to] = self.level[u] + 1;
                    q.push_back(e.to);
                }
            }
        }
        self.level[t] >= 0
    }

    fn dfs(&mut self, u: usize, t: usize, pushed: i32) -> i32 {
        if pushed == 0 || u == t {
            return pushed;
        }
        while self.ptr[u] < self.adj[u].len() {
            let idx = self.ptr[u];
            self.ptr[u] += 1;
            let to = self.adj[u][idx].to;
            let cap = self.adj[u][idx].cap;
            if self.level[to] == self.level[u] + 1 && cap > 0 {
                let tr = self.dfs(to, t, pushed.min(cap));
                if tr > 0 {
                    self.adj[u][idx].cap -= tr;
                    let rev = self.adj[u][idx].rev;
                    self.adj[to][rev].cap += tr;
                    return tr;
                }
            }
        }
        0
    }

    pub fn max_flow(&mut self, s: usize, t: usize) -> i32 {
        let mut flow = 0;
        while self.bfs(s, t) {
            self.ptr.fill(0);
            loop {
                let pushed = self.dfs(s, t, FLOW_INF);
                if pushed == 0 {
                    break;
                }
                flow += pushed;
            }
        }
        flow
    }
}

fn build_in_deg_and_fwd(
    nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> (BTreeMap<String, usize>, BTreeMap<String, Vec<String>>) {
    let mut in_deg: BTreeMap<String, usize> = nodes.iter().map(|id| (id.clone(), 0)).collect();
    let mut fwd: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (u, v) in edges {
        if nodes.contains(u) && nodes.contains(v) {
            *in_deg.entry(v.clone()).or_insert(0) += 1;
            fwd.entry(u.clone()).or_default().push(v.clone());
        }
    }
    (in_deg, fwd)
}

pub fn kahn_topological_order(
    nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> Option<Vec<String>> {
    let (mut in_deg, fwd) = build_in_deg_and_fwd(nodes, edges);
    let mut ready: BTreeSet<String> = in_deg
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(nodes.len());
    while let Some(u) = ready.pop_first() {
        order.push(u.clone());
        for v in fwd.get(&u).into_iter().flatten() {
            if let Some(d) = in_deg.get_mut(v) {
                *d -= 1;
                if *d == 0 {
                    ready.insert(v.clone());
                }
            }
        }
    }
    (order.len() == nodes.len()).then_some(order)
}

pub fn ancestors_of(target: &str, edges: &[(String, String)]) -> BTreeSet<String> {
    let mut rev: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (u, v) in edges {
        rev.entry(v.clone()).or_default().push(u.clone());
    }
    let mut anc = BTreeSet::new();
    let mut q = VecDeque::new();
    anc.insert(target.to_string());
    q.push_back(target.to_string());
    while let Some(curr) = q.pop_front() {
        for p in rev.get(&curr).into_iter().flatten() {
            if anc.insert(p.clone()) {
                q.push_back(p.clone());
            }
        }
    }
    anc
}

fn build_filtered_fwd(
    allowed_nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut fwd: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (u, v) in edges {
        if allowed_nodes.contains(u) && allowed_nodes.contains(v) {
            fwd.entry(u.clone()).or_default().insert(v.clone());
        }
    }
    fwd
}

pub fn reachable_from_set(
    starts: &BTreeSet<String>,
    allowed_nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> BTreeSet<String> {
    let fwd = build_filtered_fwd(allowed_nodes, edges);
    let mut vis = BTreeSet::new();
    let mut q = VecDeque::new();
    for s in starts.intersection(allowed_nodes) {
        vis.insert(s.clone());
        q.push_back(s.clone());
    }
    while let Some(u) = q.pop_front() {
        for v in fwd.get(&u).into_iter().flatten() {
            if vis.insert(v.clone()) {
                q.push_back(v.clone());
            }
        }
    }
    vis
}

fn reconstruct_lex_path(
    parent: &BTreeMap<String, Option<String>>,
    target: &str,
) -> Vec<String> {
    if !parent.contains_key(target) {
        return Vec::new();
    }
    let mut path = Vec::new();
    let mut cur = Some(target.to_string());
    while let Some(node) = cur {
        cur = parent.get(&node).cloned().flatten();
        path.push(node);
    }
    path.reverse();
    path
}

pub fn shortest_lex_path(
    starts: &BTreeSet<String>,
    target: &str,
    allowed_nodes: &BTreeSet<String>,
    edges: &[(String, String)],
) -> Vec<String> {
    if !allowed_nodes.contains(target) {
        return Vec::new();
    }
    let fwd = build_filtered_fwd(allowed_nodes, edges);
    let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut q = VecDeque::new();
    for s in starts.intersection(allowed_nodes) {
        parent.insert(s.clone(), None);
        q.push_back(s.clone());
    }
    while let Some(u) = q.pop_front() {
        if u == target {
            break;
        }
        for v in fwd.get(&u).into_iter().flatten() {
            if !parent.contains_key(v) {
                parent.insert(v.clone(), Some(u.clone()));
                q.push_back(v.clone());
            }
        }
    }
    reconstruct_lex_path(&parent, target)
}

fn intersect_pred_doms(
    ps: &[String],
    dom: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let Some(first_dom) = ps.first().and_then(|p| dom.get(p)) else {
        return BTreeSet::new();
    };
    let mut d_set = first_dom.clone();
    for p in ps.iter().skip(1) {
        if let Some(other) = dom.get(p) {
            d_set.retain(|x| other.contains(x));
        }
    }
    d_set
}

pub fn compute_dag_dominators(
    topo_anc: &[String],
    edges: &[(String, String)],
    target: &str,
) -> BTreeSet<String> {
    let anc_set: BTreeSet<String> = topo_anc.iter().cloned().collect();
    let mut preds: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (u, v) in edges {
        if anc_set.contains(u) && anc_set.contains(v) {
            preds.entry(v.clone()).or_default().push(u.clone());
        }
    }
    let mut dom: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for u in topo_anc {
        let mut d_set = preds
            .get(u)
            .map_or_else(BTreeSet::new, |ps| intersect_pred_doms(ps, &dom));
        d_set.insert(u.clone());
        dom.insert(u.clone(), d_set);
    }
    dom.remove(target).unwrap_or_default()
}

fn wire_split_edges(
    dinic: &mut Dinic,
    idx_map: &BTreeMap<String, usize>,
    target: &str,
    snk_idx: usize,
    edges: &[(String, String)],
) {
    for (u, v) in edges {
        let Some(&ui) = idx_map.get(u) else {
            continue;
        };
        if v == target {
            dinic.add_edge(2 * ui + 1, snk_idx, FLOW_INF);
        } else if let Some(&vi) = idx_map.get(v) {
            dinic.add_edge(2 * ui + 1, 2 * vi, FLOW_INF);
        }
    }
}

fn collect_saturated_nodes(
    dinic: &Dinic,
    internal_nodes: &[String],
    split_edge_idx: &[usize],
    banned: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut saturated = BTreeSet::new();
    for (i, id) in internal_nodes.iter().enumerate() {
        if !banned.contains(id) && dinic.residual_cap(2 * i, split_edge_idx[i]) == 0 {
            saturated.insert(id.clone());
        }
    }
    saturated
}

fn run_split_flow(
    internal_nodes: &[String],
    sources: &BTreeSet<String>,
    target: &str,
    edges: &[(String, String)],
    banned: &BTreeSet<String>,
    unit_source_edges: bool,
) -> (i32, BTreeSet<String>) {
    let k = internal_nodes.len();
    let (src_idx, snk_idx) = (2 * k, 2 * k + 1);
    let idx_map: BTreeMap<String, usize> = internal_nodes
        .iter()
        .enumerate()
        .map(|(i, id)| (id.clone(), i))
        .collect();
    let mut dinic = Dinic::new(2 * k + 2);
    let split_edge_idx: Vec<usize> = internal_nodes
        .iter()
        .enumerate()
        .map(|(i, id)| dinic.add_edge(2 * i, 2 * i + 1, i32::from(!banned.contains(id))))
        .collect();
    let src_cap = if unit_source_edges { 1 } else { FLOW_INF };
    for s in sources {
        if let Some(&i) = idx_map.get(s) {
            dinic.add_edge(src_idx, 2 * i, src_cap);
        }
    }
    wire_split_edges(&mut dinic, &idx_map, target, snk_idx, edges);
    let flow = dinic.max_flow(src_idx, snk_idx);
    (flow, collect_saturated_nodes(&dinic, internal_nodes, &split_edge_idx, banned))
}

pub fn min_lex_vertex_cut(
    anc_nodes: &BTreeSet<String>,
    sources: &BTreeSet<String>,
    target: &str,
    edges: &[(String, String)],
    unit_source_edges: bool,
) -> (i32, Vec<String>) {
    if sources.is_empty() {
        return (0, Vec::new());
    }
    if sources.contains(target) {
        return (1, vec![target.to_string()]);
    }
    let internal: Vec<String> = anc_nodes
        .iter()
        .filter(|id| id.as_str() != target)
        .cloned()
        .collect();
    let mut banned = BTreeSet::new();
    let (mut rem, mut saturated) =
        run_split_flow(&internal, sources, target, edges, &banned, unit_source_edges);
    let total_flow = rem;
    let mut cut = Vec::new();
    for cand in &internal {
        if rem == 0 {
            break;
        }
        if !saturated.contains(cand) {
            continue;
        }
        banned.insert(cand.clone());
        let (next_flow, next_sat) =
            run_split_flow(&internal, sources, target, edges, &banned, unit_source_edges);
        if next_flow == rem - 1 {
            cut.push(cand.clone());
            rem = next_flow;
            saturated = next_sat;
        } else {
            banned.remove(cand);
        }
    }
    (total_flow, cut)
}
