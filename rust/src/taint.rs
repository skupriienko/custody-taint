use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::flow::{
    ancestors_of, compute_dag_dominators, kahn_topological_order, min_lex_vertex_cut,
    reachable_from_set, shortest_lex_path,
};
use crate::json_io::{get_i64, get_str, to_canonical_json, JsonVal};
use crate::sha256::{ct_str_eq, is_lower_hex64, sha256_hex};

pub const MAX_DAG_NODES: usize = 50_000;

#[derive(Clone, Debug)]
struct TaintNode {
    id: String,
    kind: String,
    taint: String,
    timestamp_ms: i64,
    payload_sha256: String,
    exception_kind: String,
    pre_taint_root_id: String,
    commitment_sha256: String,
    attenuation_hops: i64,
    warrant_digest_sha256: String,
}

#[derive(Clone, Debug)]
struct CustodyEdge {
    src: String,
    dst: String,
    custodian: String,
    parent_sha256: String,
    custody_sha256: String,
}

pub fn compute_custody_link_sha256(
    src: &str,
    dst: &str,
    src_payload_sha256: &str,
    custodian: &str,
) -> String {
    let msg = format!("BERKELEY_CUSTODY_V1:{src}->{dst}:{src_payload_sha256}:{custodian}");
    sha256_hex(&msg)
}

fn canonicalize_taint(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "" | "NONE" => "NONE".to_string(),
        "FUNDAMENTAL_RIGHTS_GAFGEN" | "GAFGEN" | "TORTURE" | "COERCION" => {
            "FUNDAMENTAL_RIGHTS_GAFGEN".to_string()
        }
        "CUSTODY_GAP" => "CUSTODY_GAP".to_string(),
        _ => "WARRANTLESS_INTRUSION".to_string(),
    }
}

fn parse_node(obj: &BTreeMap<String, JsonVal>) -> Result<TaintNode, String> {
    let id = get_str(obj, "id", "");
    if id.is_empty() {
        return Err("node id must be non-empty".to_string());
    }
    let mut payload_sha256 = get_str(obj, "payload_sha256", "");
    if payload_sha256.is_empty() {
        let payload = get_str(obj, "payload", "");
        if !payload.is_empty() {
            payload_sha256 = sha256_hex(&payload);
        }
    }
    let (exc_src, exc_key) = match obj.get("exception").and_then(JsonVal::as_obj) {
        Some(exc_obj) => (exc_obj, "kind"),
        None => (obj, "exception_kind"),
    };
    Ok(TaintNode {
        id,
        kind: get_str(obj, "kind", "intermediate").to_ascii_lowercase(),
        taint: canonicalize_taint(&get_str(obj, "taint", "NONE")),
        timestamp_ms: get_i64(obj, "timestamp_ms", 0),
        payload_sha256,
        exception_kind: get_str(exc_src, exc_key, "NONE").to_ascii_uppercase(),
        pre_taint_root_id: get_str(exc_src, "pre_taint_root_id", ""),
        commitment_sha256: get_str(exc_src, "commitment_sha256", ""),
        attenuation_hops: get_i64(exc_src, "attenuation_hops", 0),
        warrant_digest_sha256: get_str(exc_src, "warrant_digest_sha256", ""),
    })
}

struct ParsedTaintDag {
    nodes: BTreeMap<String, TaintNode>,
    edges: Vec<CustodyEdge>,
    target: String,
    profile: String,
}

fn parse_taint_nodes(dag_obj: &BTreeMap<String, JsonVal>) -> Result<BTreeMap<String, TaintNode>, String> {
    let raw_nodes = dag_obj
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .ok_or("missing nodes array")?;
    if raw_nodes.is_empty() || raw_nodes.len() > MAX_DAG_NODES {
        return Err("nodes count out of bounds".to_string());
    }
    let mut nodes = BTreeMap::new();
    for item in raw_nodes {
        let obj = item.as_obj().ok_or("node must be object")?;
        let n = parse_node(obj)?;
        if nodes.insert(n.id.clone(), n).is_some() {
            return Err("duplicate node id".to_string());
        }
    }
    Ok(nodes)
}

fn parse_taint_edges(
    dag_obj: &BTreeMap<String, JsonVal>,
    nodes: &BTreeMap<String, TaintNode>,
) -> Result<Vec<CustodyEdge>, String> {
    let Some(raw_edges) = dag_obj.get("edges").and_then(JsonVal::as_arr) else {
        return Ok(Vec::new());
    };
    let mut edges = Vec::new();
    for item in raw_edges {
        let obj = item.as_obj().ok_or("edge must be object")?;
        let src = get_str(obj, "src", "");
        let dst = get_str(obj, "dst", "");
        if !nodes.contains_key(&src) || !nodes.contains_key(&dst) {
            return Err("edge endpoint missing from nodes".to_string());
        }
        edges.push(CustodyEdge {
            src,
            dst,
            custodian: get_str(obj, "custodian", ""),
            parent_sha256: get_str(obj, "parent_sha256", ""),
            custody_sha256: get_str(obj, "custody_sha256", ""),
        });
    }
    edges.sort_by(|a, b| (&a.src, &a.dst, &a.custodian).cmp(&(&b.src, &b.dst, &b.custodian)));
    Ok(edges)
}

fn pick_str_field(
    outer: &BTreeMap<String, JsonVal>,
    inner: &BTreeMap<String, JsonVal>,
    key: &str,
    default: &str,
) -> String {
    let v = get_str(outer, key, "");
    if v.is_empty() {
        get_str(inner, key, default)
    } else {
        v
    }
}

fn parse_dag(req: &BTreeMap<String, JsonVal>) -> Result<ParsedTaintDag, String> {
    let dag_obj = req.get("dag").and_then(JsonVal::as_obj).unwrap_or(req);
    let nodes = parse_taint_nodes(dag_obj)?;
    let edges = parse_taint_edges(dag_obj, &nodes)?;
    let target = pick_str_field(req, dag_obj, "target_exhibit", "");
    if !nodes.contains_key(&target) {
        return Err("target_exhibit missing from nodes".to_string());
    }
    let profile = pick_str_field(req, dag_obj, "policy_profile", "strict_echr_cpc");
    Ok(ParsedTaintDag {
        nodes,
        edges,
        target,
        profile,
    })
}

fn verify_optional_digest(given_hex: &str, expected_hex: &str) -> bool {
    if given_hex.is_empty() {
        return true;
    }
    is_lower_hex64(given_hex) && is_lower_hex64(expected_hex) && ct_str_eq(given_hex, expected_hex)
}

fn payload_hex_ok(sha: &str) -> bool {
    sha.is_empty() || is_lower_hex64(sha)
}

fn edge_digest_valid(e: &CustodyEdge, src_node: &TaintNode, dst_node: &TaintNode) -> bool {
    if !payload_hex_ok(&src_node.payload_sha256) || !payload_hex_ok(&dst_node.payload_sha256) {
        return false;
    }
    if !verify_optional_digest(&e.parent_sha256, &src_node.payload_sha256) {
        return false;
    }
    if e.custody_sha256.is_empty() {
        return true;
    }
    let expected =
        compute_custody_link_sha256(&e.src, &e.dst, &src_node.payload_sha256, &e.custodian);
    is_lower_hex64(&src_node.payload_sha256) && verify_optional_digest(&e.custody_sha256, &expected)
}

fn find_broken_custody_path(
    anc: &BTreeSet<String>,
    nodes: &BTreeMap<String, TaintNode>,
    edges: &[CustodyEdge],
    pair_edges: &[(String, String)],
    target: &str,
) -> Vec<String> {
    for id in anc {
        if !payload_hex_ok(&nodes[id].payload_sha256) {
            let starts = BTreeSet::from([id.clone()]);
            return shortest_lex_path(&starts, target, anc, pair_edges);
        }
    }
    for e in edges {
        if anc.contains(&e.src)
            && anc.contains(&e.dst)
            && !edge_digest_valid(e, &nodes[&e.src], &nodes[&e.dst])
        {
            let starts = BTreeSet::from([e.dst.clone()]);
            let mut full = vec![e.src.clone()];
            full.extend(shortest_lex_path(&starts, target, anc, pair_edges));
            return full;
        }
    }
    Vec::new()
}

fn shortest_distance_from_set(
    starts: &BTreeSet<String>,
    target: &str,
    edges: &[(String, String)],
) -> i64 {
    let mut fwd: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (u, v) in edges {
        fwd.entry(u.clone()).or_default().push(v.clone());
    }
    let mut dist: BTreeMap<String, i64> = starts.iter().map(|s| (s.clone(), 0)).collect();
    let mut q: VecDeque<String> = starts.iter().cloned().collect();
    while let Some(u) = q.pop_front() {
        let d = dist[&u];
        if u == target {
            return d;
        }
        for v in fwd.get(&u).into_iter().flatten() {
            if !dist.contains_key(v) {
                dist.insert(v.clone(), d + 1);
                q.push_back(v.clone());
            }
        }
    }
    -1
}

fn eval_inevitable(
    target_node: &TaintNode,
    nodes: &BTreeMap<String, TaintNode>,
    lawful_roots_all: &BTreeSet<String>,
    taint_nodes: &BTreeSet<String>,
) -> (bool, String) {
    let root_id = &target_node.pre_taint_root_id;
    let min_taint_ts = taint_nodes
        .iter()
        .map(|id| nodes[id].timestamp_ms)
        .min()
        .unwrap_or(0);
    let ok = lawful_roots_all.contains(root_id)
        && is_lower_hex64(&target_node.commitment_sha256)
        && nodes[root_id].timestamp_ms < min_taint_ts;
    let reason = if ok {
        "ADMISSIBLE_EXCEPTION_INEVITABLE_DISCOVERY"
    } else {
        "INADMISSIBLE_TAINT_DOMINATED"
    };
    (ok, reason.to_string())
}

fn eval_attenuation(
    target_node: &TaintNode,
    has_custody_gap: bool,
    taint_nodes: &BTreeSet<String>,
    anc_pairs: &[(String, String)],
) -> (bool, String) {
    let dist = shortest_distance_from_set(taint_nodes, &target_node.id, anc_pairs);
    let ok = !has_custody_gap
        && target_node.attenuation_hops >= 3
        && dist >= 3
        && is_lower_hex64(&target_node.commitment_sha256);
    let reason = if ok {
        "ADMISSIBLE_EXCEPTION_ATTENUATION"
    } else {
        "INADMISSIBLE_TAINT_DOMINATED"
    };
    (ok, reason.to_string())
}

fn eval_good_faith(
    target_node: &TaintNode,
    has_custody_gap: bool,
    policy_profile: &str,
) -> (bool, String) {
    let ok = !has_custody_gap
        && policy_profile == "us_leon_good_faith"
        && is_lower_hex64(&target_node.warrant_digest_sha256);
    let reason = if ok {
        "ADMISSIBLE_EXCEPTION_GOOD_FAITH"
    } else {
        "INADMISSIBLE_TAINT_DOMINATED"
    };
    (ok, reason.to_string())
}

fn evaluate_statutory_exception(
    target_node: &TaintNode,
    nodes: &BTreeMap<String, TaintNode>,
    lawful_roots_all: &BTreeSet<String>,
    taint_nodes: &BTreeSet<String>,
    anc_pairs: &[(String, String)],
    policy_profile: &str,
) -> (bool, String) {
    let has_gap = taint_nodes.iter().any(|id| nodes[id].taint == "CUSTODY_GAP");
    match target_node.exception_kind.as_str() {
        "INEVITABLE_DISCOVERY" => eval_inevitable(target_node, nodes, lawful_roots_all, taint_nodes),
        "ATTENUATION" => eval_attenuation(target_node, has_gap, taint_nodes, anc_pairs),
        "GOOD_FAITH" => eval_good_faith(target_node, has_gap, policy_profile),
        "INDEPENDENT_SOURCE" => (false, "INADMISSIBLE_PSEUDO_INDEPENDENT_FORK".to_string()),
        _ => (false, "INADMISSIBLE_TAINT_DOMINATED".to_string()),
    }
}

fn build_sealed_response(mut core: BTreeMap<String, JsonVal>) -> JsonVal {
    let canonical = to_canonical_json(&JsonVal::Obj(core.clone()));
    let receipt = sha256_hex(&canonical);
    core.insert("ok".to_string(), JsonVal::Bool(true));
    core.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(core)
}

fn collect_lawful_roots(
    nodes: &BTreeMap<String, TaintNode>,
    pair_edges: &[(String, String)],
) -> BTreeSet<String> {
    let mut in_deg: BTreeMap<String, usize> = nodes.keys().map(|k| (k.clone(), 0)).collect();
    for (_, v) in pair_edges {
        if let Some(d) = in_deg.get_mut(v) {
            *d += 1;
        }
    }
    let has_explicit_root = nodes.values().any(|n| n.kind == "root");
    nodes
        .values()
        .filter(|n| in_deg[&n.id] == 0 && n.taint == "NONE" && (!has_explicit_root || n.kind == "root"))
        .map(|n| n.id.clone())
        .collect()
}

pub fn handle_compute_taint_mincut(req: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let pd = parse_dag(req)?;
    let (nodes, edges, target) = (pd.nodes, pd.edges, pd.target);
    let all_ids: BTreeSet<String> = nodes.keys().cloned().collect();
    let pair_edges: Vec<(String, String)> =
        edges.iter().map(|e| (e.src.clone(), e.dst.clone())).collect();
    let Some(topo) = kahn_topological_order(&all_ids, &pair_edges) else {
        let mut core = BTreeMap::new();
        core.insert("mincut_size".to_string(), JsonVal::Num(0));
        core.insert("reason".to_string(), JsonVal::Str("CYCLIC_CUSTODY_DAG".to_string()));
        core.insert("taint_dominators".to_string(), JsonVal::Arr(Vec::new()));
        core.insert("taint_mincut".to_string(), JsonVal::Arr(Vec::new()));
        core.insert("target_exhibit".to_string(), JsonVal::Str(target));
        return Ok(build_sealed_response(core));
    };
    let anc = ancestors_of(&target, &pair_edges);
    let anc_pairs: Vec<(String, String)> = pair_edges
        .into_iter()
        .filter(|(u, v)| anc.contains(u) && anc.contains(v))
        .collect();
    let taint_nodes: BTreeSet<String> = anc
        .iter()
        .filter(|id| nodes[*id].taint != "NONE")
        .cloned()
        .collect();
    let contaminated = reachable_from_set(&taint_nodes, &anc, &anc_pairs);
    let topo_anc: Vec<String> = topo.into_iter().filter(|id| anc.contains(id)).collect();
    let dom = compute_dag_dominators(&topo_anc, &anc_pairs, &target);
    let taint_doms: Vec<JsonVal> = dom
        .into_iter()
        .filter(|id| contaminated.contains(id))
        .map(JsonVal::Str)
        .collect();
    let (flow, cut) = min_lex_vertex_cut(&anc, &taint_nodes, &target, &anc_pairs, false);
    let mut core = BTreeMap::new();
    core.insert("mincut_size".to_string(), JsonVal::Num(flow as i64));
    core.insert("reason".to_string(), JsonVal::Str("OK".to_string()));
    core.insert("taint_dominators".to_string(), JsonVal::Arr(taint_doms));
    core.insert(
        "taint_mincut".to_string(),
        JsonVal::Arr(cut.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert("target_exhibit".to_string(), JsonVal::Str(target));
    Ok(build_sealed_response(core))
}

fn cyclic_admissibility_response(target: String, profile: String) -> JsonVal {
    let mut core = BTreeMap::new();
    core.insert("broken_custody_path".to_string(), JsonVal::Arr(Vec::new()));
    core.insert("clean_independent_path".to_string(), JsonVal::Arr(Vec::new()));
    core.insert("gafgen_blocked".to_string(), JsonVal::Bool(false));
    core.insert("mincut_size".to_string(), JsonVal::Num(0));
    core.insert("policy_profile".to_string(), JsonVal::Str(profile));
    core.insert("reason".to_string(), JsonVal::Str("CYCLIC_CUSTODY_DAG".to_string()));
    core.insert("taint_dominators".to_string(), JsonVal::Arr(Vec::new()));
    core.insert("taint_mincut".to_string(), JsonVal::Arr(Vec::new()));
    core.insert("target_exhibit".to_string(), JsonVal::Str(target));
    core.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    build_sealed_response(core)
}

struct AdmissibilityCtx<'a> {
    broken_path: &'a [String],
    taint_nodes: &'a BTreeSet<String>,
    clean_path: &'a [String],
    target_node: &'a TaintNode,
    nodes: &'a BTreeMap<String, TaintNode>,
    lawful_all: &'a BTreeSet<String>,
    anc_pairs: &'a [(String, String)],
    profile: &'a str,
}

fn decide_admissibility(ctx: &AdmissibilityCtx<'_>) -> (&'static str, String, bool) {
    if !ctx.broken_path.is_empty() {
        return ("BLACK", "BROKEN_CUSTODY_SHA256".to_string(), false);
    }
    if ctx.taint_nodes.is_empty() {
        let ok = !ctx.clean_path.is_empty();
        let r = if ok { "ADMISSIBLE_UNTAINTED" } else { "UNGROUNDED_NO_LAWFUL_ROOT" };
        return (if ok { "WHITE" } else { "BLACK" }, r.to_string(), false);
    }
    if !ctx.clean_path.is_empty() {
        return ("WHITE", "ADMISSIBLE_INDEPENDENT_SOURCE".to_string(), false);
    }
    let gafgen = ctx
        .taint_nodes
        .iter()
        .any(|id| ctx.nodes[id].taint == "FUNDAMENTAL_RIGHTS_GAFGEN");
    if gafgen {
        return ("BLACK", "GAFGEN_FUNDAMENTAL_RIGHTS_ABSOLUTE_BAR".to_string(), true);
    }
    let (ok, r) = evaluate_statutory_exception(
        ctx.target_node,
        ctx.nodes,
        ctx.lawful_all,
        ctx.taint_nodes,
        ctx.anc_pairs,
        ctx.profile,
    );
    (if ok { "WHITE" } else { "BLACK" }, r, false)
}

fn resolve_gap_broken_path(
    broken_path: Vec<String>,
    verdict: &str,
    taint_nodes: &BTreeSet<String>,
    nodes: &BTreeMap<String, TaintNode>,
    target: &str,
    anc: &BTreeSet<String>,
    anc_pairs: &[(String, String)],
) -> Vec<String> {
    if !broken_path.is_empty() || verdict != "BLACK" {
        return broken_path;
    }
    let gap_nodes: BTreeSet<String> = taint_nodes
        .iter()
        .filter(|id| nodes[*id].taint == "CUSTODY_GAP")
        .cloned()
        .collect();
    if gap_nodes.is_empty() {
        Vec::new()
    } else {
        shortest_lex_path(&gap_nodes, target, anc, anc_pairs)
    }
}

pub fn handle_prove_admissibility(req: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let pd = parse_dag(req)?;
    let (nodes, edges, target, profile) = (pd.nodes, pd.edges, pd.target, pd.profile);
    let all_ids: BTreeSet<String> = nodes.keys().cloned().collect();
    let pair_edges: Vec<(String, String)> =
        edges.iter().map(|e| (e.src.clone(), e.dst.clone())).collect();
    let Some(topo) = kahn_topological_order(&all_ids, &pair_edges) else {
        return Ok(cyclic_admissibility_response(target, profile));
    };
    let anc = ancestors_of(&target, &pair_edges);
    let anc_pairs: Vec<(String, String)> = pair_edges
        .iter()
        .filter(|(u, v)| anc.contains(u) && anc.contains(v))
        .cloned()
        .collect();
    let broken_path = find_broken_custody_path(&anc, &nodes, &edges, &anc_pairs, &target);
    let taint_nodes: BTreeSet<String> = anc
        .iter()
        .filter(|id| nodes[*id].taint != "NONE")
        .cloned()
        .collect();
    let contaminated = reachable_from_set(&taint_nodes, &anc, &anc_pairs);
    let lawful_all = collect_lawful_roots(&nodes, &pair_edges);
    let mut clean_nodes: BTreeSet<String> = anc.difference(&contaminated).cloned().collect();
    if !taint_nodes.contains(&target) {
        clean_nodes.insert(target.clone());
    }
    let clean_path = shortest_lex_path(&lawful_all, &target, &clean_nodes, &anc_pairs);
    let topo_anc: Vec<String> = topo.into_iter().filter(|id| anc.contains(id)).collect();
    let dom = compute_dag_dominators(&topo_anc, &anc_pairs, &target);
    let taint_doms: Vec<JsonVal> = dom
        .into_iter()
        .filter(|id| contaminated.contains(id))
        .map(JsonVal::Str)
        .collect();
    let (flow, cut) = min_lex_vertex_cut(&anc, &taint_nodes, &target, &anc_pairs, false);
    let ctx = AdmissibilityCtx {
        broken_path: &broken_path,
        taint_nodes: &taint_nodes,
        clean_path: &clean_path,
        target_node: &nodes[&target],
        nodes: &nodes,
        lawful_all: &lawful_all,
        anc_pairs: &anc_pairs,
        profile: &profile,
    };
    let (verdict, reason, gafgen_blocked) = decide_admissibility(&ctx);
    let final_broken = resolve_gap_broken_path(
        broken_path,
        verdict,
        &taint_nodes,
        &nodes,
        &target,
        &anc,
        &anc_pairs,
    );
    let mut core = BTreeMap::new();
    core.insert(
        "broken_custody_path".to_string(),
        JsonVal::Arr(final_broken.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert(
        "clean_independent_path".to_string(),
        JsonVal::Arr(clean_path.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert("gafgen_blocked".to_string(), JsonVal::Bool(gafgen_blocked));
    core.insert("mincut_size".to_string(), JsonVal::Num(flow as i64));
    core.insert("policy_profile".to_string(), JsonVal::Str(profile));
    core.insert("reason".to_string(), JsonVal::Str(reason));
    core.insert("taint_dominators".to_string(), JsonVal::Arr(taint_doms));
    core.insert(
        "taint_mincut".to_string(),
        JsonVal::Arr(cut.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert("target_exhibit".to_string(), JsonVal::Str(target));
    core.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    Ok(build_sealed_response(core))
}
