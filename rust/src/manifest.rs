use std::collections::{BTreeMap, BTreeSet};

use crate::flow::{ancestors_of, kahn_topological_order, reachable_from_set};
use crate::json_io::{get_bool, get_i64, get_str, to_canonical_json, JsonVal};
use crate::sha256::{ct_str_eq, is_lower_hex64, sha256_domain_hex, sha256_hex};
use crate::taint::MAX_DAG_NODES;

const DEFAULT_ALLOWED_OPS: &[&str] = &[
    "capture",
    "container_transcode",
    "lossless_crop",
    "metadata_strip_sidecar",
    "redact_pii",
];

#[derive(Clone, Debug)]
struct MediaNode {
    id: String,
    is_capture_root: bool,
    signed_attestation: bool,
    timestamp_ms: i64,
    content_sha256: String,
    signature_sha256: String,
    raw_payload_utf8: Option<String>,
}

#[derive(Clone, Debug)]
struct EditEdge {
    parent_id: String,
    child_id: String,
    op: String,
    ingredient_binding_sha256: String,
    metadata_stripped: bool,
    sidecar_anchor_sha256: String,
}

pub fn compute_capture_leaf_sha256(payload: &[u8]) -> String {
    sha256_domain_hex(0x00, payload)
}

pub fn compute_ingredient_edge_sha256(
    parent_sha256: &str,
    child_sha256: &str,
    op: &str,
) -> String {
    let msg = format!("{parent_sha256}:{child_sha256}:{op}");
    sha256_domain_hex(0x01, msg.as_bytes())
}

pub fn compute_sidecar_anchor_sha256(parent_sha256: &str, child_sha256: &str) -> String {
    let msg = format!("sidecar:{parent_sha256}:{child_sha256}");
    sha256_domain_hex(0x01, msg.as_bytes())
}

struct ParsedManifest {
    nodes: BTreeMap<String, MediaNode>,
    edges: Vec<EditEdge>,
    target: String,
    allowed_ops: BTreeSet<String>,
    trusted_sidecars: Vec<String>,
    max_skew_ms: i64,
}

fn parse_media_node(obj: &BTreeMap<String, JsonVal>) -> Result<MediaNode, String> {
    let id = get_str(obj, "id", "");
    if id.is_empty() {
        return Err("manifest node id must be non-empty".to_string());
    }
    let raw_payload_utf8 = obj
        .get("raw_payload")
        .and_then(JsonVal::as_str)
        .map(ToString::to_string);
    let mut content_sha256 = get_str(obj, "content_sha256", "");
    if content_sha256.is_empty() {
        if let Some(ref raw) = raw_payload_utf8 {
            content_sha256 = compute_capture_leaf_sha256(raw.as_bytes());
        }
    }
    Ok(MediaNode {
        id,
        is_capture_root: get_bool(obj, "is_capture_root", false),
        signed_attestation: get_bool(obj, "signed_attestation", false),
        timestamp_ms: get_i64(obj, "timestamp_ms", 0),
        content_sha256,
        signature_sha256: get_str(obj, "signature_sha256", ""),
        raw_payload_utf8,
    })
}

fn parse_manifest_nodes(
    m_obj: &BTreeMap<String, JsonVal>,
) -> Result<BTreeMap<String, MediaNode>, String> {
    let raw_nodes = m_obj
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .ok_or("missing manifest nodes")?;
    if raw_nodes.is_empty() || raw_nodes.len() > MAX_DAG_NODES {
        return Err("manifest nodes count out of bounds".to_string());
    }
    let mut nodes = BTreeMap::new();
    for item in raw_nodes {
        let obj = item.as_obj().ok_or("manifest node must be object")?;
        let n = parse_media_node(obj)?;
        if nodes.insert(n.id.clone(), n).is_some() {
            return Err("duplicate manifest node id".to_string());
        }
    }
    Ok(nodes)
}

fn first_nonempty(obj: &BTreeMap<String, JsonVal>, k1: &str, k2: &str) -> String {
    let v1 = get_str(obj, k1, "");
    if v1.is_empty() {
        get_str(obj, k2, "")
    } else {
        v1
    }
}

fn parse_manifest_edges(
    m_obj: &BTreeMap<String, JsonVal>,
    nodes: &BTreeMap<String, MediaNode>,
) -> Result<Vec<EditEdge>, String> {
    let Some(raw_edges) = m_obj.get("edges").and_then(JsonVal::as_arr) else {
        return Ok(Vec::new());
    };
    let mut edges = Vec::new();
    for item in raw_edges {
        let obj = item.as_obj().ok_or("manifest edge must be object")?;
        let parent_id = first_nonempty(obj, "parent_id", "src");
        let child_id = first_nonempty(obj, "child_id", "dst");
        if !nodes.contains_key(&parent_id) || !nodes.contains_key(&child_id) {
            return Err("manifest edge endpoint missing".to_string());
        }
        edges.push(EditEdge {
            parent_id,
            child_id,
            op: get_str(obj, "op", ""),
            ingredient_binding_sha256: get_str(obj, "ingredient_binding_sha256", ""),
            metadata_stripped: get_bool(obj, "metadata_stripped", false),
            sidecar_anchor_sha256: get_str(obj, "sidecar_anchor_sha256", ""),
        });
    }
    edges.sort_by(|a, b| (&a.parent_id, &a.child_id, &a.op).cmp(&(&b.parent_id, &b.child_id, &b.op)));
    Ok(edges)
}

fn extract_str_list(
    req: &BTreeMap<String, JsonVal>,
    m_obj: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Option<Vec<String>> {
    req.get(key)
        .or_else(|| m_obj.get(key))
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(ToString::to_string)
                .collect()
        })
}

fn parse_manifest(req: &BTreeMap<String, JsonVal>) -> Result<ParsedManifest, String> {
    let m_obj = req.get("manifest").and_then(JsonVal::as_obj).unwrap_or(req);
    let nodes = parse_manifest_nodes(m_obj)?;
    let edges = parse_manifest_edges(m_obj, &nodes)?;
    let t1 = get_str(req, "target_exhibit", "");
    let target = if t1.is_empty() {
        get_str(m_obj, "target_exhibit", "")
    } else {
        t1
    };
    if !nodes.contains_key(&target) {
        return Err("target_exhibit missing from manifest".to_string());
    }
    let allowed_ops: BTreeSet<String> = extract_str_list(req, m_obj, "allowed_ops")
        .map(|v| v.into_iter().collect())
        .unwrap_or_else(|| DEFAULT_ALLOWED_OPS.iter().map(|s| (*s).to_string()).collect());
    let trusted_sidecars =
        extract_str_list(req, m_obj, "trusted_sidecar_anchors").unwrap_or_default();
    let max_skew_ms = req
        .get("max_skew_ms")
        .and_then(JsonVal::as_i64)
        .unwrap_or_else(|| get_i64(m_obj, "max_skew_ms", 0));
    if max_skew_ms < 0 {
        return Err("max_skew_ms must be >= 0".to_string());
    }
    Ok(ParsedManifest {
        nodes,
        edges,
        target,
        allowed_ops,
        trusted_sidecars,
        max_skew_ms,
    })
}

fn check_edge_binding_or_sidecar(
    e: &EditEdge,
    parent: &MediaNode,
    child: &MediaNode,
    trusted_sidecars: &[String],
) -> Option<&'static str> {
    if e.metadata_stripped {
        let expected = compute_sidecar_anchor_sha256(&parent.content_sha256, &child.content_sha256);
        let ok = is_lower_hex64(&e.sidecar_anchor_sha256)
            && ct_str_eq(&e.sidecar_anchor_sha256, &expected)
            && trusted_sidecars
                .iter()
                .any(|anchor| ct_str_eq(&e.sidecar_anchor_sha256, anchor));
        return (!ok).then_some("UNANCHORED_HOP");
    }
    if e.ingredient_binding_sha256.is_empty() {
        return Some("UNANCHORED_HOP");
    }
    let expected =
        compute_ingredient_edge_sha256(&parent.content_sha256, &child.content_sha256, &e.op);
    let valid = is_lower_hex64(&e.ingredient_binding_sha256)
        && ct_str_eq(&e.ingredient_binding_sha256, &expected);
    (!valid).then_some("HASH_GAP")
}

fn check_edge_violations(
    e: &EditEdge,
    parent: &MediaNode,
    child: &MediaNode,
    pm: &ParsedManifest,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    if child.timestamp_ms.saturating_add(pm.max_skew_ms) < parent.timestamp_ms {
        out.push((e.parent_id.clone(), e.child_id.clone(), "CLOCK_INVERSION".to_string()));
    }
    if !pm.allowed_ops.contains(&e.op) {
        out.push((
            e.parent_id.clone(),
            e.child_id.clone(),
            "FORBIDDEN_GENERATIVE_OP".to_string(),
        ));
    }
    if !is_lower_hex64(&parent.content_sha256) || !is_lower_hex64(&child.content_sha256) {
        out.push((e.parent_id.clone(), e.child_id.clone(), "HASH_GAP".to_string()));
        return out;
    }
    if let Some(code) = check_edge_binding_or_sidecar(e, parent, child, &pm.trusted_sidecars) {
        out.push((e.parent_id.clone(), e.child_id.clone(), code.to_string()));
    }
    out
}

fn check_root_violations(root: &MediaNode) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let payload_bad = match root.raw_payload_utf8 {
        Some(ref raw) => !ct_str_eq(&root.content_sha256, &compute_capture_leaf_sha256(raw.as_bytes())),
        None => false,
    };
    if !is_lower_hex64(&root.content_sha256) || payload_bad {
        out.push(("<root>".to_string(), root.id.clone(), "HASH_GAP".to_string()));
    }
    if !root.is_capture_root
        || !root.signed_attestation
        || !is_lower_hex64(&root.signature_sha256)
    {
        out.push(("<unanchored>".to_string(), root.id.clone(), "UNANCHORED_HOP".to_string()));
    }
    out
}

fn seal_manifest_response(mut core: BTreeMap<String, JsonVal>) -> JsonVal {
    let canonical = to_canonical_json(&JsonVal::Obj(core.clone()));
    let receipt = sha256_hex(&canonical);
    core.insert("ok".to_string(), JsonVal::Bool(true));
    core.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(core)
}

fn cyclic_manifest_response(target: String) -> JsonVal {
    let win = vec![
        JsonVal::Str("<cycle>".to_string()),
        JsonVal::Str(target.clone()),
        JsonVal::Str("HASH_GAP".to_string()),
    ];
    let mut core = BTreeMap::new();
    core.insert(
        "corroboration_label".to_string(),
        JsonVal::Str("SINGLE_CAPTURE_ROOT_REQUIRES_CORROBORATION".to_string()),
    );
    core.insert("distinct_capture_roots".to_string(), JsonVal::Arr(Vec::new()));
    core.insert("primary_tamper_window".to_string(), JsonVal::Arr(win.clone()));
    core.insert(
        "provenance_scope".to_string(),
        JsonVal::Str("CRYPTOGRAPHIC_MANIFEST_CONTINUITY".to_string()),
    );
    core.insert("reason".to_string(), JsonVal::Str("CYCLIC_MANIFEST_DAG".to_string()));
    core.insert("requires_external_corroboration".to_string(), JsonVal::Bool(true));
    core.insert("tamper_windows".to_string(), JsonVal::Arr(vec![JsonVal::Arr(win)]));
    core.insert("target_exhibit".to_string(), JsonVal::Str(target));
    core.insert("verdict".to_string(), JsonVal::Str("BLACK".to_string()));
    core.insert("verified_prefix_nodes".to_string(), JsonVal::Arr(Vec::new()));
    seal_manifest_response(core)
}

fn collect_ancestor_roots(anc: &BTreeSet<String>, pair_edges: &[(String, String)]) -> Vec<String> {
    let mut in_deg: BTreeMap<String, usize> = anc.iter().map(|k| (k.clone(), 0)).collect();
    for (u, v) in pair_edges {
        if anc.contains(u) && anc.contains(v) {
            *in_deg.entry(v.clone()).or_insert(0) += 1;
        }
    }
    in_deg
        .into_iter()
        .filter(|(_, d)| *d == 0)
        .map(|(k, _)| k)
        .collect()
}

fn evaluate_manifest_edges(
    pm: &ParsedManifest,
    anc: &BTreeSet<String>,
    windows: &mut BTreeSet<(String, String, String)>,
) -> (Vec<(String, String)>, BTreeSet<String>) {
    let mut clean_edges = Vec::new();
    let mut tainted_children = BTreeSet::new();
    for e in &pm.edges {
        if !anc.contains(&e.parent_id) || !anc.contains(&e.child_id) {
            continue;
        }
        let viols = check_edge_violations(
            e,
            &pm.nodes[&e.parent_id],
            &pm.nodes[&e.child_id],
            pm,
        );
        if viols.is_empty() {
            clean_edges.push((e.parent_id.clone(), e.child_id.clone()));
        } else {
            tainted_children.insert(e.child_id.clone());
            windows.extend(viols);
        }
    }
    (clean_edges, tainted_children)
}

fn assemble_manifest_response(
    target: String,
    win_list: Vec<(String, String, String)>,
    valid_roots: BTreeSet<String>,
    verified_prefix: BTreeSet<String>,
) -> JsonVal {
    let req_corrob = valid_roots.len() < 2;
    let corrob_label = if req_corrob {
        "SINGLE_CAPTURE_ROOT_REQUIRES_CORROBORATION"
    } else {
        "MULTI_CAPTURE_ROOT_ATTESTED"
    };
    let (verdict, reason, primary_json) = match win_list.first() {
        None => ("WHITE", "MANIFEST_PROVENANCE_VERIFIED".to_string(), JsonVal::Null),
        Some(first) => (
            "BLACK",
            first.2.clone(),
            JsonVal::Arr(vec![
                JsonVal::Str(first.0.clone()),
                JsonVal::Str(first.1.clone()),
                JsonVal::Str(first.2.clone()),
            ]),
        ),
    };
    let win_arr: Vec<JsonVal> = win_list
        .into_iter()
        .map(|(p, c, r)| JsonVal::Arr(vec![JsonVal::Str(p), JsonVal::Str(c), JsonVal::Str(r)]))
        .collect();
    let mut core = BTreeMap::new();
    core.insert("corroboration_label".to_string(), JsonVal::Str(corrob_label.to_string()));
    core.insert(
        "distinct_capture_roots".to_string(),
        JsonVal::Arr(valid_roots.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert("primary_tamper_window".to_string(), primary_json);
    core.insert(
        "provenance_scope".to_string(),
        JsonVal::Str("CRYPTOGRAPHIC_MANIFEST_CONTINUITY".to_string()),
    );
    core.insert("reason".to_string(), JsonVal::Str(reason));
    core.insert("requires_external_corroboration".to_string(), JsonVal::Bool(req_corrob));
    core.insert("tamper_windows".to_string(), JsonVal::Arr(win_arr));
    core.insert("target_exhibit".to_string(), JsonVal::Str(target));
    core.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    core.insert(
        "verified_prefix_nodes".to_string(),
        JsonVal::Arr(verified_prefix.into_iter().map(JsonVal::Str).collect()),
    );
    seal_manifest_response(core)
}

pub fn handle_verify_manifest(req: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let pm = parse_manifest(req)?;
    let all_ids: BTreeSet<String> = pm.nodes.keys().cloned().collect();
    let pair_edges: Vec<(String, String)> = pm
        .edges
        .iter()
        .map(|e| (e.parent_id.clone(), e.child_id.clone()))
        .collect();
    if kahn_topological_order(&all_ids, &pair_edges).is_none() {
        return Ok(cyclic_manifest_response(pm.target));
    }
    let anc = ancestors_of(&pm.target, &pair_edges);
    let roots = collect_ancestor_roots(&anc, &pair_edges);
    let mut windows: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut valid_roots = BTreeSet::new();
    for r_id in &roots {
        let r_viols = check_root_violations(&pm.nodes[r_id]);
        if r_viols.is_empty() {
            valid_roots.insert(r_id.clone());
        } else {
            windows.extend(r_viols);
        }
    }
    let (clean_edges, tainted_children) = evaluate_manifest_edges(&pm, &anc, &mut windows);
    let bad_cone = reachable_from_set(&tainted_children, &anc, &pair_edges);
    let prefix_allowed: BTreeSet<String> = anc.difference(&bad_cone).cloned().collect();
    let verified_prefix = reachable_from_set(&valid_roots, &prefix_allowed, &clean_edges);
    Ok(assemble_manifest_response(
        pm.target,
        windows.into_iter().collect(),
        valid_roots,
        verified_prefix,
    ))
}
