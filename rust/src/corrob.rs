use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::flow::{ancestors_of, kahn_topological_order, min_lex_vertex_cut};
use crate::json_io::{get_bool, get_i64, get_str, to_canonical_json, JsonVal};
use crate::sha256::sha256_hex;
use crate::taint::MAX_DAG_NODES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rat {
    pub num: i128,
    pub den: i128,
}

pub fn gcd_i128(a: i128, b: i128) -> i128 {
    let mut x = a.abs();
    let mut y = b.abs();
    while y != 0 {
        let r = x % y;
        x = y;
        y = r;
    }
    if x == 0 { 1 } else { x }
}

impl Rat {
    pub fn new(num: i128, den: i128) -> Result<Self, String> {
        if den <= 0 {
            return Err("denominator must be > 0".to_string());
        }
        if num < 0 || num > den {
            return Err("probability ratio must lie in [0, 1]".to_string());
        }
        let g = gcd_i128(num, den);
        Ok(Self {
            num: num / g,
            den: den / g,
        })
    }

    pub fn mul(self, rhs: Self) -> Result<Self, String> {
        let g1 = gcd_i128(self.num, rhs.den);
        let g2 = gcd_i128(rhs.num, self.den);
        let a = self.num / g1;
        let d = rhs.den / g1;
        let c = rhs.num / g2;
        let b = self.den / g2;
        let num = a.checked_mul(c).ok_or("RATIONAL_ARITHMETIC_OVERFLOW")?;
        let den = b.checked_mul(d).ok_or("RATIONAL_ARITHMETIC_OVERFLOW")?;
        Self::new(num, den)
    }

    pub fn complement_unit(self) -> Result<Self, String> {
        let diff = self
            .den
            .checked_sub(self.num)
            .ok_or("RATIONAL_ARITHMETIC_OVERFLOW")?;
        Self::new(diff, self.den)
    }

    pub fn cmp_exact(self, rhs: Self) -> Result<Ordering, String> {
        let lhs_prod = self
            .num
            .checked_mul(rhs.den)
            .ok_or("RATIONAL_ARITHMETIC_OVERFLOW")?;
        let rhs_prod = rhs
            .num
            .checked_mul(self.den)
            .ok_or("RATIONAL_ARITHMETIC_OVERFLOW")?;
        Ok(lhs_prod.cmp(&rhs_prod))
    }
}

#[derive(Clone, Debug)]
struct CorrobNode {
    id: String,
    kind: String,
    clue_warrant: Rat,
}

struct ParsedCorrob {
    nodes: BTreeMap<String, CorrobNode>,
    edges: Vec<(String, String)>,
    claim_id: String,
    standard: String,
    k_required: i32,
    threshold: Rat,
    strict_gt: bool,
    comprehensiveness: Rat,
    active_rebuttals: i64,
}

fn resolve_standard(name: &str) -> Result<(String, i32, Rat, bool), String> {
    let norm = name.trim().to_ascii_lowercase();
    match norm.as_str() {
        "preponderance" => Ok((norm, 1, Rat::new(1, 2)?, true)),
        "clear_and_convincing" => Ok((norm, 2, Rat::new(3, 4)?, false)),
        "beyond_reasonable_doubt" => Ok((norm, 3, Rat::new(19, 20)?, false)),
        _ => Err(format!("unsupported proof standard: {name}")),
    }
}

fn parse_corrob_node(obj: &BTreeMap<String, JsonVal>) -> Result<CorrobNode, String> {
    let id = get_str(obj, "id", "");
    if id.is_empty() {
        return Err("corroboration node id must be non-empty".to_string());
    }
    let kind = get_str(obj, "kind", "relay").to_ascii_lowercase();
    let sup = Rat::new(
        get_i64(obj, "support_num", 4) as i128,
        get_i64(obj, "support_den", 5) as i128,
    )?;
    let sec = Rat::new(
        get_i64(obj, "security_num", 1) as i128,
        get_i64(obj, "security_den", 1) as i128,
    )?;
    Ok(CorrobNode {
        id,
        kind,
        clue_warrant: sup.mul(sec)?,
    })
}

fn parse_corrob_nodes(c_obj: &BTreeMap<String, JsonVal>) -> Result<BTreeMap<String, CorrobNode>, String> {
    let raw_nodes = c_obj
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .ok_or("missing corroboration nodes")?;
    if raw_nodes.is_empty() || raw_nodes.len() > MAX_DAG_NODES {
        return Err("corroboration nodes count out of bounds".to_string());
    }
    let mut nodes = BTreeMap::new();
    for item in raw_nodes {
        let obj = item.as_obj().ok_or("corroboration node must be object")?;
        let n = parse_corrob_node(obj)?;
        if nodes.insert(n.id.clone(), n).is_some() {
            return Err("duplicate corroboration node id".to_string());
        }
    }
    Ok(nodes)
}

fn parse_corrob_edges(
    c_obj: &BTreeMap<String, JsonVal>,
    nodes: &BTreeMap<String, CorrobNode>,
) -> Result<Vec<(String, String)>, String> {
    let Some(raw_edges) = c_obj.get("edges").and_then(JsonVal::as_arr) else {
        return Ok(Vec::new());
    };
    let mut edge_set = BTreeSet::new();
    for item in raw_edges {
        let obj = item.as_obj().ok_or("edge must be object")?;
        let src = get_str(obj, "src", "");
        let dst = get_str(obj, "dst", "");
        if !nodes.contains_key(&src) || !nodes.contains_key(&dst) {
            return Err("edge endpoint missing from corroboration nodes".to_string());
        }
        edge_set.insert((src, dst));
    }
    Ok(edge_set.into_iter().collect())
}

fn pick_req_str(
    req: &BTreeMap<String, JsonVal>,
    inner: &BTreeMap<String, JsonVal>,
    key: &str,
    default: &str,
) -> String {
    let v = get_str(req, key, "");
    if v.is_empty() {
        get_str(inner, key, default)
    } else {
        v
    }
}

fn parse_comprehensiveness(
    req: &BTreeMap<String, JsonVal>,
    c_obj: &BTreeMap<String, JsonVal>,
) -> Result<Rat, String> {
    if let Some(comp_obj) = c_obj
        .get("comprehensiveness")
        .or_else(|| req.get("comprehensiveness"))
        .and_then(JsonVal::as_obj)
    {
        return Rat::new(
            get_i64(comp_obj, "num", 1) as i128,
            get_i64(comp_obj, "den", 1) as i128,
        );
    }
    Rat::new(
        get_i64(c_obj, "comprehensiveness_num", 1) as i128,
        get_i64(c_obj, "comprehensiveness_den", 1) as i128,
    )
}

fn count_active_rebuttals(
    req: &BTreeMap<String, JsonVal>,
    c_obj: &BTreeMap<String, JsonVal>,
) -> i64 {
    let Some(rebs) = c_obj
        .get("rebuttals")
        .or_else(|| req.get("rebuttals"))
        .and_then(JsonVal::as_arr)
    else {
        return 0;
    };
    rebs.iter()
        .filter_map(JsonVal::as_obj)
        .filter(|robj| !get_bool(robj, "defeated", false))
        .count() as i64
}

fn parse_corrob(req: &BTreeMap<String, JsonVal>) -> Result<ParsedCorrob, String> {
    let c_obj = req.get("dag").and_then(JsonVal::as_obj).unwrap_or(req);
    let nodes = parse_corrob_nodes(c_obj)?;
    let edges = parse_corrob_edges(c_obj, &nodes)?;
    let claim_id = pick_req_str(req, c_obj, "claim_id", "");
    if !nodes.contains_key(&claim_id) {
        return Err("claim_id missing from corroboration nodes".to_string());
    }
    let std_raw = pick_req_str(req, c_obj, "standard", "clear_and_convincing");
    let (standard, k_required, threshold, strict_gt) = resolve_standard(&std_raw)?;
    Ok(ParsedCorrob {
        nodes,
        edges,
        claim_id,
        standard,
        k_required,
        threshold,
        strict_gt,
        comprehensiveness: parse_comprehensiveness(req, c_obj)?,
        active_rebuttals: count_active_rebuttals(req, c_obj),
    })
}

fn compute_foundherentist_warrant(
    origins: &BTreeSet<String>,
    nodes: &BTreeMap<String, CorrobNode>,
    disjoint_k: usize,
    comprehensiveness: Rat,
) -> Result<Rat, String> {
    if disjoint_k == 0 || origins.is_empty() {
        return Rat::new(0, 1);
    }
    let mut clues: Vec<Rat> = origins.iter().map(|id| nodes[id].clue_warrant).collect();
    let mut err_flag: Option<String> = None;
    clues.sort_by(|a, b| match b.cmp_exact(*a) {
        Ok(ord) => ord,
        Err(e) => {
            err_flag = Some(e);
            Ordering::Equal
        }
    });
    if let Some(e) = err_flag {
        return Err(e);
    }
    let mut unexplained = Rat::new(1, 1)?;
    for q in clues.into_iter().take(disjoint_k) {
        unexplained = unexplained.mul(q.complement_unit()?)?;
    }
    unexplained.complement_unit()?.mul(comprehensiveness)
}

fn seal_corrob_response(mut core: BTreeMap<String, JsonVal>) -> JsonVal {
    let canonical = to_canonical_json(&JsonVal::Obj(core.clone()));
    let receipt = sha256_hex(&canonical);
    core.insert("ok".to_string(), JsonVal::Bool(true));
    core.insert("receipt_sha256".to_string(), JsonVal::Str(receipt));
    JsonVal::Obj(core)
}

fn build_corrob_response(
    pc: &ParsedCorrob,
    disjoint_paths: i32,
    origins: Vec<String>,
    cut: Vec<String>,
    warrant: Rat,
    verdict: &str,
    reason: &str,
) -> JsonVal {
    let mut core = BTreeMap::new();
    core.insert("active_rebuttals".to_string(), JsonVal::Num(pc.active_rebuttals));
    core.insert("claim_id".to_string(), JsonVal::Str(pc.claim_id.clone()));
    core.insert("disjoint_paths".to_string(), JsonVal::Num(disjoint_paths as i64));
    core.insert(
        "grounded_origins".to_string(),
        JsonVal::Arr(origins.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert("k_required".to_string(), JsonVal::Num(pc.k_required as i64));
    core.insert("reason".to_string(), JsonVal::Str(reason.to_string()));
    core.insert("standard".to_string(), JsonVal::Str(pc.standard.clone()));
    core.insert(
        "threshold_ratio".to_string(),
        JsonVal::Str(format!("{}/{}", pc.threshold.num, pc.threshold.den)),
    );
    core.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    core.insert(
        "vertex_cut".to_string(),
        JsonVal::Arr(cut.into_iter().map(JsonVal::Str).collect()),
    );
    core.insert(
        "warrant_ratio".to_string(),
        JsonVal::Str(format!("{}/{}", warrant.num, warrant.den)),
    );
    seal_corrob_response(core)
}

fn decide_corrob_verdict(
    pc: &ParsedCorrob,
    disjoint_paths: i32,
    ord: Ordering,
) -> (&'static str, &'static str) {
    let thresh_ok = if pc.strict_gt {
        ord == Ordering::Greater
    } else {
        ord != Ordering::Less
    };
    if pc.active_rebuttals > 0 {
        ("BLACK", "ACTIVE_UNREFUTED_REBUTTAL")
    } else if disjoint_paths < pc.k_required {
        ("BLACK", "INSUFFICIENT_DISJOINT_PATHS")
    } else if !thresh_ok {
        ("BLACK", "WARRANT_BELOW_STANDARD_THRESHOLD")
    } else {
        ("WHITE", "CORROBORATION_PROVEN")
    }
}

pub fn handle_prove_corroboration(req: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let pc = parse_corrob(req)?;
    let zero_rat = Rat::new(0, 1)?;
    let all_ids: BTreeSet<String> = pc.nodes.keys().cloned().collect();
    if kahn_topological_order(&all_ids, &pc.edges).is_none() {
        return Ok(build_corrob_response(
            &pc,
            0,
            Vec::new(),
            Vec::new(),
            zero_rat,
            "BLACK",
            "CYCLIC_CITATION_RING",
        ));
    }
    let anc = ancestors_of(&pc.claim_id, &pc.edges);
    let anc_edges: Vec<(String, String)> = pc
        .edges
        .iter()
        .filter(|(u, v)| anc.contains(u) && anc.contains(v))
        .cloned()
        .collect();
    let origins: BTreeSet<String> = anc
        .iter()
        .filter(|id| id.as_str() != pc.claim_id && pc.nodes[*id].kind == "origin")
        .cloned()
        .collect();
    if origins.is_empty() {
        return Ok(build_corrob_response(
            &pc,
            0,
            Vec::new(),
            Vec::new(),
            zero_rat,
            "BLACK",
            "NO_GROUNDED_PRIMARY_ORIGIN",
        ));
    }
    let (disjoint_paths, cut) =
        min_lex_vertex_cut(&anc, &origins, &pc.claim_id, &anc_edges, true);
    let warrant = compute_foundherentist_warrant(
        &origins,
        &pc.nodes,
        disjoint_paths.max(0) as usize,
        pc.comprehensiveness,
    )?;
    let (verdict, reason) = decide_corrob_verdict(&pc, disjoint_paths, warrant.cmp_exact(pc.threshold)?);
    Ok(build_corrob_response(
        &pc,
        disjoint_paths,
        origins.into_iter().collect(),
        cut,
        warrant,
        verdict,
        reason,
    ))
}
