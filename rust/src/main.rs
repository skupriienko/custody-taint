#![forbid(unsafe_code)]

mod corrob;
mod flow;
mod json_io;
mod manifest;
mod sha256;
mod taint;

use std::collections::BTreeMap;
use std::io::{self, Read};

use corrob::handle_prove_corroboration;
use json_io::{get_str, parse_json, to_canonical_json, JsonVal};
use manifest::handle_verify_manifest;
use sha256::has_bidi_or_nul;
use taint::{handle_compute_taint_mincut, handle_prove_admissibility};

const MAX_STDIN_BYTES: usize = 4_194_304;

fn error_json(msg: &str) -> String {
    let mut map = BTreeMap::new();
    map.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    map.insert("ok".to_string(), JsonVal::Bool(false));
    to_canonical_json(&JsonVal::Obj(map))
}

fn dispatch_request(raw: &str) -> Result<JsonVal, String> {
    if raw.len() > MAX_STDIN_BYTES {
        return Err("PAYLOAD_TOO_LARGE".to_string());
    }
    if has_bidi_or_nul(raw) {
        return Err("REJECTED_BIDI_OR_NUL".to_string());
    }
    let parsed = parse_json(raw)?;
    let obj = parsed.as_obj().ok_or("request must be json object")?;
    let cmd = get_str(obj, "cmd", "");
    match cmd.as_str() {
        "ping" => {
            let mut res = BTreeMap::new();
            res.insert("engine".to_string(), JsonVal::Str("pure-safe-rust".to_string()));
            res.insert("ok".to_string(), JsonVal::Bool(true));
            res.insert("version".to_string(), JsonVal::Str("0.1.0".to_string()));
            Ok(JsonVal::Obj(res))
        }
        "prove_admissibility" => handle_prove_admissibility(obj),
        "compute_taint_mincut" => handle_compute_taint_mincut(obj),
        "verify_manifest" | "isolate_tamper_window" => handle_verify_manifest(obj),
        "prove_corroboration" => handle_prove_corroboration(obj),
        _ => Err(format!("unknown cmd: {cmd}")),
    }
}

fn main() {
    let mut buf = Vec::new();
    if io::stdin()
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        println!("{}", error_json("STDIN_READ_ERROR"));
        std::process::exit(1);
    }
    if buf.len() > MAX_STDIN_BYTES {
        println!("{}", error_json("PAYLOAD_TOO_LARGE"));
        std::process::exit(1);
    }
    let Ok(input_str) = String::from_utf8(buf) else {
        println!("{}", error_json("INVALID_UTF8"));
        std::process::exit(1);
    };
    match dispatch_request(&input_str) {
        Ok(val) => println!("{}", to_canonical_json(&val)),
        Err(e) => {
            println!("{}", error_json(&e));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corrob::Rat;
    use crate::manifest::{compute_capture_leaf_sha256, compute_ingredient_edge_sha256};
    use crate::sha256::sha256_hex;
    use crate::taint::compute_custody_link_sha256;

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_ping_and_bidi_rejection() {
        let resp = dispatch_request(r#"{"cmd":"ping"}"#).expect("ping ok");
        let obj = resp.as_obj().expect("obj");
        assert_eq!(obj.get("ok"), Some(&JsonVal::Bool(true)));
        assert!(dispatch_request("{\"cmd\":\"ping\",\"x\":\"\u{202e}\"}").is_err());
    }

    #[test]
    fn test_taint_gafgen_blocks_good_faith() {
        let h_root = sha256_hex("coerced-confession");
        let h_ex = sha256_hex("derived-weapon");
        let link = compute_custody_link_sha256("r1", "e1", &h_root, "detective");
        let warrant = sha256_hex("warrant-doc");
        let req = format!(
            r#"{{"cmd":"prove_admissibility","policy_profile":"us_leon_good_faith","target_exhibit":"e1","nodes":[{{"id":"r1","kind":"root","taint":"FUNDAMENTAL_RIGHTS_GAFGEN","payload_sha256":"{h_root}"}},{{"id":"e1","kind":"exhibit","payload_sha256":"{h_ex}","exception":{{"kind":"good_faith","warrant_digest_sha256":"{warrant}"}}}}],"edges":[{{"src":"r1","dst":"e1","custodian":"detective","custody_sha256":"{link}"}}]}}"#
        );
        let res = dispatch_request(&req).expect("ok");
        let obj = res.as_obj().expect("obj");
        assert_eq!(obj.get("verdict"), Some(&JsonVal::Str("BLACK".to_string())));
        assert_eq!(
            obj.get("reason"),
            Some(&JsonVal::Str("GAFGEN_FUNDAMENTAL_RIGHTS_ABSOLUTE_BAR".to_string()))
        );
        assert_eq!(obj.get("gafgen_blocked"), Some(&JsonVal::Bool(true)));
    }

    #[test]
    fn test_manifest_domain_separated_chain() {
        let root_h = compute_capture_leaf_sha256(b"raw-frame-001");
        let sig_h = sha256_hex("hw-secure-enclave-sig");
        let child_h = compute_capture_leaf_sha256(b"cropped-frame-001");
        let bind_h = compute_ingredient_edge_sha256(&root_h, &child_h, "lossless_crop");
        let req = format!(
            r#"{{"cmd":"verify_manifest","target_exhibit":"c1","nodes":[{{"id":"c0","is_capture_root":true,"signed_attestation":true,"timestamp_ms":1000,"content_sha256":"{root_h}","signature_sha256":"{sig_h}"}},{{"id":"c1","timestamp_ms":2000,"content_sha256":"{child_h}"}}],"edges":[{{"parent_id":"c0","child_id":"c1","op":"lossless_crop","ingredient_binding_sha256":"{bind_h}"}}]}}"#
        );
        let res = dispatch_request(&req).expect("ok");
        let obj = res.as_obj().expect("obj");
        assert_eq!(obj.get("verdict"), Some(&JsonVal::Str("WHITE".to_string())));
    }

    #[test]
    fn test_corrob_single_relay_diamond_and_rational_exact() {
        let r1 = Rat::new(500_000_000_000_000_001, 1_000_000_000_000_000_000).expect("rat");
        let half = Rat::new(1, 2).expect("half");
        assert_eq!(r1.cmp_exact(half).expect("cmp"), std::cmp::Ordering::Greater);

        let req = r#"{"cmd":"prove_corroboration","claim_id":"claim","standard":"clear_and_convincing","nodes":[{"id":"o1","kind":"origin","support_num":9,"support_den":10},{"id":"o2","kind":"origin","support_num":9,"support_den":10},{"id":"hub","kind":"relay"},{"id":"b1","kind":"relay"},{"id":"b2","kind":"relay"},{"id":"claim","kind":"claim"}],"edges":[{"src":"o1","dst":"hub"},{"src":"o2","dst":"hub"},{"src":"hub","dst":"b1"},{"src":"hub","dst":"b2"},{"src":"b1","dst":"claim"},{"src":"b2","dst":"claim"}]}"#;
        let res = dispatch_request(req).expect("ok");
        let obj = res.as_obj().expect("obj");
        assert_eq!(obj.get("verdict"), Some(&JsonVal::Str("BLACK".to_string())));
        assert_eq!(obj.get("disjoint_paths"), Some(&JsonVal::Num(1)));
        assert_eq!(
            obj.get("vertex_cut"),
            Some(&JsonVal::Arr(vec![JsonVal::Str("hub".to_string())]))
        );
    }
}
