# Competitive Research: Evidentiary Provenance and Corroboration

This document compares `custody-taint` against established open-source tools across digital forensics, media provenance, and legal argumentation.

## Landscape Gap

Existing tools address isolated slices of evidentiary verification but leave cross-layer structural gaps unresolved.

1. **Media SDKs** (`c2pa-rs`, `c2pa-python`) validate JUMBF/X.509 containers yet omit exclusionary taint cuts and Menger source corroboration.
2. **Timestamp Anchors** (`OpenTimestamps`, `Rekor`) prove existence at time `T` yet cannot isolate edit tamper windows or rumor relays.
3. **Forensic Ontologies** (`CASE` / `UCO`) define RDF/JSON-LD schemas yet provide no dominator, min-cut, or rational proof solver.
4. **Argumentation Engines** (`Carneades`, `ASPIC+`) evaluate abstract rule defeat yet treat multi-hop echo chambers as separate premises.
5. **General Graph Libraries** (`NetworkX`, `igraph`) supply raw max-flow routines yet lack RFC-6962 hashing, *Gafgen* bars, and MCP servers.

`custody-taint` unites all three verification planes in one offline, zero-dependency Python + Pure Safe Rust package.

## 10-Dimension Capability Matrix

| Capability | `custody-taint` | `c2pa-rs` / `c2pa-python` | `CASE` / `UCO` Tools | `Carneades` | `OpenTimestamps` | `NetworkX` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Berkeley-Protocol SHA-256 custody chain | Built-in (`taint_dag`) | Asset manifest only | Ontology schema | No | Hash timestamp only | No |
| Exclusionary taint dominators & Dinic `C*` | Built-in (`taint_dag`) | No | No | No | No | Manual coding |
| Non-derogable *Gafgen* fundamental-rights bar | Built-in (`taint_dag`) | No | No | Manual rule | No | No |
| RFC-6962 `0x00`/`0x01` Edit-DAG tamper window | Built-in (`verify_manifest`) | Container validation | No | No | No |
| Metadata-strip sidecar prefix recovery | Built-in (`verify_manifest`) | Soft-binding external | No | No | No |
| Node-split Menger vertex-disjoint corroboration | Built-in (`crossword_corrob`) | No | No | No | No | Manual node-split |
| Exact `i128` / `Fraction` statutory thresholds | `1/2`, `3/4`, `19/20` | No | No | Ordinal weights | No | Float weights |
| Zero Python runtime dependencies | Yes (`dependencies = []`) | Native C/Rust bindings | RDF/OWL libraries | Go / Clojure deps | Bitcoin / HTTP deps | Pure Python lib |
| `#![forbid(unsafe_code)]` 0-crate Rust worker | Yes (`1:1` `--no-rust`) | Uses external crates | No | No | No | No |
| Built-in Stdio JSON-RPC 2.0 MCP server | Yes (7 tools, `<= 8k` chars) | No | No | No | No | No |

## Competitor Profiles and Complementary Pairings

### `contentauth/c2pa-rs`
- **Strength**: Parses binary JPEG, MP4, and PNG JUMBF boxes and validates hardware X.509 certificate chains.
- **Pairing**: Extract the ingredient graph with `c2pa-rs`, then pass the projected JSON DAG into `custody-taint certify-dossier`.

### `casework/CASE` (Cyber-investigation Analysis Standard Expression)
- **Strength**: Standardizes forensic artifact metadata across law-enforcement labs.
- **Pairing**: Map CASE `ProvenanceRecord` handoffs into `taint_dag` edges to compute exclusionary taint cuts `C*` before trial.

### `carneades/carneades-4`
- **Strength**: Evaluates structured legal arguments and burden-of-proof assignments.
- **Pairing**: Use `crossword_corrob` upstream to prune single-relay echo chambers before feeding verified premises into Carneades.

## References

- OHCHR & UC Berkeley Human Rights Center (2022). *Berkeley Protocol on Digital Open Source Investigations*.
- C2PA Technical Specification v2.1 (2024). *Coalition for Content Provenance and Authenticity*.
- Chesney, R., & Citron, D. (2019). *Deep Fakes: A Looming Challenge for Privacy, Democracy, and National Security*. *California Law Review*, 107, 1753-1820.
- Haack, S. (2014). *Evidence Matters: Science, Proof, and Truth in the Law*. Cambridge University Press.
- Menger, K. (1927). *Zur allgemeinen Kurventheorie*. *Fundamenta Mathematicae*, 10(1), 96-115.
- Laurie, B., Langley, A., & Kasper, E. (2013). *RFC 6962: Certificate Transparency* (Merkle `0x00`/`0x01` domain separation).
