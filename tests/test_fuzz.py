"""Tier-4 deterministic SplitMix64 differential fuzzing and 4 MiB / BiDi / NUL boundary tests."""

from __future__ import annotations

from typing import Any

import pytest

from custody_taint.contracts import MAX_STDIN_BYTES, sanitize_text_fail_closed
from custody_taint.crossword_corrob import prove_corroboration
from custody_taint.taint_dag import prove_admissibility


class SplitMix64:
    """Deterministic 64-bit PRNG for reproducible clean-room differential fuzzing."""

    def __init__(self, seed: int) -> None:
        self._state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def rand_range(self, lo: int, hi_inclusive: int) -> int:
        span = hi_inclusive - lo + 1
        return lo + (self.next_u64() % span)


def test_fuzz_splitmix64_differential_taint_and_corrob_parity() -> None:
    """Run 120 deterministic SplitMix64 random DAGs and assert 0 Rust/--no-rust divergences."""
    rng = SplitMix64(seed=0xC0570D17A147)
    taint_kinds = ("NONE", "NONE", "WARRANTLESS_INTRUSION", "CUSTODY_GAP", "GAFGEN")
    standards = ("preponderance", "clear_and_convincing", "beyond_reasonable_doubt")

    for trial in range(120):
        n_nodes = rng.rand_range(3, 12)
        t_nodes: list[dict[str, Any]] = []
        c_nodes: list[dict[str, Any]] = []
        for idx in range(n_nodes - 1):
            tk = taint_kinds[rng.rand_range(0, len(taint_kinds) - 1)]
            t_nodes.append(
                {
                    "id": f"v{idx:02d}",
                    "kind": "root" if idx < 2 else "intermediate",
                    "taint": tk,
                }
            )
            den = rng.rand_range(2, 25)
            num = rng.rand_range(1, den)
            c_nodes.append(
                {
                    "id": f"v{idx:02d}",
                    "kind": "origin" if idx < 3 else "relay",
                    "support_num": num,
                    "support_den": den,
                }
            )
        t_nodes.append({"id": "sink", "kind": "exhibit", "taint": "NONE"})
        c_nodes.append({"id": "sink", "kind": "claim"})

        edges: list[dict[str, str]] = []
        for i in range(n_nodes - 1):
            for j in range(i + 1, n_nodes):
                if (rng.next_u64() & 3) == 0:
                    dst = "sink" if j == n_nodes - 1 else f"v{j:02d}"
                    edges.append({"src": f"v{i:02d}", "dst": dst})

        t_dag = {"target_exhibit": "sink", "nodes": t_nodes, "edges": edges}
        assert prove_admissibility(t_dag, use_rust=True) == prove_admissibility(
            t_dag, use_rust=False
        ), f"Taint divergence on trial {trial}"

        std_name = standards[trial % len(standards)]
        c_dag = {"claim_id": "sink", "standard": std_name, "nodes": c_nodes, "edges": edges}
        assert prove_corroboration(c_dag, use_rust=True) == prove_corroboration(
            c_dag, use_rust=False
        ), f"Corroboration divergence on trial {trial}"


def test_fuzz_oversized_4mib_payload_rejected_fail_closed() -> None:
    """Reject > 4 MiB inputs fail-closed across sanitizer and domain provers."""
    huge_str = "a" * (MAX_STDIN_BYTES + 64)
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        sanitize_text_fail_closed(huge_str)

    oversized_dag = {
        "target_exhibit": "e",
        "nodes": [{"id": "e", "kind": "root", "payload": huge_str}],
        "edges": [],
    }
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        prove_admissibility(oversized_dag)


def test_fuzz_bidi_and_nul_control_characters_rejected() -> None:
    """Reject all Unicode BiDi overrides/isolates and NUL bytes fail-closed."""
    malicious_payloads = [
        "node\x00evil",
        "exhibit\u202eevil",
        "exhibit\u202aevil",
        "exhibit\u2066evil",
        "exhibit\u2069evil",
    ]
    for bad in malicious_payloads:
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            sanitize_text_fail_closed(bad)
        dag = {"target_exhibit": bad, "nodes": [{"id": bad, "kind": "root"}], "edges": []}
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            prove_admissibility(dag)
