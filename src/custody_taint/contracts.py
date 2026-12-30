"""Contract decorators, pre-parse sanitizers, and canonical SHA-256 helpers."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
from collections.abc import Callable
from typing import Any, TypeVar

MAX_STDIN_BYTES = 4_194_304
MAX_WIRE_CHARS = 8000
MAX_DAG_NODES = 50_000

F = TypeVar("F", bound=Callable[..., Any])

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))


def has_bidi_or_nul(text: str) -> bool:
    """Return True if text contains NUL bytes or Unicode BiDi control characters."""
    for ch in text:
        code = ord(ch)
        if code == 0:
            return True
        if any(lo <= code <= hi for lo, hi in _BIDI_RANGES):
            return True
    return False


def sanitize_text_fail_closed(text: str, *, label: str = "input") -> str:
    """Reject >4 MiB payloads, Unicode BiDi overrides, and NUL bytes before parsing."""
    if len(text.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} exceeds {MAX_STDIN_BYTES} bytes")
    if has_bidi_or_nul(text):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    return text


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically with sorted keys and ASCII compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _contains_bidi_or_nul_obj(obj: Any) -> bool:
    if isinstance(obj, str):
        return has_bidi_or_nul(obj)
    if isinstance(obj, list):
        return any(_contains_bidi_or_nul_obj(item) for item in obj)
    if isinstance(obj, dict):
        return any(
            (isinstance(k, str) and has_bidi_or_nul(k)) or _contains_bidi_or_nul_obj(v)
            for k, v in obj.items()
        )
    return False


def validate_payload_dict(payload: dict[str, Any], *, label: str = "payload") -> str:
    """Validate dictionary size <= 4 MiB and check all strings for BiDi/NUL."""
    if not isinstance(payload, dict):
        raise ValueError(f"{label} must be a JSON object")
    if _contains_bidi_or_nul_obj(payload):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    encoded = canonical_json(payload)
    if len(encoded.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} exceeds {MAX_STDIN_BYTES} bytes")
    return encoded


def sha256_text(text: str) -> str:
    """Return lowercase 64-hex SHA-256 of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_domain_hex(prefix_byte: int, payload: bytes) -> str:
    """Return RFC-6962 domain-separated lowercase 64-hex SHA-256."""
    hasher = hashlib.sha256()
    hasher.update(bytes([prefix_byte & 0xFF]))
    hasher.update(payload)
    return hasher.hexdigest()


def is_lower_hex64(value: str) -> bool:
    """Return True iff value is strictly 64 lowercase hexadecimal characters."""
    if len(value) != 64:
        return False
    return all(("0" <= ch <= "9") or ("a" <= ch <= "f") for ch in value)


def ct_hex_eq(lhs: str, rhs: str) -> bool:
    """Constant-time string comparison for ASCII hex digests."""
    if not (lhs.isascii() and rhs.isascii()):
        return False
    return hmac.compare_digest(lhs.encode("ascii"), rhs.encode("ascii"))


def seal_core_result(core: dict[str, Any]) -> dict[str, Any]:
    """Compute canonical SHA-256 receipt over core fields and return sealed dict."""
    receipt = sha256_text(canonical_json(core))
    out = dict(core)
    out["ok"] = True
    out["receipt_sha256"] = receipt
    return out


def invariant_contract(expression: str = "", **metadata: Any) -> Callable[[F], F]:
    """Attach a formal provenance or bounds invariant contract to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        existing = list(getattr(func, "_invariant_contracts", []))
        record: dict[str, Any] = {"expression": expression, **metadata}
        existing.append(record)
        wrapper._invariant_contracts = existing  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def rule_contract(expression: str = "", **metadata: Any) -> Callable[[F], F]:
    """Attach an evidentiary admissibility or corroboration rule contract to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        record: dict[str, Any] = {"expression": expression, **metadata}
        wrapper._rule_contract = record  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator
