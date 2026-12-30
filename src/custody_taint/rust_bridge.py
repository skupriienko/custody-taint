"""Bounded stdio subprocess boundary for the Pure Safe Rust worker binary."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from custody_taint.contracts import MAX_STDIN_BYTES, validate_payload_dict


def find_worker_binary() -> Path | None:
    """Locate the compiled custody-taint-worker binary if available."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / "custody-taint-worker",
        pkg_dir.parent.parent / "rust" / "target" / "release" / "custody-taint-worker",
        pkg_dir.parent.parent / "rust" / "target" / "debug" / "custody-taint-worker",
    ]
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which("custody-taint-worker")
    return Path(found) if found else None


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke custody-taint-worker over stdio with shell=False and <= 4 MiB guard."""
    canonical = validate_payload_dict(payload, label="worker_payload")
    raw = canonical.encode("utf-8")
    if len(raw) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {len(raw)} > {MAX_STDIN_BYTES}")
    worker = find_worker_binary()
    if worker is None:
        return None
    proc = subprocess.run(
        [str(worker)],
        input=raw,
        capture_output=True,
        timeout=timeout,
        check=False,
    )  # nosec B603
    if not proc.stdout:
        return None
    decoded = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err_msg = str(decoded.get("error", "rust_worker_error"))
        raise ValueError(err_msg)
    return decoded


def ping_rust_worker(*, timeout: float = 5.0) -> dict[str, Any] | None:
    """Ping the Rust worker without raising if absent or unhealthy."""
    worker = find_worker_binary()
    if worker is None:
        return None
    try:
        proc = subprocess.run(
            [str(worker)],
            input=b'{"cmd":"ping"}',
            capture_output=True,
            timeout=timeout,
            check=False,
        )  # nosec B603
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        decoded = json.loads(proc.stdout.decode("utf-8"))
    except json.JSONDecodeError:
        return None
    return decoded if isinstance(decoded, dict) and decoded.get("ok") else None
