"""Stark monochrome Black-and-White (#000000 / #FFFFFF) forensic custody certificate renderer."""

from __future__ import annotations

import html
from typing import Any


def _resolve_artifact_id(result: dict[str, Any]) -> str:
    for key in ("dossier_id", "target_exhibit", "claim_id"):
        val = result.get(key)
        if val:
            return str(val)
    return "forensic-artifact"


def _append_plane_rows(rows: list[tuple[str, str]], planes: Any) -> None:
    if not isinstance(planes, dict):
        return
    for plane_key in ("taint_dag", "manifest_liar", "crossword_corrob"):
        p_obj = planes.get(plane_key)
        if isinstance(p_obj, dict):
            rows.append(
                (
                    f"PLANE_{plane_key.upper()}",
                    f"{p_obj.get('verdict', 'N/A')} ({p_obj.get('reason', 'N/A')})",
                )
            )


def _format_list_cell(items: list[Any]) -> str:
    joined = ",".join(str(x) for x in items)
    return joined if joined else "NONE"


def _extract_summary_rows(result: dict[str, Any]) -> list[tuple[str, str]]:
    rows = [
        ("ARTIFACT_ID", _resolve_artifact_id(result)),
        ("OVERALL_VERDICT", str(result.get("verdict", "BLACK"))),
        ("PRIMARY_REASON", str(result.get("reason", "N/A"))),
    ]
    _append_plane_rows(rows, result.get("planes"))
    if "taint_mincut" in result:
        rows.append(("TAINT_MINCUT_C*", _format_list_cell(list(result["taint_mincut"]))))
    if "tamper_windows" in result:
        wins = [":".join(str(p) for p in w) for w in result.get("tamper_windows", [])]
        rows.append(("TAMPER_WINDOWS", "; ".join(wins) if wins else "NONE"))
    if "vertex_cut" in result:
        rows.append(("VERTEX_CUT_V*", _format_list_cell(list(result["vertex_cut"]))))
    if "warrant_ratio" in result:
        rows.append(("WARRANT_RATIO_Q", str(result["warrant_ratio"])))
    rows.append(("RECEIPT_SHA256", str(result.get("receipt_sha256", "unsealed"))))
    return rows


def render_ascii_certificate(result: dict[str, Any]) -> str:
    """Render deterministic monochrome ASCII forensic custody certificate."""
    rows = _extract_summary_rows(result)
    border = "+" + ("=" * 76) + "+"
    sep = "+" + ("-" * 76) + "+"
    lines = [
        border,
        "| CUSTODY-TAINT FORENSIC PROVENANCE CERTIFICATE [MONOCHROME B/W]             |",
        sep,
    ]
    for key, val in rows:
        cell = f"{key}: {val}"
        if len(cell) > 74:
            cell = cell[:71] + "..."
        lines.append(f"| {cell:<74} |")
    lines.append(border)
    return "\n".join(lines)


def render_svg_certificate(result: dict[str, Any]) -> str:
    """Render stark monochrome (#000000 / #FFFFFF) SVG forensic custody certificate."""
    rows = _extract_summary_rows(result)
    verdict = str(result.get("verdict", "BLACK"))
    height = 110 + len(rows) * 26
    badge_bg = "#FFFFFF" if verdict == "WHITE" else "#000000"
    badge_fg = "#000000" if verdict == "WHITE" else "#FFFFFF"
    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="760" height="{height}" '
        f'viewBox="0 0 760 {height}">',
        '<rect x="0" y="0" width="760" height="100%" fill="#FFFFFF" stroke="#000000" '
        'stroke-width="4"/>',
        '<rect x="16" y="16" width="728" height="48" fill="#000000"/>',
        '<text x="28" y="46" fill="#FFFFFF" font-family="monospace" font-size="16" '
        'font-weight="bold">CUSTODY-TAINT FORENSIC CERTIFICATE</text>',
        f'<rect x="610" y="24" width="122" height="32" fill="{badge_bg}" '
        'stroke="#FFFFFF" stroke-width="2"/>',
        f'<text x="671" y="45" fill="{badge_fg}" font-family="monospace" font-size="15" '
        f'font-weight="bold" text-anchor="middle">{html.escape(verdict, quote=True)}</text>',
    ]
    y = 92
    for key, val in rows:
        text = html.escape(f"{key}: {val}", quote=True)
        svg_lines.append(
            f'<text x="24" y="{y}" fill="#000000" font-family="monospace" '
            f'font-size="13">{text}</text>'
        )
        y += 26
    svg_lines.append("</svg>")
    return "\n".join(svg_lines)


def render_html_certificate(result: dict[str, Any]) -> str:
    """Render stark monochrome (#000000 / #FFFFFF) HTML forensic custody certificate."""
    rows = _extract_summary_rows(result)
    verdict = html.escape(str(result.get("verdict", "BLACK")), quote=True)
    badge_style = (
        "background:#FFFFFF;color:#000000;border:2px solid #000000;"
        if verdict == "WHITE"
        else "background:#000000;color:#FFFFFF;border:2px solid #000000;"
    )
    tr_html = []
    for key, val in rows:
        ek = html.escape(key, quote=True)
        ev = html.escape(val, quote=True)
        tr_html.append(
            "<tr>"
            f'<th style="border:1px solid #000000;padding:6px 10px;text-align:left;">{ek}</th>'
            f'<td style="border:1px solid #000000;padding:6px 10px;word-break:break-all;">{ev}</td>'
            "</tr>"
        )
    rows_joined = "\n".join(tr_html)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head><meta charset="utf-8">'
        "<title>custody-taint Forensic Certificate</title></head>\n"
        '<body style="background:#FFFFFF;color:#000000;font-family:monospace;margin:24px;">\n'
        '<div style="border:3px solid #000000;padding:16px;max-width:860px;background:#FFFFFF;">\n'
        '<div style="display:flex;justify-content:space-between;align-items:center;'
        'border-bottom:2px solid #000000;padding-bottom:10px;margin-bottom:12px;">\n'
        "<strong>CUSTODY-TAINT FORENSIC PROVENANCE CERTIFICATE</strong>\n"
        f'<span style="padding:4px 12px;font-weight:bold;{badge_style}">{verdict}</span>\n'
        "</div>\n"
        '<table style="width:100%;border-collapse:collapse;background:#FFFFFF;color:#000000;">\n'
        f"{rows_joined}\n"
        "</table>\n</div>\n</body>\n</html>"
    )


def render_certificate(result: dict[str, Any], *, fmt: str = "ascii") -> str:
    """Render deterministic monochrome Black-and-White certificate in ascii, svg, or html."""
    norm = fmt.strip().lower()
    if norm == "ascii":
        return render_ascii_certificate(result)
    if norm == "svg":
        return render_svg_certificate(result)
    if norm == "html":
        return render_html_certificate(result)
    raise ValueError(f"unsupported report format: {fmt}")
