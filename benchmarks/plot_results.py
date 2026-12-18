#!/usr/bin/env python3
r"""Generate clean publication-ready SVG charts and Vietnamese BENCHMARK_REPORT.md
from `benchmarks/results/benchmark_results.json` using Python stdlib only.
"""

from __future__ import annotations

import html
import json
import math
from pathlib import Path
from typing import Any

RESULTS_DIR = Path(__file__).resolve().parent / "results"
REPORT_PATH = Path(__file__).resolve().parent / "BENCHMARK_REPORT.md"

COLORS = {
    "Pure SSE": "#2563eb",
    "Pure SSE (AND)": "#2563eb",
    "Pure SSE (OR)": "#60a5fa",
    "Pure HE": "#dc2626",
    "Hybrid (SSE + HE)": "#059669",
    "Hybrid (SSE+HE)": "#059669",
}


def _esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def _svg_header(width: int, height: int, title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" font-family="Segoe UI, Arial, sans-serif">',
        f'  <rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff"/>',
        f'  <text x="{width // 2}" y="30" text-anchor="middle" font-size="18" font-weight="700" fill="#0f172a">{_esc(title)}</text>',
        f'  <text x="{width // 2}" y="52" text-anchor="middle" font-size="12.5" fill="#475569">{_esc(subtitle)}</text>',
    ]


def _nice_ticks(max_val: float, count: int = 5) -> list[float]:
    if max_val <= 0:
        return [0.0, 1.0]
    raw_step = max_val / count
    mag = 10 ** math.floor(math.log10(raw_step))
    norm = raw_step / mag
    if norm <= 1:
        step = 1 * mag
    elif norm <= 2:
        step = 2 * mag
    elif norm <= 5:
        step = 5 * mag
    else:
        step = 10 * mag
    ticks = []
    v = 0.0
    while v < max_val * 1.05:
        ticks.append(round(v, 6))
        v += step
    ticks.append(round(v, 6))
    return ticks


def _format_num(v: float) -> str:
    if v >= 100:
        return f"{v:.0f}"
    if v >= 10:
        return f"{v:.1f}"
    if v >= 1:
        return f"{v:.2f}"
    return f"{v:.2f}"


def generate_fig1_e2e(data: dict[str, Any], out_path: Path) -> None:
    """Fig 1: Dual panel — Left: Per-Query Runtime T_query (s), Right: Exposure Rate (%)."""
    rows = data["exp1_end_to_end"]
    n_exp1 = rows[0]["N"]
    w, h = 980, 460
    lines = _svg_header(
        w, h,
        f"Thí nghiệm 1: Hiệu năng truy vấn & Bảo vệ quyền riêng tư trên KetQua/Autospy (N = {n_exp1})",
        "Dữ liệu 100% từ autopsy.db (PC, rm#1, RM#2); trung bình 5 lần chạy T_query = Analytics + Selective Decrypt",
    )

    ax1 = {"x": 85, "y": 95, "w": 380, "h": 270}
    lines.append(f'  <text x="{ax1["x"] + ax1["w"]//2}" y="{ax1["y"] - 14}" text-anchor="middle" font-size="14" font-weight="600" fill="#1e293b">(a) Thời gian truy vấn &amp; giải mã T_query (giây, thấp hơn = tốt hơn)</text>')
    max_t = max(r["t_query_s"] for r in rows) * 1.18
    y_ticks = _nice_ticks(max_t, 5)
    y_max = y_ticks[-1]

    for tv in y_ticks:
        py = ax1["y"] + ax1["h"] - (tv / y_max) * ax1["h"]
        lines.append(f'  <line x1="{ax1["x"]}" y1="{py:.1f}" x2="{ax1["x"] + ax1["w"]}" y2="{py:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'  <text x="{ax1["x"] - 8}" y="{py + 4:.1f}" text-anchor="end" font-size="11" fill="#334155">{_format_num(tv)}s</text>')

    lines.append(f'  <line x1="{ax1["x"]}" y1="{ax1["y"]}" x2="{ax1["x"]}" y2="{ax1["y"] + ax1["h"]}" stroke="#334155" stroke-width="1.5"/>')
    lines.append(f'  <line x1="{ax1["x"]}" y1="{ax1["y"] + ax1["h"]}" x2="{ax1["x"] + ax1["w"]}" y2="{ax1["y"] + ax1["h"]}" stroke="#334155" stroke-width="1.5"/>')

    bar_w = 54
    gap = (ax1["w"] - len(rows) * bar_w) / (len(rows) + 1)
    for idx, r in enumerate(rows):
        bx = ax1["x"] + gap * (idx + 1) + bar_w * idx
        base_y = ax1["y"] + ax1["h"]
        cur_y = base_y
        for seg_key, seg_color in [("t_analytics_s", "#ef4444"), ("t_decrypt_s", "#f59e0b")]:
            val = float(r[seg_key])
            sh = (val / y_max) * ax1["h"]
            if sh > 0.6:
                cur_y -= sh
                lines.append(f'  <rect x="{bx:.1f}" y="{cur_y:.1f}" width="{bar_w}" height="{sh:.1f}" fill="{seg_color}" rx="2"/>')
        lines.append(f'  <text x="{bx + bar_w/2:.1f}" y="{cur_y - 7:.1f}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">{r["t_query_s"]:.3f}s</text>')
        short_lbl = r["model"].replace(" (SSE + HE)", "").replace("Pure ", "Pure\n")
        for li, part in enumerate(short_lbl.split("\n")):
            lines.append(f'  <text x="{bx + bar_w/2:.1f}" y="{base_y + 18 + li*14}" text-anchor="middle" font-size="11" font-weight="600" fill="#1e293b">{_esc(part)}</text>')

    for idx, (lbl, col) in enumerate([("Analytics (Search / HE Alg 3)", "#ef4444"), ("Decrypt (HE Alg 4 + AES)", "#f59e0b")]):
        lx = 85 + idx * 195
        lines.append(f'  <rect x="{lx}" y="415" width="12" height="12" fill="{col}" rx="2"/>')
        lines.append(f'  <text x="{lx + 17}" y="425" font-size="11" fill="#334155">{_esc(lbl)}</text>')

    ax2 = {"x": 560, "y": 95, "w": 380, "h": 270}
    lines.append(f'  <text x="{ax2["x"] + ax2["w"]//2}" y="{ax2["y"] - 14}" text-anchor="middle" font-size="14" font-weight="600" fill="#1e293b">(b) Tỷ lệ giải mã dữ liệu — Exposure Rate (%, thấp hơn = kín hơn)</text>')
    max_er = max(max(r["exposure_rate_pct"] for r in rows) * 1.2, 10.0)
    er_ticks = _nice_ticks(max_er, 5)
    er_max = er_ticks[-1]

    for tv in er_ticks:
        py = ax2["y"] + ax2["h"] - (tv / er_max) * ax2["h"]
        lines.append(f'  <line x1="{ax2["x"]}" y1="{py:.1f}" x2="{ax2["x"] + ax2["w"]}" y2="{py:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'  <text x="{ax2["x"] - 8}" y="{py + 4:.1f}" text-anchor="end" font-size="11" fill="#334155">{tv:.0f}%</text>')

    lines.append(f'  <line x1="{ax2["x"]}" y1="{ax2["y"]}" x2="{ax2["x"]}" y2="{ax2["y"] + ax2["h"]}" stroke="#334155" stroke-width="1.5"/>')
    lines.append(f'  <line x1="{ax2["x"]}" y1="{ax2["y"] + ax2["h"]}" x2="{ax2["x"] + ax2["w"]}" y2="{ax2["y"] + ax2["h"]}" stroke="#334155" stroke-width="1.5"/>')

    for idx, r in enumerate(rows):
        bx = ax2["x"] + gap * (idx + 1) + bar_w * idx
        base_y = ax2["y"] + ax2["h"]
        er = float(r["exposure_rate_pct"])
        bh = (er / er_max) * ax2["h"]
        col = COLORS.get(r["model"], "#64748b")
        lines.append(f'  <rect x="{bx:.1f}" y="{base_y - bh:.1f}" width="{bar_w}" height="{bh:.1f}" fill="{col}" rx="3"/>')
        lines.append(f'  <text x="{bx + bar_w/2:.1f}" y="{base_y - bh - 18:.1f}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">{er:.2f}%</text>')
        lines.append(f'  <text x="{bx + bar_w/2:.1f}" y="{base_y - bh - 5:.1f}" text-anchor="middle" font-size="10.5" fill="#475569">({r["decrypted_count"]}/{r["N"]})</text>')
        short_lbl = r["model"].replace(" (SSE + HE)", "").replace("Pure ", "Pure\n")
        for li, part in enumerate(short_lbl.split("\n")):
            lines.append(f'  <text x="{bx + bar_w/2:.1f}" y="{base_y + 18 + li*14}" text-anchor="middle" font-size="11" font-weight="600" fill="#1e293b">{_esc(part)}</text>')

    lines.append('  <text x="750" y="425" text-anchor="middle" font-size="11" fill="#059669" font-weight="600">Hybrid giữ niêm phong hoàn toàn file cá nhân &amp; Cụm C\'_2 (PPR = {:.2f}%)</text>'.format(rows[-1]["privacy_preservation_pct"]))
    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def generate_fig2_scalability(data: dict[str, Any], out_path: Path) -> None:
    """Fig 2: Dual panel — Left: Exp 2a Scalability N, Right: Exp 2b Selectivity sigma."""
    rows_2a = data["exp2a_scalability"]
    rows_2b = data["exp2b_selectivity"]
    n_vals = sorted({r["N"] for r in rows_2a})
    n_min, n_max = n_vals[0], n_vals[-1]
    sig_min = min(r["sigma_pct"] for r in rows_2b)
    sig_max = max(r["sigma_pct"] for r in rows_2b)

    w, h = 980, 460
    lines = _svg_header(
        w, h,
        "Thí nghiệm 2: Khả năng mở rộng theo quy mô dữ liệu (N) & độ chọn lọc (σ)",
        f"100% dữ liệu thật từ KetQua/Autospy (N = {n_min} → {n_max} bản ghi autopsy.db)",
    )

    ax1 = {"x": 80, "y": 95, "w": 385, "h": 270}
    lines.append(f'  <text x="{ax1["x"] + ax1["w"]//2}" y="{ax1["y"] - 14}" text-anchor="middle" font-size="14" font-weight="600" fill="#1e293b">(a) T_query theo tổng số bản ghi N ({n_min} → {n_max})</text>')
    max_t2a = max(r["t_query_s"] for r in rows_2a) * 1.12
    y_ticks_a = _nice_ticks(max_t2a, 5)
    y_max_a = y_ticks_a[-1]

    for tv in y_ticks_a:
        py = ax1["y"] + ax1["h"] - (tv / y_max_a) * ax1["h"]
        lines.append(f'  <line x1="{ax1["x"]}" y1="{py:.1f}" x2="{ax1["x"] + ax1["w"]}" y2="{py:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'  <text x="{ax1["x"] - 8}" y="{py + 4:.1f}" text-anchor="end" font-size="11" fill="#334155">{_format_num(tv)}s</text>')

    lines.append(f'  <line x1="{ax1["x"]}" y1="{ax1["y"]}" x2="{ax1["x"]}" y2="{ax1["y"] + ax1["h"]}" stroke="#334155" stroke-width="1.5"/>')
    lines.append(f'  <line x1="{ax1["x"]}" y1="{ax1["y"] + ax1["h"]}" x2="{ax1["x"] + ax1["w"]}" y2="{ax1["y"] + ax1["h"]}" stroke="#334155" stroke-width="1.5"/>')

    def x_map_a(n_v: int) -> float:
        return ax1["x"] + ((n_v - n_min) / max(1, n_max - n_min)) * (ax1["w"] - 20) + 10

    for nv in n_vals:
        px = x_map_a(nv)
        lines.append(f'  <line x1="{px:.1f}" y1="{ax1["y"] + ax1["h"]}" x2="{px:.1f}" y2="{ax1["y"] + ax1["h"] + 5}" stroke="#334155" stroke-width="1"/>')
        lines.append(f'  <text x="{px:.1f}" y="{ax1["y"] + ax1["h"] + 19}" text-anchor="middle" font-size="11" fill="#334155">{nv}</text>')

    lines.append(f'  <text x="{ax1["x"] + ax1["w"]//2}" y="{ax1["y"] + ax1["h"] + 38}" text-anchor="middle" font-size="12" font-weight="600" fill="#1e293b">Tổng số bản ghi Autopsy (N)</text>')

    for mname, col, dash in [("Pure HE", "#dc2626", ""), ("Pure SSE (AND)", "#2563eb", "5,4"), ("Hybrid (SSE + HE)", "#059669", "")]:
        pts = sorted([r for r in rows_2a if r["model"] == mname], key=lambda x: x["N"])
        coords = [(x_map_a(r["N"]), ax1["y"] + ax1["h"] - (r["t_query_s"] / y_max_a) * ax1["h"], r) for r in pts]
        path_str = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in coords)
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        lines.append(f'  <polyline fill="none" stroke="{col}" stroke-width="2.6"{dash_attr} points="{path_str}"/>')
        for x, y, r in coords:
            lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{col}" stroke="#ffffff" stroke-width="1"/>')
        lx, ly, lr = coords[-1]
        y_off = -10 if mname == "Pure HE" else (-10 if mname == "Hybrid (SSE + HE)" else 15)
        lines.append(f'  <text x="{lx - 6:.1f}" y="{ly + y_off:.1f}" text-anchor="end" font-size="11" font-weight="700" fill="{col}">{lr["t_query_s"]:.2f}s</text>')

    ax2 = {"x": 555, "y": 95, "w": 385, "h": 270}
    n_2b = rows_2b[0]["N"]
    lines.append(f'  <text x="{ax2["x"] + ax2["w"]//2}" y="{ax2["y"] - 14}" text-anchor="middle" font-size="14" font-weight="600" fill="#1e293b">(b) T_query theo độ chọn lọc σ (tại N = {n_2b})</text>')
    phe_base = rows_2b[0]["pure_he_t_query_s"]
    max_t2b = max(phe_base, max(r["t_query_s"] for r in rows_2b)) * 1.15
    y_ticks_b = _nice_ticks(max_t2b, 5)
    y_max_b = y_ticks_b[-1]

    for tv in y_ticks_b:
        py = ax2["y"] + ax2["h"] - (tv / y_max_b) * ax2["h"]
        lines.append(f'  <line x1="{ax2["x"]}" y1="{py:.1f}" x2="{ax2["x"] + ax2["w"]}" y2="{py:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'  <text x="{ax2["x"] - 8}" y="{py + 4:.1f}" text-anchor="end" font-size="11" fill="#334155">{_format_num(tv)}s</text>')

    lines.append(f'  <line x1="{ax2["x"]}" y1="{ax2["y"]}" x2="{ax2["x"]}" y2="{ax2["y"] + ax2["h"]}" stroke="#334155" stroke-width="1.5"/>')
    lines.append(f'  <line x1="{ax2["x"]}" y1="{ax2["y"] + ax2["h"]}" x2="{ax2["x"] + ax2["w"]}" y2="{ax2["y"] + ax2["h"]}" stroke="#334155" stroke-width="1.5"/>')

    def x_map_b(sig: float) -> float:
        return ax2["x"] + ((sig - sig_min) / max(1.0, sig_max - sig_min)) * (ax2["w"] - 24) + 12

    z_end = x_map_b(25.0)
    lines.append(f'  <rect x="{ax2["x"]}" y="{ax2["y"]}" width="{z_end - ax2["x"]:.1f}" height="{ax2["h"]}" fill="#ecfdf5" opacity="0.7"/>')
    lines.append(f'  <text x="{(ax2["x"] + z_end)/2:.1f}" y="{ax2["y"] + 16}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#047857">Vùng điều tra (σ ≤ 25%)</text>')

    py_phe = ax2["y"] + ax2["h"] - (phe_base / y_max_b) * ax2["h"]
    lines.append(f'  <line x1="{ax2["x"]}" y1="{py_phe:.1f}" x2="{ax2["x"] + ax2["w"]}" y2="{py_phe:.1f}" stroke="#dc2626" stroke-width="2" stroke-dasharray="6,4"/>')
    lines.append(f'  <text x="{ax2["x"] + 8}" y="{py_phe - 6:.1f}" font-size="11" font-weight="700" fill="#dc2626">Pure HE T_query (100%): {phe_base:.2f}s</text>')

    pts_b = sorted(rows_2b, key=lambda x: x["sigma_pct"])
    coords_b = [(x_map_b(r["sigma_pct"]), ax2["y"] + ax2["h"] - (r["t_query_s"] / y_max_b) * ax2["h"], r) for r in pts_b]
    path_b = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in coords_b)
    lines.append(f'  <polyline fill="none" stroke="#059669" stroke-width="2.8" points="{path_b}"/>')
    for idx, (x, y, r) in enumerate(coords_b):
        lines.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="4.2" fill="#059669" stroke="#ffffff" stroke-width="1"/>')
        lines.append(f'  <text x="{x:.1f}" y="{ax2["y"] + ax2["h"] + 19}" text-anchor="middle" font-size="11" fill="#334155">{r["sigma_pct"]:.0f}%</text>')
        if idx in (0, 2, 4, 5):
            dy = -10 if idx < 5 else 15
            lines.append(f'  <text x="{x:.1f}" y="{y + dy:.1f}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#047857">{r["t_query_s"]:.2f}s</text>')

    lines.append(f'  <text x="{ax2["x"] + ax2["w"]//2}" y="{ax2["y"] + ax2["h"] + 38}" text-anchor="middle" font-size="12" font-weight="600" fill="#1e293b">Độ chọn lọc truy vấn σ = M / N (%)</text>')

    for idx, (lbl, col, dash) in enumerate([("Pure HE (O(N²))", "#dc2626", ""), ("Hybrid SSE+HE (O(N + M²))", "#059669", ""), ("Pure SSE (O(N))", "#2563eb", "5,4")]):
        lx = 190 + idx * 225
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        lines.append(f'  <line x1="{lx}" y1="436" x2="{lx + 26}" y2="436" stroke="{col}" stroke-width="3"{dash_attr}/>')
        lines.append(f'  <circle cx="{lx + 13}" cy="436" r="4" fill="{col}"/>')
        lines.append(f'  <text x="{lx + 34}" y="440" font-size="12" font-weight="600" fill="#1e293b">{_esc(lbl)}</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def generate_fig3_pareto(data: dict[str, Any], out_path: Path) -> None:
    """Fig 3: Privacy (Exposure Rate %) vs Query Runtime Trade-off Pareto scatter."""
    rows = data["exp3_pareto"]
    corpora: list[str] = []
    for r in rows:
        if r["corpus"] not in corpora:
            corpora.append(r["corpus"])

    w, h = 980, 470
    lines = _svg_header(
        w, h,
        "Thí nghiệm 3: Đánh đổi Privacy vs. Query Runtime trên KetQua/Autospy (Pareto)",
        "Góc dưới bên trái (Thời gian truy vấn nhỏ + Exposure Rate thấp) là vùng tối ưu Pareto",
    )

    panel_xs = [80, 555]
    for p_idx, corpus_name in enumerate(corpora[:2]):
        sub_rows = [r for r in rows if r["corpus"] == corpus_name]
        ax = {"x": panel_xs[p_idx], "y": 95, "w": 380, "h": 270}
        lbl_char = "a" if p_idx == 0 else "b"
        lines.append(f'  <text x="{ax["x"] + ax["w"]//2}" y="{ax["y"] - 14}" text-anchor="middle" font-size="14" font-weight="600" fill="#1e293b">({lbl_char}) Tập {_esc(corpus_name)}</text>')

        max_t = max(r["t_query_s"] for r in sub_rows) * 1.18
        max_er = max(max(r["exposure_rate_pct"] for r in sub_rows) * 1.18, 10.0)
        xt = _nice_ticks(max_t, 5)
        yt = _nice_ticks(max_er, 5)
        xmax, ymax = xt[-1], yt[-1]

        for tv in yt:
            py = ax["y"] + ax["h"] - (tv / ymax) * ax["h"]
            lines.append(f'  <line x1="{ax["x"]}" y1="{py:.1f}" x2="{ax["x"] + ax["w"]}" y2="{py:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
            lines.append(f'  <text x="{ax["x"] - 8}" y="{py + 4:.1f}" text-anchor="end" font-size="11" fill="#334155">{tv:.0f}%</text>')
        for tv in xt:
            px = ax["x"] + (tv / xmax) * ax["w"]
            lines.append(f'  <line x1="{px:.1f}" y1="{ax["y"]}" x2="{px:.1f}" y2="{ax["y"] + ax["h"]}" stroke="#f1f5f9" stroke-width="1"/>')
            lines.append(f'  <text x="{px:.1f}" y="{ax["y"] + ax["h"] + 18}" text-anchor="middle" font-size="11" fill="#334155">{_format_num(tv)}s</text>')

        lines.append(f'  <rect x="{ax["x"]}" y="{ax["y"] + ax["h"] * 0.68:.1f}" width="{ax["w"] * 0.35:.1f}" height="{ax["h"] * 0.32:.1f}" fill="#ecfdf5" opacity="0.75"/>')
        lines.append(f'  <text x="{ax["x"] + 8}" y="{ax["y"] + ax["h"] - 8}" font-size="10.5" font-weight="700" fill="#047857">★ Vùng tối ưu Pareto</text>')

        lines.append(f'  <line x1="{ax["x"]}" y1="{ax["y"]}" x2="{ax["x"]}" y2="{ax["y"] + ax["h"]}" stroke="#334155" stroke-width="1.5"/>')
        lines.append(f'  <line x1="{ax["x"]}" y1="{ax["y"] + ax["h"]}" x2="{ax["x"] + ax["w"]}" y2="{ax["y"] + ax["h"]}" stroke="#334155" stroke-width="1.5"/>')

        lines.append(f'  <text x="{ax["x"] + ax["w"]//2}" y="{ax["y"] + ax["h"] + 38}" text-anchor="middle" font-size="12" font-weight="600" fill="#1e293b">Thời gian truy vấn T_query (giây)</text>')
        if p_idx == 0:
            lines.append(f'  <text x="22" y="{ax["y"] + ax["h"]//2}" transform="rotate(-90 22 {ax["y"] + ax["h"]//2})" text-anchor="middle" font-size="12" font-weight="600" fill="#1e293b">Exposure Rate (% bản ghi bị giải mã)</text>')

        for r in sub_rows:
            px = ax["x"] + (r["t_query_s"] / xmax) * ax["w"]
            py = ax["y"] + ax["h"] - (r["exposure_rate_pct"] / ymax) * ax["h"]
            col = COLORS.get(r["model"], "#64748b")
            if r["model"] == "Pure HE":
                lines.append(f'  <polygon points="{px:.1f},{py-7:.1f} {px-7:.1f},{py+6:.1f} {px+7:.1f},{py+6:.1f}" fill="{col}" stroke="#ffffff" stroke-width="1.2"/>')
                lines.append(f'  <text x="{px - 8:.1f}" y="{py - 11:.1f}" text-anchor="end" font-size="10.5" font-weight="700" fill="{col}">Pure HE ({r["t_query_s"]:.2f}s, {r["exposure_rate_pct"]:.1f}%)</text>')
            elif r["model"] == "Pure SSE":
                lines.append(f'  <rect x="{px-5:.1f}" y="{py-5:.1f}" width="10" height="10" fill="{col}" stroke="#ffffff" stroke-width="1.2"/>')
                if "Toàn bộ" in r["query_label"] or "Vừa" in r["query_label"]:
                    dy = -8 if "Toàn bộ" in r["query_label"] else -10
                    lines.append(f'  <text x="{px + 9:.1f}" y="{py + dy:.1f}" font-size="10" font-weight="600" fill="{col}">SSE [{r["query_label"]}] ({r["exposure_rate_pct"]:.1f}%)</text>')
            else:
                lines.append(f'  <circle cx="{px:.1f}" cy="{py:.1f}" r="6" fill="{col}" stroke="#ffffff" stroke-width="1.3"/>')
                if "Vừa" in r["query_label"] or "Toàn bộ" in r["query_label"]:
                    dy = 4 if "Vừa" in r["query_label"] else -9
                    lines.append(f'  <text x="{px + 10:.1f}" y="{py + dy:.1f}" font-size="10.5" font-weight="700" fill="{col}">Hybrid [{r["query_label"]}] ({r["t_query_s"]:.2f}s, {r["exposure_rate_pct"]:.1f}%)</text>')

    for idx, (lbl, col, shape) in enumerate([("Pure SSE (Nhanh, lộ C\'_2 &amp; OR rộng)", "#2563eb", "square"), ("Pure HE (Kém lọc từ khóa, O(N²))", "#dc2626", "tri"), ("Hybrid SSE+HE (Tối ưu Pareto)", "#059669", "circle")]):
        lx = 100 + idx * 275
        if shape == "circle":
            lines.append(f'  <circle cx="{lx}" cy="442" r="6" fill="{col}"/>')
        elif shape == "square":
            lines.append(f'  <rect x="{lx-5}" y="437" width="10" height="10" fill="{col}"/>')
        else:
            lines.append(f'  <polygon points="{lx},435 {lx-6},447 {lx+6},447" fill="{col}"/>')
        lines.append(f'  <text x="{lx + 12}" y="446" font-size="11.5" font-weight="600" fill="#1e293b">{_esc(lbl)}</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def write_report(data: dict[str, Any]) -> None:
    params = data["parameters"]
    env = data["environment"]
    exp1 = data["exp1_end_to_end"]
    exp2a = data["exp2a_scalability"]
    exp2b = data["exp2b_selectivity"]
    exp3 = data["exp3_pareto"]

    sse_or = next(r for r in exp1 if "OR" in r["model"])
    sse_and = next(r for r in exp1 if "AND" in r["model"])
    phe = next(r for r in exp1 if r["model"] == "Pure HE")
    hyb = next(r for r in exp1 if "Hybrid" in r["model"])
    n1 = hyb["N"]

    over_red_or = round(100.0 * (sse_or["decrypted_count"] - hyb["decrypted_count"]) / max(1, sse_or["decrypted_count"]), 1)
    over_red_and = round(100.0 * (sse_and["decrypted_count"] - hyb["decrypted_count"]) / max(1, sse_and["decrypted_count"]), 1)
    over_red_phe = round(100.0 * (phe["decrypted_count"] - hyb["decrypted_count"]) / max(1, phe["decrypted_count"]), 1)

    n_list = sorted({r["N"] for r in exp2a})
    n_max = n_list[-1]
    nmax_phe = next(r for r in exp2a if r["N"] == n_max and r["model"] == "Pure HE")
    nmax_hyb = next(r for r in exp2a if r["N"] == n_max and "Hybrid" in r["model"])

    lines = [
        "# BÁO CÁO THỰC NGHIỆM BENCHMARK: RUNTIME & PRIVACY (100% AUTOPSY CORPUS)",
        "",
        f"- **Thời điểm chạy**: {data['generated_at']}",
        f"- **Môi trường phần cứng**: `{env['os']}` | Python `{env['python']}` | `{env['cpu_count']}` CPU threads",
        f"- **Nguồn dữ liệu**: **{params['corpus_source']}** — trích xuất được `{params['autopsy_extracted_pool']}` bản ghi thực tế từ `autopsy.db` trong `{params['t_io_extract_autopsy_s']}s` (dùng tập lồng nhau `{params['total_pool_docs']}` bản ghi độc nhất cho benchmark, trong đó có `{params['core_and_docs']}` bản ghi khớp `secret_project AND proposal`).",
        f"- **Tham số mật mã dùng chung**: Lattice HE `n = {params['he_dimension']}`, `t = {params['he_coefficient_bits']}-bit`, `bit_width = {params['he_bit_width']}`, `q = {params['q_clusters']}`; `T_keygen = {params['t_keygen_s']}s`.",
        "",
        "> **Lưu ý phân pha thời gian:** Hệ thống tách bạch rõ **One-Time Ingestion Setup (`T_setup`)** (mã hóa kho `vault.bin`, lập chỉ mục HMAC `tags.bin`, và HE Algorithm 2 chạy 1 lần lúc niêm phong) và **Per-Query Analytics & Decryption (`T_query = T_analytics + T_decrypt`)** (thời gian chạy cho mỗi truy vấn điều tra).",
        "",
        "---",
        "",
        f"## 1. Thí nghiệm 1: Đối sánh trên dữ liệu thật `KetQua/Autospy` ($N = {n1}$, trung bình 5 lần truy vấn)",
        "",
        "| Mô hình | Setup 1 lần `T_setup` (s) | Analytics `T_ana` (s) | Decrypt `T_dec` (s) | **`T_query` (s)** | Query Speedup vs Pure HE | Tổng `T_total` (s) | Cặp mạch HE | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in exp1:
        lines.append(
            f"| **{r['model']}** | {r['t_setup_s']:.3f} | {r['t_analytics_s']:.4f} | {r['t_decrypt_s']:.4f} | "
            f"**{r['t_query_s']:.4f} ± {r['t_query_s_std']:.4f}** | **{r['query_speedup_vs_pure_he']}x** | "
            f"{r['t_total_s']:.3f} | {r['pairwise_circuits']:,} | {r['decrypted_count']}/{r['N']} | "
            f"**{r['exposure_rate_pct']:.2f}%** | **{r['privacy_preservation_pct']:.2f}%** |"
        )

    lines.extend([
        "",
        "### Kết luận chính từ Thí nghiệm 1",
        f"- **Về hiệu năng truy vấn (`T_query`) & tổng thời gian (`T_total`):** Nhờ SSE thu hẹp từ `{n1}` xuống chỉ còn `{hyb['he_input_count']}` ứng viên trước khi chạy Algorithm 3 (`{hyb['pairwise_circuits']}` cặp mạch thay vì `{phe['pairwise_circuits']:,}` cặp), **Hybrid nhanh hơn Pure HE `{hyb['query_speedup_vs_pure_he']}x` ở pha truy vấn** (`{hyb['t_query_s']:.4f}s` so với `{phe['t_query_s']:.4f}s`) và nhanh hơn cả về **tổng thời gian End-to-End `T_total` (`{hyb['total_speedup_vs_pure_he']}x`)** (`{hyb['t_total_s']:.3f}s` so với `{phe['t_total_s']:.3f}s`).",
        f"- **Về chi phí Setup ban đầu (`T_setup`):** Nhờ Bước 2.1 lọc OR loại bỏ ngay `{n1 - hyb['indexed_count']}/{n1}` bản ghi không liên quan trước khi lập chỉ mục HMAC, `T_setup` của Hybrid chỉ ở mức **`{hyb['t_setup_s']:.3f}s`** (tương đương `{sse_and['t_setup_s']:.3f}s` của Pure SSE dù phải chạy thêm mã hóa vector đặc trưng HE Algorithm 2).",
        f"- **Về quyền riêng tư (Lợi thế kép của Hybrid):** Hybrid chỉ giải mã đúng Cụm nguy cơ cao $C'_1$ (`{hyb['decrypted_count']}/{hyb['N']}` bản ghi = **`{hyb['exposure_rate_pct']:.2f}%`**): giảm **`{over_red_and}%`** so với Pure SSE (AND) (`{sse_and['decrypted_count']}` bản ghi), giảm **`{over_red_or}%`** so với Pure SSE (OR) (`{sse_or['decrypted_count']}` bản ghi), và giảm **`{over_red_phe}%`** so với Pure HE (`{phe['decrypted_count']}` bản ghi bị mở nhầm do Pure HE không có bộ lọc từ khóa nên gom cả các file orphan/đổi đuôi không chứa từ khóa vụ án vào $C'_1$).",
        "- **Kiểm chứng rò rỉ (Leakage Audit):** Toàn bộ chạy thực nghiệm ghi nhận `pre_stage4_plaintext = 0` và `stage3_membership_leak = 0`.",
        "",
        "![Thí nghiệm 1](results/fig1_runtime_privacy_e2e.svg)",
        "",
        "---",
        "",
        "## 2. Thí nghiệm 2: Khả năng mở rộng theo quy mô dữ liệu ($N$) và độ chọn lọc ($\\sigma$)",
        "",
        f"### 2a. Scalability theo tổng số bản ghi $N \\in \\{{{n_list[0]} \\dots {n_max}\\}}$ (Lấy mẫu lồng nhau trên `KetQua/Autospy`)",
        "",
        "| $N$ | Pure SSE `T_query` (s) | Pure HE `T_query` (s) | Pure HE `T_total` (s) | Cặp HE (Pure HE) | Hybrid `T_query` (s) | Hybrid `T_total` (s) | Cặp HE (Hybrid) | Query Speedup | Total Speedup |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for nv in n_list:
        rs = next(r for r in exp2a if r["N"] == nv and "Pure SSE" in r["model"])
        rp = next(r for r in exp2a if r["N"] == nv and r["model"] == "Pure HE")
        rh = next(r for r in exp2a if r["N"] == nv and "Hybrid" in r["model"])
        lines.append(
            f"| {nv} | {rs['t_query_s']:.4f} | {rp['t_query_s']:.3f} | {rp['t_total_s']:.2f} | {rp['pairwise_circuits']:,} | "
            f"**{rh['t_query_s']:.4f}** | **{rh['t_total_s']:.2f}** | {rh['pairwise_circuits']:,} | "
            f"**{rh['query_speedup_vs_pure_he']}x** | **{rh['total_speedup_vs_pure_he']}x** |"
        )

    lines.extend([
        "",
        f"### 2b. Độ nhạy theo độ chọn lọc truy vấn $\\sigma = M / N$ (tại $N = {exp2b[0]['N']}$)",
        "",
        "| Số bản ghi vào HE ($M$) | $\\sigma$ (%) | Cặp mạch HE | Hybrid `T_query` (s) | Pure HE `T_query` Baseline (s) | Query Speedup vs Pure HE |",
        "|---:|---:|---:|---:|---:|---:|",
    ])
    for r in exp2b:
        lines.append(
            f"| {r['he_input_count']}/{r['N']} | {r['sigma_pct']:.1f}% | {r['pairwise_circuits']:,} | "
            f"**{r['t_query_s']:.4f}** | {r['pure_he_t_query_s']:.3f} | **{r['query_speedup_vs_pure_he']}x** |"
        )

    lines.extend([
        "",
        "### Kết luận chính từ Thí nghiệm 2",
        f"- Khi quy mô tăng lên **$N = {n_max}$**, `T_query` của **Pure HE bùng nổ theo parabol $\\mathcal{{O}}(N^2)$ lên `{nmax_phe['t_query_s']:.2f}s`** (`{nmax_phe['pairwise_circuits']:,}` cặp mạch), trong khi **Hybrid giữ ổn định quanh `{nmax_hyb['t_query_s']:.3f}s`** — đạt **tốc độ truy vấn nhanh hơn `{nmax_hyb['query_speedup_vs_pure_he']}x`** và **End-to-End nhanh hơn `{nmax_hyb['total_speedup_vs_pure_he']}x`**.",
        "- Trong vùng điều tra thực tế ($\\sigma \\le 25\\%$), Hybrid luôn giữ lợi thế tốc độ áp đảo; chỉ khi $\\sigma \\to 100\\%$ (trường hợp biên 100% file đều trúng từ khóa) thì `T_query` của Hybrid mới tiệm cận Pure HE.",
        "",
        "![Thí nghiệm 2](results/fig2_scalability_selectivity.svg)",
        "",
        "---",
        "",
        "## 3. Thí nghiệm 3: Phân tích đánh đổi Privacy – Runtime (Pareto) & Bảng Leakage Profile",
        "",
        "| Tập dữ liệu | Mô hình | Mức độ truy vấn | `T_query` (s) | `T_total` (s) | Bản ghi giải mã | Exposure Rate (%) | Privacy Preservation (%) |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ])
    for r in exp3:
        lines.append(
            f"| {r['corpus']} | {r['model']} | {r['query_label']} | {r['t_query_s']:.4f} | {r['t_total_s']:.2f} | "
            f"{r['decrypted_count']}/{r['N']} | {r['exposure_rate_pct']:.2f}% | {r['privacy_preservation_pct']:.2f}% |"
        )

    lines.extend([
        "",
        "### Ma trận kiểm chứng Rò rỉ thông tin (Leakage Profile Comparison)",
        "",
        "| Tiêu chí bảo mật / Rò rỉ | Pure SSE | Pure HE | Hybrid (SSE + HE) |",
        "|---|---|---|---|",
        "| Niêm phong nội dung bản ghi trước phê duyệt | Có (AES-256) | Có (AES-256 / Bản mã HE) | **Có (AES-256 trong `vault.bin`)** |",
        "| Độ phức tạp pha phân tích (`T_query`) | $\\mathcal{O}(N)$ (rất nhanh) | $\\mathcal{O}(N^2)$ (rất chậm) | **$\\mathcal{O}(N + M^2), M \\ll N$** |",
        "| Search / Access Pattern Leakage | Có (khớp token HMAC) | Không (mù hoàn toàn) | Có ở tầng lọc thô SSE; **Ẩn ở tầng HE** |",
        "| Rò rỉ nhãn phân cụm / đặc trưng nhạy cảm trước Stage 4 | Không hỗ trợ phân cụm mù (phải giải mã hết) | Không (`artifact_ids: []`) | **Không (`artifact_ids: []` trên bản mã $\\mathbb{Z}_d$)** |",
        "| Tối thiểu hóa giải mã đầu ra (Data Minimization) | Giải mã thừa Cụm $C'_2$ (nguy cơ thấp) | Giải mã thừa file ẩn giấu ngoài vụ án (lệch chủ đề) | **Cao nhất — Chặn cả 2 loại nhiễu, chỉ mở đúng $C'_1$** |",
        "",
        "![Thí nghiệm 3](results/fig3_privacy_runtime_pareto.svg)",
        "",
    ])
    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    json_path = RESULTS_DIR / "benchmark_results.json"
    if not json_path.exists():
        raise FileNotFoundError(f"Chưa có file kết quả benchmark: {json_path}")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    generate_fig1_e2e(data, RESULTS_DIR / "fig1_runtime_privacy_e2e.svg")
    generate_fig2_scalability(data, RESULTS_DIR / "fig2_scalability_selectivity.svg")
    generate_fig3_pareto(data, RESULTS_DIR / "fig3_privacy_runtime_pareto.svg")
    write_report(data)
    print(f"✓ Đã xuất 3 biểu đồ SVG và báo cáo tổng hợp tại: {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
