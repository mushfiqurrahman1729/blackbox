"""Whole-repo X-Ray (complexity/tangles) and header-resolution Audit analyzers."""
from __future__ import annotations

import statistics
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .models import FuncDef, ProjectIndex
from .resolver import pick_public_def, resolve_alias_chain
from .scanner import subsystem_of
from .views import collect_subsystem_graph, parse_header_interface


def func_lines(d: FuncDef) -> int:
    return max(1, d.end_line - d.start_line + 1)


def build_xray_payload(index: ProjectIndex) -> Dict[str, Any]:
    all_defs = [d for defs in index.definitions.values() for d in defs]
    if not all_defs:
        return {"tool": "blackbox", "view": "xray", "repo": index.root.name, "total_functions": 0}

    sub_defs, sub_edges, _ = collect_subsystem_graph(index)
    sizes = [func_lines(d) for d in all_defs]
    small = sum(1 for n in sizes if n <= 30)
    huge = sum(1 for n in sizes if n > 100)
    mutators = sum(1 for d in all_defs if d.fields_written)

    pairs: List[Tuple[int, str, str, int, int]] = []
    subs = sorted(sub_defs.keys())
    for i, a in enumerate(subs):
        for b in subs[i + 1 :]:
            ab = sub_edges[a].get(b, 0)
            ba = sub_edges[b].get(a, 0)
            if ab > 0 and ba > 0:
                pairs.append((ab + ba, a, b, ab, ba))
    pairs.sort(reverse=True)

    easy = [
        d for d in all_defs
        if not d.is_static
        and 4 <= func_lines(d) <= 25
        and len(d.direct_calls) <= 3
        and not d.indirect_calls
        and not d.fields_written
    ]
    easy.sort(key=lambda d: (func_lines(d), len(d.direct_calls), d.name))

    return {
        "tool": "blackbox",
        "view": "xray",
        "repo": index.root.name,
        "arch": index.arch or "all",
        "scopes": list(index.scopes),
        "summary": {
            "total_functions": len(all_defs),
            "median_lines": int(statistics.median(sizes)),
            "avg_lines": round(statistics.mean(sizes), 1),
            "small_le_30": small,
            "small_pct": round(100.0 * small / len(all_defs), 1),
            "huge_gt_100": huge,
            "huge_pct": round(100.0 * huge / len(all_defs), 1),
            "mutates_fields": mutators,
            "mutates_pct": round(100.0 * mutators / len(all_defs), 1),
            "tangled_pairs": len(pairs),
        },
        "mutual_tangles": [
            {"a": a, "b": b, "a_to_b": ab, "b_to_a": ba}
            for _, a, b, ab, ba in pairs[:10]
        ],
        "largest_boxes": [
            {"name": d.name, "lines": func_lines(d), "file": d.file, "line": d.start_line}
            for d in sorted(all_defs, key=func_lines, reverse=True)[:10]
        ],
        "heaviest_mutators": [
            {"name": d.name, "fields_written": len(d.fields_written), "file": d.file, "line": d.start_line}
            for d in sorted((d for d in all_defs if d.fields_written), key=lambda d: len(d.fields_written), reverse=True)[:10]
        ],
        "highest_fan_out": [
            {"name": d.name, "calls": len(d.direct_calls) + len(d.indirect_calls), "file": d.file, "line": d.start_line}
            for d in sorted(all_defs, key=lambda d: len(d.direct_calls) + len(d.indirect_calls), reverse=True)[:10]
        ],
        "good_first_boxes": [
            {"name": d.name, "lines": func_lines(d), "file": d.file, "line": d.start_line}
            for d in easy[:10]
        ],
    }


def format_xray_text(payload: Dict[str, Any]) -> List[str]:
    if payload.get("total_functions") == 0 or "summary" not in payload:
        return ["No functions found."]
    sm = payload["summary"]
    lines = [
        "=" * 62,
        f"BLACKBOX X-RAY: {payload['repo']}  (arch={payload['arch']})",
        "=" * 62,
        "NOTE: Metrics are [SOURCE-CONFIRMED]; readability labels are [HEURISTIC].",
        "",
        "1. BOX SIZE OVERVIEW",
        f"   Total functions:     {sm['total_functions']}",
        f"   Median size:         {sm['median_lines']} lines",
        f"   Average size:        {sm['avg_lines']} lines",
        f"   Small (<=30 lines):  {sm['small_le_30']} ({sm['small_pct']}%)",
        f"   Huge  (>100 lines):  {sm['huge_gt_100']} ({sm['huge_pct']}%)",
        f"   Mutate ->field:      {sm['mutates_fields']} ({sm['mutates_pct']}%)",
        "",
        "2. MUTUAL TANGLES (subsystem A <-> B both call each other)",
        f"   Tangled pairs found: {sm['tangled_pairs']}",
    ]
    for p in payload["mutual_tangles"][:8]:
        lines.append(f"   {p['a']:<15} <-> {p['b']:<15} ({p['a']}->{p['b']}: {p['a_to_b']}, {p['b']}->{p['a']}: {p['b_to_a']})")
    lines.extend(["", "3. LARGEST BOXES"])
    for x in payload["largest_boxes"][:8]:
        lines.append(f"   {x['lines']:>5} lines  {x['name']:<26} ({x['file']}:{x['line']})")
    lines.extend(["", "4. HEAVIEST STATE MUTATORS"])
    for x in payload["heaviest_mutators"][:8]:
        lines.append(f"   {x['fields_written']:>3} fields   {x['name']:<26} ({x['file']}:{x['line']})")
    lines.extend(["", "5. HIGHEST FAN-OUT"])
    for x in payload["highest_fan_out"][:8]:
        lines.append(f"   {x['calls']:>3} calls    {x['name']:<26} ({x['file']}:{x['line']})")
    lines.extend(["", "6. GOOD FIRST BOXES TO READ (small, public, <=3 calls)"])
    for x in payload["good_first_boxes"][:8]:
        lines.append(f"   {x['lines']:>3} lines   {x['name']:<26} ({x['file']}:{x['line']})")
    lines.append("=" * 62)
    return lines


def build_audit_payload(index: ProjectIndex) -> Dict[str, Any]:
    root = index.root
    inc_dir = root / "include"
    headers = sorted(inc_dir.rglob("*.h")) if inc_dir.is_dir() else []
    headers.extend(p for p in sorted(root.glob("*.h")) if p not in headers)

    total_decl = total_func = total_macro = total_asm = total_miss = 0
    header_rows = []
    for hp in headers:
        rel = hp.relative_to(root).as_posix()
        iface = parse_header_interface(hp, rel)
        if not iface.functions_declared:
            continue
        f_ok = m_ok = a_ok = miss = 0
        missed = []
        for fn, _ in iface.functions_declared:
            fd, _ = pick_public_def(index, fn)
            resolved, _ = resolve_alias_chain(index, fn)
            if fd:
                f_ok += 1
            elif resolved in index.macros:
                m_ok += 1
            elif resolved in index.asm_symbols:
                a_ok += 1
            else:
                miss += 1
                if len(missed) < 5:
                    missed.append(fn)
        tot = len(iface.functions_declared)
        total_decl += tot
        total_func += f_ok
        total_macro += m_ok
        total_asm += a_ok
        total_miss += miss
        header_rows.append({"header": rel, "total": tot, "funcs": f_ok, "macros": m_ok, "asm": a_ok, "unresolved": miss, "sample_unresolved": missed})

    pct = round(100.0 * (total_func + total_macro + total_asm) / total_decl, 1) if total_decl else 0.0
    return {
        "tool": "blackbox",
        "view": "audit",
        "repo": root.name,
        "arch": index.arch or "all",
        "headers_checked": len(header_rows),
        "total_declarations": total_decl,
        "resolved_funcs": total_func,
        "resolved_macros": total_macro,
        "resolved_asm": total_asm,
        "unresolved": total_miss,
        "resolution_pct": pct,
        "headers_with_unresolved": sorted([h for h in header_rows if h["unresolved"] > 0], key=lambda x: (-x["unresolved"], x["header"]))[:15],
        "unbalanced_files": index.unbalanced_files,
    }


def format_audit_text(payload: Dict[str, Any]) -> List[str]:
    lines = [
        "=" * 62,
        f"BLACKBOX HEADER AUDIT: {payload['repo']}  (arch={payload['arch']})",
        "=" * 62,
        f"Headers with declarations: {payload['headers_checked']}",
        f"Resolved: {payload['resolved_funcs']} funcs + {payload['resolved_macros']} macros + {payload['resolved_asm']} asm / {payload['total_declarations']} decls ({payload['resolution_pct']}%)",
        f"Unresolved: {payload['unresolved']}",
    ]
    if payload["headers_with_unresolved"]:
        lines.extend(["", "Headers with [UNRESOLVED] (top 15):"])
        for h in payload["headers_with_unresolved"]:
            ok = h["funcs"] + h["macros"] + h["asm"]
            lines.append(f"  {h['header']:<26} {ok:>3}/{h['total']:<3} (miss {h['unresolved']:>2}) e.g. {', '.join(h['sample_unresolved'])}")
    if payload["unbalanced_files"]:
        lines.append(f"\nUnbalanced files: {', '.join(payload['unbalanced_files'])}")
    lines.append("=" * 62)
    return lines
