"""Level 0..6 view builders, conceptual overlays, and pure JSON agent serializers."""
from __future__ import annotations
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from .models import FieldBinding, FuncDef, HeaderInterface, ProjectIndex, ViewLine
from .scanner import (
    BLACKBOX_VERSION, C_KEYWORDS, RE_INCLUDE,
    strip_comments_keep_lines, compact_ws, subsystem_of,
    load_func_body, has_direct_call, has_indirect_call,
)
from .resolver import resolve_alias_chain, pick_public_def, resolve_callee
from .types import build_struct_field_map, infer_var_struct_types, resolve_call_owner_type, filter_bindings_by_type

def parse_header_interface(header_path: Path, rel_label: str) -> HeaderInterface:
    raw = header_path.read_text(encoding="utf-8", errors="replace")
    clean = strip_comments_keep_lines(raw)
    iface = HeaderInterface(path=rel_label)
    code_lines: List[str] = []
    skip_cont = False
    for line in clean.splitlines():
        s = line.lstrip()
        if skip_cont:
            skip_cont = line.rstrip().endswith("\\")
            continue
        if s.startswith("#"):
            m = RE_INCLUDE.match(line)
            if m:
                iface.includes.append(m.group(1))
            skip_cont = line.rstrip().endswith("\\")
            continue
        code_lines.append(line)

    stmts, buf, bdepth, pdepth = [], [], 0, 0
    for ch in "\n".join(code_lines):
        if ch == "{":
            if bdepth == 0 and re.search(r'extern\s+"C"\s*$', compact_ws("".join(buf))):
                buf = []
                continue
            bdepth += 1
        elif ch == "}":
            if bdepth == 0:
                buf = []
                continue
            bdepth = max(0, bdepth - 1)
        elif ch == "(":
            pdepth += 1
        elif ch == ")":
            pdepth = max(0, pdepth - 1)
        if ch == ";" and bdepth == 0 and pdepth == 0:
            s = compact_ws("".join(buf))
            if s:
                stmts.append(s)
            buf = []
        else:
            buf.append(ch)

    seen_funcs: Set[str] = set()
    for s in stmts:
        if s.startswith("typedef "):
            continue
        if s.startswith("extern ") and "(" not in s:
            iface.globals_declared.append(s)
            continue
        if "(" in s and ")" in s and "=" not in s and "{" not in s:
            open_p = s.find("(")
            m = re.search(r"\b([A-Za-z_]\w*)$", s[:open_p].rstrip())
            if m and m.group(1) not in C_KEYWORDS and m.group(1) not in seen_funcs:
                seen_funcs.add(m.group(1))
                iface.functions_declared.append((m.group(1), s))
    return iface


# ---------------------------------------------------------------------------
# Shared graph helpers
# ---------------------------------------------------------------------------

def binding_label(b: FieldBinding) -> str:
    if b.owner_type and b.owner:
        return f"struct {b.owner_type} {b.owner}"
    if b.owner:
        return b.owner
    return b.file


def rank_bindings(bindings: List[FieldBinding], active_owners: Set[str]) -> List[Tuple[FieldBinding, bool]]:
    ranked, seen = [], set()
    for b in bindings:
        key = (b.target_func, b.owner, b.owner_type)
        if key not in seen:
            seen.add(key)
            ranked.append((b, bool(b.owner and b.owner in active_owners)))
    ranked.sort(key=lambda item: (not item[1], item[0].owner_type is None, item[0].target_func))
    return ranked


def collect_active_owners(index: ProjectIndex, root_def: FuncDef, depth: int) -> Set[str]:
    owners, queue, seen = set(), [(root_def, 0)], set()
    while queue:
        fdef, d = queue.pop(0)
        key = (fdef.file, fdef.name)
        if key in seen:
            continue
        seen.add(key)
        for ident in fdef.referenced_idents:
            if ident in index.global_aliases:
                owners.update(index.global_aliases[ident])
        if d < depth:
            for callee in fdef.direct_calls:
                rk, target, _ = resolve_callee(index, fdef, callee)
                if rk == "func" and (target.file, target.name) not in seen:
                    queue.append((target, d + 1))
    return owners


def collect_subsystem_graph(index: ProjectIndex) -> Tuple[Dict[str, List[FuncDef]], Dict[str, Counter], Dict[str, Counter]]:
    sub_defs: Dict[str, List[FuncDef]] = defaultdict(list)
    sub_edges: Dict[str, Counter] = defaultdict(Counter)
    sub_in: Dict[str, Counter] = defaultdict(Counter)
    for defs in index.definitions.values():
        for d in defs:
            s = subsystem_of(d.file)
            sub_defs[s].append(d)
            for callee in d.direct_calls:
                rk, target, _ = resolve_callee(index, d, callee)
                if rk == "func":
                    ts = subsystem_of(target.file)
                    if ts != s:
                        sub_edges[s][ts] += 1
                        sub_in[ts][s] += 1
    return sub_defs, sub_edges, sub_in


def extract_flow_steps(fdef: FuncDef, max_lines: int = 400, root: Optional[Path] = None) -> List[Dict[str, Any]]:
    body = load_func_body(root, fdef)
    steps: List[Dict[str, Any]] = []
    indent = 0
    for raw_line in body.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if s.startswith("#"):
            steps.append({"kind": "pp", "indent": indent, "text": s})
        else:
            while s.startswith("}"):
                indent = max(0, indent - 1)
                s = s[1:].strip()
            if not s:
                continue
            opens = s.endswith("{")
            stmt = s[:-1].strip() if opens else s
            if not stmt:
                if opens:
                    indent += 1
                continue
            if re.match(r"^(?:else\s+if|if)\b", stmt):
                kind = "branch"
            elif re.match(r"^else\b", stmt):
                kind = "else"
            elif re.match(r"^(?:while|for|do)\b", stmt):
                kind = "loop"
            elif re.match(r"^switch\b", stmt):
                kind = "switch"
            elif re.match(r"^(?:case\b|default\s*:)", stmt):
                kind = "case"
            elif re.match(r"^return\b", stmt):
                kind = "return"
            elif has_indirect_call(stmt):
                kind = "indirect_call"
            elif has_direct_call(stmt):
                kind = "call"
            else:
                kind = "stmt"
            steps.append({"kind": kind, "indent": indent, "text": stmt})
            if opens:
                indent += 1
        if len(steps) >= max_lines:
            break
    return steps


# ---------------------------------------------------------------------------
# JSON Builders
# ---------------------------------------------------------------------------

def build_json_payload(
    view: str,
    index: ProjectIndex,
    iface: Optional[HeaderInterface],
    entry: Optional[FuncDef],
    depth: int,
    max_flow_lines: int,
    sub: Optional[str],
    overlay: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "tool": "blackbox",
        "version": BLACKBOX_VERSION,
        "view": view,
        "repo": index.root.name,
        "arch": index.arch or "all",
        "scopes": list(index.scopes),
        "cached": index.loaded_from_cache,
    }

    if view == "arch":
        sub_defs, sub_edges, sub_in = collect_subsystem_graph(index)
        if sub:
            funcs = sorted(sub_defs.get(sub, []), key=lambda d: (d.is_static, d.name, d.file))
            base["subsystem"] = sub
            base["depends_on"] = dict(sub_edges[sub].most_common())
            base["used_by"] = dict(sub_in[sub].most_common())
            base["functions"] = [
                {"name": d.name, "visibility": "static" if d.is_static else "global", "exported": d.name in index.exported_symbols, "file": d.file, "line": d.start_line}
                for d in funcs
            ]
        else:
            all_count = sum(len(v) for v in sub_defs.values())
            base["summary"] = {
                "c_h_files": index.file_count,
                "asm_files": index.asm_file_count,
                "functions": all_count,
                "macros": len(index.macros),
                "aliases": len(index.aliases),
                "asm_symbols": len(index.asm_symbols),
                "exported_symbols": len(index.exported_symbols),
                "initcalls": len(index.initcalls),
                "pointer_slots": len(index.field_bindings),
                "unbalanced_files": index.unbalanced_files,
            }
            base["subsystems"] = [
                {"name": s, "functions": len(fl), "depends_on": dict(sub_edges[s].most_common(5))}
                for s, fl in sorted(sub_defs.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            ]
            base["top_hubs"] = [{"name": n, "callers": c} for c, n in sorted(((len(c), n) for n, c in index.callers.items()), reverse=True)[:15]]
            base["initcalls"] = [{"kind": k, "func": f, "file": fl, "line": ln} for k, f, fl, ln in index.initcalls[:25]]
            base["pointer_slots"] = [{"field": f, "bindings": c} for c, f in sorted(((len(b), f) for f, b in index.field_bindings.items()), reverse=True)[:15]]
        return base

    if view == "map":
        base["overlay"] = overlay or {}
        if overlay:
            comps = overlay.get("components", {})
            drift = []
            def chk(boxes: List[Dict[str, Any]]) -> None:
                for b in boxes:
                    for m in b.get("members", []):
                        if not resolve_overlay_member(index, m, comps.get(m, {}).get("file")):
                            drift.append(m)
                    chk(b.get("children", []))
            chk(overlay.get("boxes", []))
            base["drift"] = drift
        return base

    if view == "front":
        assert iface is not None
        funcs_out = []
        for fn, sig in iface.functions_declared:
            fd, alias_note = pick_public_def(index, fn)
            resolved, _ = resolve_alias_chain(index, fn)
            if fd:
                funcs_out.append({"name": fn, "signature": sig, "provenance": "alias" if alias_note else "source-confirmed", "target": fd.name, "file": fd.file, "line": fd.start_line})
            elif resolved in index.macros:
                mf, ml, _ = index.macros[resolved][0]
                funcs_out.append({"name": fn, "signature": sig, "provenance": "macro", "target": resolved, "file": mf, "line": ml})
            elif resolved in index.asm_symbols:
                af, al = index.asm_symbols[resolved][0]
                funcs_out.append({"name": fn, "signature": sig, "provenance": "asm", "target": resolved, "file": af, "line": al})
            else:
                funcs_out.append({"name": fn, "signature": sig, "provenance": "unresolved"})
        globals_out = []
        for g in iface.globals_declared:
            m = re.search(r"\b([A-Za-z_]\w*)$", g)
            globals_out.append({"declaration": g, "wires_to": sorted(index.global_aliases[m.group(1)]) if m and m.group(1) in index.global_aliases else []})
        base.update({"header": iface.path, "includes": iface.includes, "globals": globals_out, "functions": funcs_out})
        return base

    assert entry is not None
    if view == "card":
        calls = []
        for c in entry.direct_calls:
            rk, target, anote = resolve_callee(index, entry, c)
            if rk == "func":
                calls.append({"name": c, "target": target.name, "provenance": "alias" if anote else "source-confirmed", "file": target.file, "line": target.start_line})
            elif rk == "macro":
                mf, ml, mv = target
                calls.append({"name": c, "provenance": "macro", "file": mf, "line": ml, "definition": mv})
            elif rk == "asm":
                af, al = target
                calls.append({"name": c, "provenance": "asm", "file": af, "line": al})
            else:
                calls.append({"name": c, "provenance": "external"})
        seen_c: Set[Tuple[str, str]] = set()
        callers = [{"name": c.name, "file": c.file, "line": c.start_line} for c in index.callers.get(entry.name, []) if not ((c.file, c.name) in seen_c or seen_c.add((c.file, c.name)))]
        wired = [{"field": b.field_name, "owner": b.owner, "owner_type": b.owner_type, "file": b.file, "line": b.line} for b in index.wired_by.get(entry.name, [])]
        init_tags = [k for k, fn, _, _ in index.initcalls if fn == entry.name]
        base["component"] = {
            "name": entry.name,
            "provenance": "source-confirmed",
            "is_static": entry.is_static,
            "exported": entry.name in index.exported_symbols,
            "initcalls": init_tags,
            "file": entry.file,
            "start_line": entry.start_line,
            "end_line": entry.end_line,
            "subsystem": subsystem_of(entry.file),
            "signature": entry.signature,
            "declared_in": iface.path if iface and any(pick_public_def(index, fn)[0] == entry for fn, _ in iface.functions_declared) else None,
            "globals": {g: sorted(index.global_aliases[g]) for g in sorted(entry.referenced_idents) if g in index.global_aliases},
            "fields_written": sorted(entry.fields_written),
            "fields_read": sorted(entry.fields_read),
            "calls": calls,
            "indirect_calls": [{"expr": e, "slot": fld} for e, fld in entry.indirect_calls],
            "callers": sorted(callers, key=lambda x: (x["file"], x["line"])),
            "wired_by": wired,
        }
        if overlay:
            meta = overlay.get("components", {}).get(entry.name)
            if meta and (not meta.get("file") or meta["file"] == entry.file):
                base["component"]["overlay"] = meta
        return base

    if view == "trace":
        active_owners = collect_active_owners(index, entry, depth)
        struct_fields = build_struct_field_map(index)
        visited: Set[Tuple[str, str]] = {(entry.file, entry.name)}

        def build_node(fdef: FuncDef, cur_d: int, stack: Set[Tuple[str, str]]) -> List[Dict[str, Any]]:
            children: List[Dict[str, Any]] = []
            for c in fdef.direct_calls:
                rk, target, anote = resolve_callee(index, fdef, c)
                if rk == "func":
                    fk = (target.file, target.name)
                    if fk in stack:
                        children.append({"name": c, "target": target.name, "provenance": "recursive"})
                    elif fk in visited:
                        children.append({"name": c, "target": target.name, "file": target.file, "line": target.start_line, "provenance": "seen_above"})
                    elif cur_d >= depth:
                        children.append({"name": c, "target": target.name, "file": target.file, "line": target.start_line, "provenance": "depth_limit"})
                    else:
                        visited.add(fk)
                        children.append({"name": c, "target": target.name, "file": target.file, "line": target.start_line, "provenance": "alias" if anote else "source-confirmed", "children": build_node(target, cur_d + 1, stack | {fk})})
                elif rk == "macro":
                    mf, ml, mv = target
                    children.append({"name": c, "provenance": "macro", "file": mf, "line": ml, "definition": mv})
                elif rk == "asm":
                    af, al = target
                    children.append({"name": c, "provenance": "asm", "file": af, "line": al})
                else:
                    children.append({"name": c, "provenance": "external"})
            vtypes = infer_var_struct_types(fdef, index.root)
            for expr, fld in fdef.indirect_calls:
                owner_t = resolve_call_owner_type(expr, vtypes, struct_fields)
                filtered_b, used_t = filter_bindings_by_type(index.field_bindings.get(fld, []), owner_t)
                ranked = rank_bindings(filtered_b, active_owners)
                cands = []
                for b, is_hl in ranked[:6]:
                    tdef, _ = pick_public_def(index, b.target_func)
                    prov = "inferred-active-global" if is_hl else ("inferred-typed-vtable" if used_t else "inferred-candidate")
                    cand: Dict[str, Any] = {
                        "target": b.target_func, "owner": b.owner, "owner_type": b.owner_type,
                        "file": b.file, "line": b.line, "provenance": prov,
                    }
                    if (is_hl or (used_t and len(cands) < 2)) and tdef and cur_d < depth and (tdef.file, tdef.name) not in visited:
                        visited.add((tdef.file, tdef.name))
                        cand["children"] = build_node(tdef, cur_d + 1, stack | {(tdef.file, tdef.name)})
                    cands.append(cand)
                children.append({"name": expr, "slot": fld, "resolved_struct_type": owner_t if used_t else None, "provenance": "indirect", "candidates": cands, "omitted_candidates": max(0, len(ranked) - 6)})
            return children

        base["max_depth"] = depth
        base["tree"] = {"name": entry.name, "file": entry.file, "line": entry.start_line, "provenance": "entry", "children": build_node(entry, 1, {(entry.file, entry.name)})}
        return base

    if view == "flow":
        base.update({"name": entry.name, "file": entry.file, "start_line": entry.start_line, "end_line": entry.end_line, "steps": extract_flow_steps(entry, max_lines=max_flow_lines, root=index.root)})
        return base

    lines_out = []
    try:
        raw_lines = (index.root / entry.file).read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in range(max(1, entry.start_line - 3), min(len(raw_lines), entry.end_line + 3) + 1):
            lines_out.append({"line": ln, "text": raw_lines[ln - 1], "in_function": entry.start_line <= ln <= entry.end_line})
    except OSError as exc:
        base["error"] = str(exc)
    base.update({"name": entry.name, "file": entry.file, "start_line": entry.start_line, "end_line": entry.end_line, "lines": lines_out})
    return base


# ---------------------------------------------------------------------------
# View Builders (TUI & --cli)
# ---------------------------------------------------------------------------

def build_arch_lines(index: ProjectIndex, active_subsystem: Optional[str]) -> List[ViewLine]:
    sub_defs, sub_edges, sub_in_edges = collect_subsystem_graph(index)
    if active_subsystem:
        funcs = sorted(sub_defs.get(active_subsystem, []), key=lambda d: (d.is_static, d.name, d.file))
        out = [ViewLine(f"SUBSYSTEM: {active_subsystem}/  ({len(funcs)} functions)  —  b back, Enter opens", "header")]
        if sub_edges[active_subsystem]:
            out.append(ViewLine(f"  DEPENDS ON: {', '.join(f'{t}({n})' for t, n in sub_edges[active_subsystem].most_common(6))}", "inferred"))
        if sub_in_edges[active_subsystem]:
            out.append(ViewLine(f"  USED BY:    {', '.join(f'{t}({n})' for t, n in sub_in_edges[active_subsystem].most_common(6))}", "confirmed"))
        out.append(ViewLine(""))
        for fd in funcs:
            flags = "EXPORT" if fd.name in index.exported_symbols else ("static" if fd.is_static else "global")
            out.append(ViewLine(f"  {fd.name:<26} [{flags:<6}] {fd.file}:{fd.start_line}", "alias" if flags == "EXPORT" else ("dim" if fd.is_static else "confirmed"), jump_func=fd.name))
        return out

    all_count = sum(len(v) for v in sub_defs.values())
    scope_txt = f" | scope={','.join(index.scopes)}" if index.scopes else ""
    out = [
        ViewLine(f"WHOLE REPO: {index.root.name}  (arch={index.arch or 'all'}{scope_txt} | {index.file_count} C/H + {index.asm_file_count} ASM | {'cached' if index.loaded_from_cache else 'fresh'})", "header"),
        ViewLine(f"  {all_count} funcs | {len(index.macros)} macros | {len(index.aliases)} aliases | {len(index.exported_symbols)} EXPORT | {len(index.initcalls)} initcalls | {len(index.asm_symbols)} asm | {len(index.field_bindings)} ptr slots", "dim"),
    ]
    if index.unbalanced_files:
        out.append(ViewLine(f"  [note] skipped tail of {len(index.unbalanced_files)} unbalanced file(s): {', '.join(index.unbalanced_files[:4])}", "warn"))
    out.extend([ViewLine(""), ViewLine("SUBSYSTEMS (Enter to open a subsystem):", "header")])
    for sub, flist in sorted(sub_defs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        deps = ", ".join(f"{t}({n})" for t, n in sub_edges[sub].most_common(3))
        out.append(ViewLine(f"  {sub:<20} {len(flist):>4} funcs  -> {deps or '(leaf)'}", "confirmed", jump_sub=sub))
    if index.initcalls:
        out.extend([ViewLine(""), ViewLine("BOOT / MODULE ENTRY POINTS (Enter to open):", "header")])
        for kind, fn, fl, ln in index.initcalls[:10]:
            out.append(ViewLine(f"  {kind:<16} -> {fn}()  ({fl}:{ln})", "macro", jump_func=fn))
    out.extend([ViewLine(""), ViewLine("MOST-CALLED HUBS (Enter to open):", "header")])
    for cnt, name in sorted(((len(c), n) for n, c in index.callers.items()), reverse=True)[:12]:
        out.append(ViewLine(f"  {name:<26} {cnt:>4} callers", "alias", jump_func=name))
    out.extend([ViewLine(""), ViewLine("FUNCTION-POINTER / VTABLE SLOTS:", "header")])
    for cnt, fld in sorted(((len(b), f) for f, b in index.field_bindings.items()), reverse=True)[:10]:
        out.append(ViewLine(f"  .{fld:<25} {cnt:>4} bindings", "inferred"))
    return out


def resolve_overlay_member(index: ProjectIndex, name: str, file_hint: Optional[str] = None) -> Optional[FuncDef]:
    if file_hint:
        for d in index.definitions.get(name, []):
            if d.file == file_hint:
                return d
    fd, _ = pick_public_def(index, name)
    return fd


def build_map_lines(index: ProjectIndex, overlay: Optional[Dict[str, Any]]) -> List[ViewLine]:
    if not overlay:
        return [
            ViewLine("No .blackbox.json overlay loaded.", "warn"),
            ViewLine("Pass --overlay <file.blackbox.json> to view conceptual boxes inside the TUI.", "dim"),
        ]
    comps = overlay.get("components", {})
    out: List[ViewLine] = [ViewLine(f"MAP: {overlay.get('title', 'Overlay')}  (Enter opens Card)", "header")]
    if overlay.get("description"):
        out.append(ViewLine(f"  {overlay['description']}", "dim"))
    out.append(ViewLine(""))
    stats = [0, 0, 0]  # total, verified, documented

    def walk(boxes: List[Dict[str, Any]], pfx: str) -> None:
        for i, box in enumerate(boxes):
            is_last = i == len(boxes) - 1
            br, cp = ("`-- ", pfx + "    ") if is_last else ("|-- ", pfx + "|   ")
            prov = box.get("provenance", "inferred").upper()
            out.append(ViewLine(f"{pfx}{br}[BOX] {box['name']}  [{prov}]", "header"))
            if box.get("purpose"):
                out.append(ViewLine(f"{cp}Purpose: {box['purpose']}", "dim"))
            for m in box.get("members", []):
                stats[0] += 1
                meta = comps.get(m, {})
                fd = resolve_overlay_member(index, m, meta.get("file"))
                if fd:
                    stats[1] += 1
                    has_doc = bool(meta.get("purpose"))
                    if has_doc:
                        stats[2] += 1
                    dtag = "CARD" if has_doc else "no card"
                    out.append(ViewLine(f"{cp}* {m:<20} [VERIFIED] {fd.file}:{fd.start_line}  ({dtag})", "confirmed", jump_func=fd.name, jump_file=fd.file))
                else:
                    out.append(ViewLine(f"{cp}! {m:<20} [DRIFT: NOT FOUND]", "warn"))
            if box.get("children"):
                walk(box["children"], cp)

    walk(overlay.get("boxes", []), "")
    out.append(ViewLine(""))
    out.append(ViewLine(f"Drift check: {stats[1]}/{stats[0]} verified | {stats[2]}/{stats[0]} cards | {stats[0] - stats[1]} drifted", "alias" if stats[0] == stats[1] else "warn"))
    return out


def build_front_lines(index: ProjectIndex, iface: Optional[HeaderInterface]) -> List[ViewLine]:
    if iface is None:
        return [ViewLine("No header selected.", "warn"), ViewLine("Use [0:Arch] to browse the repo, or pass a header path.", "dim")]
    out = [ViewLine(f"FRONT PANEL: {iface.path}  (arch={index.arch or 'all'})", "header"), ViewLine("")]
    if iface.includes:
        out.append(ViewLine("DEPENDENCIES (#include):", "header"))
        out.extend(ViewLine(f"  - {inc}", "dim") for inc in iface.includes)
        out.append(ViewLine(""))
    if iface.globals_declared:
        out.append(ViewLine("PUBLIC GLOBALS / STREAMS:", "header"))
        for g in iface.globals_declared:
            m = re.search(r"\b([A-Za-z_]\w*)$", g)
            hint = f"   [wires to -> {', '.join(sorted(index.global_aliases[m.group(1)]))}]" if m and m.group(1) in index.global_aliases else ""
            out.append(ViewLine(f"  - {g}{hint}", "inferred" if hint else "normal"))
        out.append(ViewLine(""))

    found, rows = 0, []
    for fname, _ in iface.functions_declared:
        fdef, alias_note = pick_public_def(index, fname)
        resolved, r_note = resolve_alias_chain(index, fname)
        if fdef:
            found += 1
            rows.append(ViewLine(f"  {fname:<24} {'[ALIAS -> ' + fdef.name + ']' if alias_note else '[SOURCE-CONFIRMED]'} {fdef.file}:{fdef.start_line}", "alias" if alias_note else "confirmed", jump_func=fdef.name))
        elif resolved in index.macros:
            found += 1
            mf, ml, _ = index.macros[resolved][0]
            rows.append(ViewLine(f"  {fname:<24} {'[ALIAS->' + resolved + ' MACRO]' if r_note else '[MACRO]'} {mf}:{ml}", "macro"))
        elif resolved in index.asm_symbols:
            found += 1
            af, al = index.asm_symbols[resolved][0]
            rows.append(ViewLine(f"  {fname:<24} {'[ALIAS->' + resolved + ' ASM]' if r_note else '[ASM]'} {af}:{al}", "alias"))
        else:
            rows.append(ViewLine(f"  {fname:<24} [UNRESOLVED]", "warn"))
    out.append(ViewLine(f"DECLARED FUNCTIONS ({found}/{len(iface.functions_declared)} linked)  —  Enter opens a box", "header"))
    out.extend(rows)
    return out


def build_card_lines(index: ProjectIndex, fdef: FuncDef, iface: Optional[HeaderInterface], overlay: Optional[Dict[str, Any]] = None) -> List[ViewLine]:
    badges = []
    if fdef.is_static:
        badges.append("static")
    if fdef.name in index.exported_symbols:
        badges.append("EXPORT_SYMBOL")
    for k, fn, _, _ in index.initcalls:
        if fn == fdef.name:
            badges.append(k)
    badge_str = f"   [{', '.join(badges)}]" if badges else ""
    out = [
        ViewLine(f"COMPONENT: {fdef.name}()   [SOURCE-CONFIRMED]{badge_str}", "header"),
    ]
    if overlay:
        meta = overlay.get("components", {}).get(fdef.name, {})
        if meta and (not meta.get("file") or meta["file"] == fdef.file):
            out.append(ViewLine(""))
            out.append(ViewLine(f"MEANING  [OVERLAY: {meta.get('provenance', 'inferred').upper()}]:", "macro"))
            if meta.get("purpose"):
                out.append(ViewLine(f"  PURPOSE:    {meta['purpose']}", "normal"))
            for key_lbl in ("inputs", "outputs", "state", "invariants"):
                vals = meta.get(key_lbl, [])
                if vals:
                    out.append(ViewLine(f"  {key_lbl.upper() + ':':<11} " + "; ".join(vals), "normal"))
            if meta.get("reproduce"):
                out.append(ViewLine(f"  REPRODUCE:  {meta['reproduce']}", "alias"))
    out.extend([
        ViewLine(""),
        ViewLine("FACTS  [SOURCE-CONFIRMED]:", "header"),
        ViewLine(f"  LOCATION:    {fdef.file}:{fdef.start_line}-{fdef.end_line}", "confirmed"),
        ViewLine(f"  SUBSYSTEM:   {subsystem_of(fdef.file)}/", "dim"),
        ViewLine(f"  SIGNATURE:   {fdef.signature}", "normal"),
    ])
    if iface:
        declared = [fn for fn, _ in iface.functions_declared if pick_public_def(index, fn)[0] == fdef]
        if declared:
            out.append(ViewLine(f"  DECLARED IN: {iface.path} (as {', '.join(declared)})", "confirmed"))
    globals_used = sorted(ident for ident in fdef.referenced_idents if ident in index.global_aliases)
    if globals_used:
        out.append(ViewLine(f"  GLOBALS:     {', '.join(f'{g} -> {{{chr(44).join(sorted(index.global_aliases[g]))}}}' for g in globals_used)}", "inferred"))
    if fdef.fields_written or fdef.fields_read:
        out.extend([ViewLine(""), ViewLine("STATE / STRUCT FIELDS ACCESSED (->field):", "header")])
        if fdef.fields_written:
            out.append(ViewLine(f"  WRITES:  {', '.join(sorted(fdef.fields_written))}", "warn"))
        if fdef.fields_read:
            out.append(ViewLine(f"  READS:   {', '.join(sorted(fdef.fields_read))}", "normal"))

    out.extend([ViewLine(""), ViewLine("OUTGOING CALLS (Enter to open):", "header")])
    for c in fdef.direct_calls or []:
        rk, target, alias_note = resolve_callee(index, fdef, c)
        if rk == "func":
            out.append(ViewLine(f"  -> {c}(){'  [ALIAS -> ' + target.name + ']' if alias_note else ''}  ({target.file}:{target.start_line})", "alias" if alias_note else "confirmed", jump_func=target.name))
        elif rk == "macro":
            mf, ml, mv = target
            out.append(ViewLine(f"  -> {c}()  [MACRO] ({mf}:{ml}) = {mv}", "macro"))
        elif rk == "asm":
            af, al = target
            out.append(ViewLine(f"  -> {c}()  [ASM] ({af}:{al})", "alias"))
        else:
            out.append(ViewLine(f"  -> {c}()  [EXTERNAL / BUILTIN]", "dim"))
    if not fdef.direct_calls:
        out.append(ViewLine("  (none)", "dim"))

    if fdef.indirect_calls:
        sfields = build_struct_field_map(index)
        vtypes = infer_var_struct_types(fdef, index.root)
        out.extend([ViewLine(""), ViewLine("INDIRECT CALLS (function pointers):", "header")])
        for expr, fld in fdef.indirect_calls:
            ot = resolve_call_owner_type(expr, vtypes, sfields)
            _, used_t = filter_bindings_by_type(index.field_bindings.get(fld, []), ot)
            sl = f"struct {ot}.{fld}" if used_t else f".{fld}"
            out.append(ViewLine(f"  -> {expr}()  [slot '{sl}']", "inferred"))

    out.extend([ViewLine(""), ViewLine("WHO CALLS / WIRES TO THIS (Enter to open):", "header")])
    seen_c: Set[Tuple[str, str]] = set()
    callers = [c for c in index.callers.get(fdef.name, []) if not ((c.file, c.name) in seen_c or seen_c.add((c.file, c.name)))]
    for c in sorted(callers, key=lambda d: (d.file, d.start_line)):
        out.append(ViewLine(f"  <- {c.name}()  ({c.file}:{c.start_line})", "confirmed", jump_func=c.name))
    seen_w: Set[Tuple[str, int]] = set()
    for b in index.wired_by.get(fdef.name, []):
        if (b.file, b.line) not in seen_w:
            seen_w.add((b.file, b.line))
            out.append(ViewLine(f"  <= .{b.field_name} = {fdef.name} via {binding_label(b)}  ({b.file}:{b.line})", "inferred", jump_func=b.owner if b.owner in index.definitions else None))
    if not callers and not seen_w:
        out.append(ViewLine("  (no direct callers or pointer bindings found)", "dim"))
    return out


def build_trace_lines(index: ProjectIndex, root_def: FuncDef, max_depth: int) -> List[ViewLine]:
    active_owners = collect_active_owners(index, root_def, max_depth)
    struct_fields = build_struct_field_map(index)
    out = [
        ViewLine(f"LINKAGE & WIRING TRACE: {root_def.name}()  (depth={max_depth}, +/- adjust, Enter opens)", "header"),
        ViewLine(f"{root_def.name}()  ({root_def.file}:{root_def.start_line})  [ENTRY]", "confirmed", jump_func=root_def.name),
    ]
    visited: Set[Tuple[str, str]] = {(root_def.file, root_def.name)}

    def walk(fdef: FuncDef, prefix: str, depth: int, stack: Set[Tuple[str, str]]) -> None:
        entries: List[Tuple[str, str, Optional[str]]] = [("direct", c, None) for c in fdef.direct_calls] + [("indirect", e, f) for e, f in fdef.indirect_calls]
        for idx, (kind, label, fld) in enumerate(entries):
            is_last = idx == len(entries) - 1
            branch, cp = ("`-- ", prefix + "    ") if is_last else ("|-- ", prefix + "|   ")
            if kind == "direct":
                rk, target, alias_note = resolve_callee(index, fdef, label)
                if rk == "func":
                    fkey = (target.file, target.name)
                    atag = f" [ALIAS->{target.name}]" if alias_note else ""
                    if fkey in stack:
                        out.append(ViewLine(f"{prefix}{branch}{label}(){atag}  [RECURSIVE]", "warn", jump_func=target.name))
                    elif fkey in visited:
                        out.append(ViewLine(f"{prefix}{branch}{label}(){atag}  ({target.file}:{target.start_line})  [seen above]", "dim", jump_func=target.name))
                    elif depth >= max_depth:
                        out.append(ViewLine(f"{prefix}{branch}{label}(){atag}  ({target.file}:{target.start_line})  [depth limit]", "alias" if alias_note else "confirmed", jump_func=target.name))
                    else:
                        out.append(ViewLine(f"{prefix}{branch}{label}(){atag}  ({target.file}:{target.start_line})  [SOURCE-CONFIRMED]", "alias" if alias_note else "confirmed", jump_func=target.name))
                        visited.add(fkey)
                        walk(target, cp, depth + 1, stack | {fkey})
                elif rk == "macro":
                    mf, ml, mv = target
                    out.append(ViewLine(f"{prefix}{branch}{label}()  [MACRO] ({mf}:{ml}) -> {mv}", "macro"))
                elif rk == "asm":
                    af, al = target
                    out.append(ViewLine(f"{prefix}{branch}{label}()  [ASM] ({af}:{al})", "alias"))
                else:
                    out.append(ViewLine(f"{prefix}{branch}{label}()  [EXTERNAL / BUILTIN]", "dim"))
            else:
                vtypes = infer_var_struct_types(fdef, index.root)
                owner_t = resolve_call_owner_type(label, vtypes, struct_fields)
                raw_b = index.field_bindings.get(fld or "", [])
                filtered_b, used_t = filter_bindings_by_type(raw_b, owner_t)
                slot_lbl = f"struct {owner_t}.{fld}" if used_t else f".{fld}"
                out.append(ViewLine(f"{prefix}{branch}{label}()  [INDIRECT: slot '{slot_lbl}']", "inferred"))
                ranked = rank_bindings(filtered_b, active_owners)
                for bi, (b, is_hl) in enumerate(ranked[:6]):
                    b_last = (bi == len(ranked[:6]) - 1) and len(ranked) <= 6
                    b_br, b_cp = ("`-- ", cp + "    ") if b_last else ("|-- ", cp + "|   ")
                    tdef, _ = pick_public_def(index, b.target_func)
                    if is_hl:
                        tag = "INFERRED, active global"
                    elif used_t:
                        tag = f"INFERRED, type: struct {owner_t}"
                    else:
                        tag = "INFERRED candidate"
                    out.append(ViewLine(f"{cp}{b_br}=> {b.target_func}()  [{tag} via {binding_label(b)}] ({b.file}:{b.line})", "inferred", jump_func=tdef.name if tdef else None))
                    if (is_hl or (used_t and bi < 2)) and tdef and depth < max_depth and (tdef.file, tdef.name) not in visited:
                        visited.add((tdef.file, tdef.name))
                        walk(tdef, b_cp, depth + 1, stack | {(tdef.file, tdef.name)})
                if len(ranked) > 6:
                    out.append(ViewLine(f"{cp}`-- ... ({len(ranked) - 6} more '.{fld}' bindings)", "dim"))
                elif not ranked:
                    out.append(ViewLine(f"{cp}`-- [no static '.{fld} = func' binding found]", "dim"))

    walk(root_def, "", 1, {(root_def.file, root_def.name)})
    return out


def build_flow_lines(fdef: FuncDef, max_lines: int = 400, root: Optional[Path] = None) -> List[ViewLine]:
    out = [ViewLine(f"ASCII LOGIC FLOW: {fdef.name}()  ({fdef.file}:{fdef.start_line}-{fdef.end_line})", "header")]
    kind_map = {
        "branch": ("<?> ", "warn"), "else": ("<else> ", "warn"),
        "loop": ("[loop] ", "alias"), "switch": ("[switch] ", "alias"),
        "case": ("[branch] ", "alias"), "return": ("==> ", "confirmed"),
        "indirect_call": ("[indirect call] ", "inferred"), "call": ("[call] ", "confirmed"),
        "stmt": ("", "normal"),
    }
    for st in extract_flow_steps(fdef, max_lines=max_lines, root=root):
        pfx = "    " * st["indent"]
        if st["kind"] == "pp":
            out.append(ViewLine(f"{pfx}|   [pp] {st['text']}", "dim"))
        else:
            tag, style = kind_map.get(st["kind"], ("", "normal"))
            txt = st["text"]
            if st["kind"] == "else":
                rest = re.sub(r"^else\b\s*", "", txt)
                line_txt = f"<else> {rest}" if rest else "<else>"
            else:
                line_txt = f"{tag}{txt}"
            out.extend([ViewLine(f"{pfx}  |", "dim"), ViewLine(f"{pfx}  v", "dim"), ViewLine(f"{pfx}  {line_txt}", style)])
    return out


def build_source_lines(index: ProjectIndex, fdef: FuncDef, context: int = 3) -> List[ViewLine]:
    out = [ViewLine(f"SOURCE: {fdef.file}:{fdef.start_line}-{fdef.end_line}  ({fdef.name})", "header")]
    try:
        raw_lines = (index.root / fdef.file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return out + [ViewLine(f"Error reading file: {exc}", "warn")]
    for ln in range(max(1, fdef.start_line - context), min(len(raw_lines), fdef.end_line + context) + 1):
        out.append(ViewLine(f"{ln:5d} | {raw_lines[ln - 1]}", "normal" if fdef.start_line <= ln <= fdef.end_line else "dim"))
    return out


# ---------------------------------------------------------------------------
