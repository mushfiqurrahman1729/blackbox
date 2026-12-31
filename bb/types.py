"""Lightweight C struct-field and vtable type resolution (zero external dependencies)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import FieldBinding, FuncDef, ProjectIndex
from .scanner import (
    blank_literals_keep_lines,
    find_matching_brace,
    load_func_body,
    skip_literal,
    skip_pp_directive,
    strip_comments_keep_lines,
)

RE_STRUCT_DEF = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*$")
RE_STRUCT_FIELD = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s+(?:\*\s*)*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;")
RE_VAR_DECL = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s+(?:\*\s*)*([A-Za-z_]\w*)\b")
RE_CHAIN_SPLIT = re.compile(r"->|\.")


def extract_struct_fields_from_text(raw: str) -> Dict[Tuple[str, str], str]:
    """Return {(struct_name, field_name): field_struct_type} from C/H source text."""
    clean = strip_comments_keep_lines(raw)
    mapping: Dict[Tuple[str, str], str] = {}
    i, n, depth, last_b = 0, len(clean), 0, 0
    at_start = True

    while i < n:
        ch = clean[i]
        if ch in ('"', "'"):
            i = skip_literal(clean, i)
            at_start = False
            continue
        if at_start and ch == "#":
            i = skip_pp_directive(clean, i)
            if depth == 0:
                last_b = i
            at_start = True
            continue
        if ch == "\n":
            at_start = True
            i += 1
            continue
        if ch not in " \t\r":
            at_start = False

        if depth == 0:
            if ch == ";":
                last_b = i + 1
            elif ch == "{":
                hdr = clean[last_b:i].rstrip()
                sm = RE_STRUCT_DEF.search(hdr)
                close_i = find_matching_brace(clean, i)
                if close_i == -1:
                    break
                if sm:
                    sname = sm.group(1)
                    body = blank_literals_keep_lines(clean[i + 1 : close_i])
                    for fm in RE_STRUCT_FIELD.finditer(body):
                        ftype, fname = fm.group(1), fm.group(2)
                        mapping[(sname, fname)] = ftype
                i = close_i + 1
                last_b = i
                continue
        else:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
        i += 1

    return mapping


def build_struct_field_map(index: ProjectIndex, extra_headers: Optional[List[str]] = None) -> Dict[Tuple[str, str], str]:
    """
    Build {(struct_name, field_name): field_struct_type} lazily from files already in `index`
    plus optional extra header paths (e.g. 'include/linux/fs.h'). Cached on `index`.
    """
    cached = getattr(index, "_struct_fields_cache", None)
    if cached is not None and not extra_headers:
        return cached

    rel_files = set()
    for defs in index.definitions.values():
        for d in defs:
            rel_files.add(d.file)
    for b_list in index.field_bindings.values():
        for b in b_list:
            rel_files.add(b.file)
    if extra_headers:
        rel_files.update(extra_headers)
    for common in ("include/linux/fs.h", "include/linux/netdevice.h", "include/linux/sched.h"):
        if (index.root / common).is_file():
            rel_files.add(common)

    out: Dict[Tuple[str, str], str] = {}
    for rel in sorted(rel_files):
        fp = index.root / rel
        if not fp.is_file():
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "struct " not in raw:
            continue
        out.update(extract_struct_fields_from_text(raw))

    if not extra_headers:
        setattr(index, "_struct_fields_cache", out)
    return out


def infer_var_struct_types(fdef: FuncDef, root: Optional[Path] = None) -> Dict[str, str]:
    """Infer {var_name: struct_type} from a function's parameter signature and local declarations."""
    vtypes: Dict[str, str] = {}
    open_p = fdef.signature.find("(")
    close_p = fdef.signature.rfind(")")
    if open_p != -1 and close_p > open_p:
        params = fdef.signature[open_p + 1 : close_p]
        for m in RE_VAR_DECL.finditer(params):
            vtypes[m.group(2)] = m.group(1)

    body = load_func_body(root, fdef)
    if body:
        code = blank_literals_keep_lines(body)
        for line in code.splitlines():
            s = line.strip()
            if re.match(r"^(?:const\s+|static\s+|volatile\s+)*struct\s+", s):
                m = RE_VAR_DECL.match(s)
                if m:
                    vtypes.setdefault(m.group(2), m.group(1))
    return vtypes


def resolve_call_owner_type(
    expr: str,
    var_types: Dict[str, str],
    struct_fields: Dict[Tuple[str, str], str],
) -> Optional[str]:
    """
    Resolve the C struct type owning the final method slot in an indirect call chain.
    Example: expr='file->f_op->read', var_types={'file': 'file'},
             struct_fields={('file', 'f_op'): 'file_operations'}
          -> 'file_operations'
    """
    parts = [p.strip() for p in RE_CHAIN_SPLIT.split(expr) if p.strip()]
    if len(parts) < 2:
        return None
    cur_type = var_types.get(parts[0])
    if not cur_type:
        return None
    for mid_field in parts[1:-1]:
        cur_type = struct_fields.get((cur_type, mid_field))
        if not cur_type:
            return None
    return cur_type


def filter_bindings_by_type(
    bindings: List[FieldBinding],
    owner_type: Optional[str],
) -> Tuple[List[FieldBinding], bool]:
    """
    If owner_type is known and matching typed bindings exist, narrow down strictly to those.
    Returns (filtered_bindings, used_type_filter).
    """
    if not owner_type:
        return bindings, False
    typed = [b for b in bindings if b.owner_type == owner_type]
    if typed:
        return typed, True
    return bindings, False
