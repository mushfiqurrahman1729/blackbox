"""C-linkage rules, weak/strong alias resolution, arch filtering, and reverse indexes."""
from __future__ import annotations
from collections import defaultdict
from typing import Any, List, Optional, Set, Tuple
from .models import FieldBinding, FuncDef, ProjectIndex
from .scanner import RE_FLAT_BACKEND

def resolve_alias_chain(index: ProjectIndex, name: str) -> Tuple[str, Optional[str]]:
    cur, seen = name, set()
    while (
        cur not in index.definitions
        and cur not in index.macros
        and cur not in index.asm_symbols
        and cur in index.aliases
        and cur not in seen
    ):
        seen.add(cur)
        cur = index.aliases[cur]
    return (cur, f"{name} -> {cur}") if cur != name else (name, None)


def is_arch_match(rel_path: str, arch: str) -> bool:
    parts = rel_path.split("/")
    if arch in parts:
        return True
    m = RE_FLAT_BACKEND.match(parts[-1])
    return bool(m and m.group(1) == arch)


def pick_public_def(index: ProjectIndex, fname: str) -> Tuple[Optional[FuncDef], Optional[str]]:
    resolved, alias_note = resolve_alias_chain(index, fname)
    defs = index.definitions.get(resolved)
    if not defs:
        return None, alias_note
    def _is_shared(d: FuncDef) -> bool:
        return (not d.is_static) or (d.file.endswith(".h") and "inline" in d.signature)

    if index.arch:
        for d in defs:
            if _is_shared(d) and is_arch_match(d.file, index.arch):
                return d, alias_note
    for d in defs:
        if _is_shared(d):
            return d, alias_note
    return defs[0], alias_note


def resolve_callee(index: ProjectIndex, caller: FuncDef, name: str) -> Tuple[str, Any, Optional[str]]:
    for d in index.definitions.get(name, []):
        if d.file == caller.file:
            return ("func", d, None)
    for mfile, mline, mval in index.macros.get(name, []):
        if mfile == caller.file:
            return ("macro", (mfile, mline, mval), None)
    resolved, alias_note = resolve_alias_chain(index, name)
    def _is_shared(d: FuncDef) -> bool:
        return (not d.is_static) or (d.file.endswith(".h") and "inline" in d.signature)

    if index.arch:
        for d in index.definitions.get(resolved, []):
            if _is_shared(d) and is_arch_match(d.file, index.arch):
                return ("func", d, alias_note)
    for d in index.definitions.get(resolved, []):
        if _is_shared(d):
            return ("func", d, alias_note)
    if resolved in index.macros:
        return ("macro", index.macros[resolved][0], alias_note)
    if resolved in index.asm_symbols:
        return ("asm", index.asm_symbols[resolved][0], alias_note)
    return ("external", None, None)


def build_reverse_indexes(index: ProjectIndex, raw_bindings: Optional[List[FieldBinding]] = None) -> None:
    if raw_bindings is not None:
        called_fields = {fld for defs in index.definitions.values() for d in defs for _, fld in d.indirect_calls}
        index.field_bindings = defaultdict(list)
        for b in raw_bindings:
            resolved, _ = resolve_alias_chain(index, b.target_func)
            # Keep if the field is actually called in this index OR belongs to a known struct vtable (*_ops / *_operations)
            is_vtable = bool(b.owner_type and (b.owner_type.endswith("_ops") or b.owner_type.endswith("_operations")))
            if resolved in index.definitions and (b.field_name in called_fields or is_vtable):
                index.field_bindings[b.field_name].append(b)

    index.wired_by = defaultdict(list)
    for b_list in index.field_bindings.values():
        for b in b_list:
            resolved, _ = resolve_alias_chain(index, b.target_func)
            index.wired_by[resolved].append(b)

    index.callers = defaultdict(list)
    for defs in index.definitions.values():
        for caller in defs:
            for callee in caller.direct_calls:
                rk, target, _ = resolve_callee(index, caller, callee)
                if rk == "func":
                    index.callers[target.name].append(caller)


# ---------------------------------------------------------------------------
