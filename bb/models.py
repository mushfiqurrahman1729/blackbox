"""Data models representing Blackbox components, bindings, headers, and views."""
from __future__ import annotations
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Data models
# ---------------------------------------------------------------------------

@dataclass
class FuncDef:
    name: str
    file: str
    start_line: int
    end_line: int
    signature: str
    body: str = ""  # Empty by default (lazy-loaded from disk when needed!)
    direct_calls: List[str] = field(default_factory=list)
    indirect_calls: List[Tuple[str, str]] = field(default_factory=list)
    referenced_idents: Set[str] = field(default_factory=set)
    fields_read: Set[str] = field(default_factory=set)
    fields_written: Set[str] = field(default_factory=set)
    is_static: bool = False


@dataclass
class FieldBinding:
    field_name: str
    target_func: str
    file: str
    line: int
    owner: Optional[str] = None
    owner_type: Optional[str] = None  # e.g. "file_operations" in Linux kernel


@dataclass
class HeaderInterface:
    path: str
    includes: List[str] = field(default_factory=list)
    globals_declared: List[str] = field(default_factory=list)
    functions_declared: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class ProjectIndex:
    root: Path
    arch: Optional[str] = None
    scopes: Tuple[str, ...] = ()
    file_count: int = 0
    asm_file_count: int = 0
    loaded_from_cache: bool = False
    last_stats: Dict[str, int] = field(default_factory=dict)
    definitions: Dict[str, List[FuncDef]] = field(default_factory=lambda: defaultdict(list))
    field_bindings: Dict[str, List[FieldBinding]] = field(default_factory=lambda: defaultdict(list))
    global_aliases: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    aliases: Dict[str, str] = field(default_factory=dict)
    macros: Dict[str, List[Tuple[str, int, str]]] = field(default_factory=lambda: defaultdict(list))
    asm_symbols: Dict[str, List[Tuple[str, int]]] = field(default_factory=lambda: defaultdict(list))
    exported_symbols: Set[str] = field(default_factory=set)
    initcalls: List[Tuple[str, str, str, int]] = field(default_factory=list)  # (kind, func, file, line)
    unbalanced_files: List[str] = field(default_factory=list)
    callers: Dict[str, List[FuncDef]] = field(default_factory=lambda: defaultdict(list))
    wired_by: Dict[str, List[FieldBinding]] = field(default_factory=lambda: defaultdict(list))


@dataclass
class ViewLine:
    text: str
    style: str = "normal"
    jump_func: Optional[str] = None
    jump_sub: Optional[str] = None
    jump_file: Optional[str] = None

    def __post_init__(self) -> None:
        self.text = self.text.expandtabs(4).replace("\r", "").replace("\n", " ")


# ---------------------------------------------------------------------------
