"""C/ASM lexical scanning, literal blanking, and preprocessor-aware brace matching."""
from __future__ import annotations
import re
from pathlib import Path
from typing import List, Optional, Set, Tuple
from .models import FieldBinding, FuncDef, ProjectIndex

BLACKBOX_VERSION = "1.0"
CACHE_SCHEMA_VERSION = 9

DEFAULT_SKIP_DIRS = {
    ".git", "build", "obj", "out", "__pycache__",
    "tests", "test", "examples", "win32", "doc", "Documentation", "samples",
}
DEFAULT_SKIP_FILES = {"conftest.c"}

C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Alignas", "_Alignof",
    "_Atomic", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn",
    "_Static_assert", "_Thread_local", "__attribute__", "__extension__",
    "__typeof__", "typeof", "alignas", "alignof", "defined",
}

RE_IDENT = re.compile(r"\b([A-Za-z_]\w*)\b")
RE_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
RE_INDIRECT_CALL = re.compile(r"([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*->\s*([A-Za-z_]\w*)\s*\(")
RE_DOT_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")
RE_FIELD_ASSIGN = re.compile(r"(?:->|\.)([A-Za-z_]\w*)\s*=\s*(?:&\s*)?([A-Za-z_]\w*)\b")
RE_FIELD_WRITE = re.compile(r"->\s*([A-Za-z_]\w*)\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)")
RE_FIELD_READ = re.compile(r"->\s*([A-Za-z_]\w*)\b(?!\s*\()")
RE_GLOBAL_ADDR_ALIAS = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*&\s*([A-Za-z_]\w*)\s*$")
RE_ALIAS = re.compile(r"\b(?:weak_alias|strong_alias)\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)")
RE_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?:\(([^)]*)\))?[ \t]*(.*)$")
RE_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"][^>"]+[>"])')
RE_STRUCT_INIT = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s+(?:\*\s*)*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=\s*$")
RE_INIT_VAR = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*=\s*$")
RE_ASM_GLOBAL = re.compile(r"^[ \t]*\.glob(?:a)?l[ \t]+([A-Za-z_]\w*)", re.MULTILINE)
RE_PP_DIR = re.compile(r"#[ \t]*(ifdef|ifndef|if|elif|else|endif)\b")
RE_FLAT_BACKEND = re.compile(r"^([A-Za-z0-9_]+)-(?:gen|asm|link|tok)\.[ch]$")

# Linux kernel wiring patterns
RE_SYSCALL_DEFINE = re.compile(r"\b(?:COMPAT_)?SYSCALL_DEFINE([0-6])\s*\(\s*([A-Za-z_]\w*)\b")
RE_EXPORT_SYMBOL = re.compile(r"\bEXPORT_SYMBOL(?:_GPL|_NS|_NS_GPL)?\s*\(\s*([A-Za-z_]\w*)\b")
RE_INITCALL = re.compile(
    r"\b(module_init|module_exit|early_initcall|core_initcall|postcore_initcall|"
    r"arch_initcall|subsys_initcall|fs_initcall|device_initcall|late_initcall|"
    r"pure_initcall|rootfs_initcall)\s*\(\s*([A-Za-z_]\w*)\s*\)"
)


# ---------------------------------------------------------------------------

# Helpers
# ---------------------------------------------------------------------------

def subsystem_of(rel_path: str) -> str:
    parts = rel_path.split("/")
    if parts[0] == "src" and len(parts) >= 2:
        return parts[1]
    if parts[0] in ("fs", "kernel", "drivers", "net", "sound", "crypto", "security") and len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def detect_arches(root: Path) -> Set[str]:
    arches: Set[str] = set()
    arch_dir = root / "arch"
    if arch_dir.is_dir():
        arches.update(p.name for p in arch_dir.iterdir() if p.is_dir() and p.name != "generic")
    for p in root.glob("*-gen.c"):
        prefix = p.name[: -len("-gen.c")]
        if prefix and prefix != "il":
            arches.add(prefix)
    return arches


def should_skip_for_arch(rel_parts: Tuple[str, ...], arch: str, known_arches: Set[str]) -> bool:
    if any(part in known_arches and part != arch for part in rel_parts):
        return True
    m = RE_FLAT_BACKEND.match(rel_parts[-1])
    return bool(m and m.group(1) in known_arches and m.group(1) != arch)


def strip_comments_keep_lines(src: str) -> str:
    out: List[str] = []
    i, n, state = 0, len(src), "code"
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                state = "line_comment"
            elif ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                state = "block_comment"
            elif ch == '"':
                out.append(ch)
                i += 1
                state = "string"
            elif ch == "'":
                out.append(ch)
                i += 1
                state = "char"
            else:
                out.append(ch)
                i += 1
        elif state == "line_comment":
            out.append("\n" if ch == "\n" else " ")
            if ch == "\n":
                state = "code"
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = "code"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif state == "string":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            else:
                if ch == '"':
                    state = "code"
                i += 1
        elif state == "char":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            else:
                if ch == "'":
                    state = "code"
                i += 1
    return "".join(out)


def blank_literals_keep_lines(src: str) -> str:
    out: List[str] = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif c == quote:
                    out.append(quote)
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def load_func_body(root: Optional[Path], fdef: FuncDef) -> str:
    """Lazily read a function body from disk using start_line..end_line."""
    if fdef.body:
        return fdef.body
    if root is None:
        return ""
    try:
        raw_lines = (root / fdef.file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    snippet = "\n".join(raw_lines[max(0, fdef.start_line - 1) : fdef.end_line])
    cleaned = strip_comments_keep_lines(snippet)
    open_i = cleaned.find("{")
    close_i = cleaned.rfind("}")
    if open_i != -1 and close_i > open_i:
        return cleaned[open_i + 1 : close_i]
    return cleaned


def skip_literal(text: str, i: int) -> int:
    quote = text[i]
    i += 1
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == quote:
            return i + 1
        else:
            i += 1
    return n


def skip_pp_directive(text: str, i: int) -> int:
    n = len(text)
    while i < n:
        nl = text.find("\n", i)
        if nl == -1:
            return n
        k = nl - 1
        while k >= i and text[k] in " \t\r":
            k -= 1
        if k >= i and text[k] == "\\":
            i = nl + 1
        else:
            return nl + 1
    return n


def find_matching_brace(text: str, open_idx: int) -> int:
    depth = 1
    pp_stack: List[Tuple[int, int, bool]] = []
    i, n = open_idx + 1, len(text)
    at_line_start = False

    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            i = skip_literal(text, i)
            at_line_start = False
            continue
        if at_line_start and ch == "#":
            m = RE_PP_DIR.match(text, i)
            if m:
                kw = m.group(1)
                if kw in ("if", "ifdef", "ifndef"):
                    pp_stack.append((depth, depth, False))
                elif kw in ("else", "elif") and pp_stack:
                    entry_d, max_d, _ = pp_stack[-1]
                    pp_stack[-1] = (entry_d, max(max_d, depth), True)
                    depth = entry_d
                elif kw == "endif" and pp_stack:
                    _, max_d, saw_else = pp_stack.pop()
                    if saw_else:
                        depth = max(depth, max_d)
            i = skip_pp_directive(text, i)
            at_line_start = True
            continue
        if ch == "\n":
            at_line_start = True
            i += 1
            continue
        if ch not in " \t\r":
            at_line_start = False
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def find_matching_paren_backward(text: str, close_idx: int) -> int:
    depth = 1
    i = close_idx - 1
    while i >= 0:
        if text[i] == ")":
            depth += 1
        elif text[i] == "(":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return -1


def strip_pp_lines(chunk: str) -> str:
    return "\n".join(line for line in chunk.splitlines() if not line.lstrip().startswith("#"))


def is_preceded_by_member_op(text: str, pos: int) -> bool:
    k = pos - 1
    while k >= 0 and text[k].isspace():
        k -= 1
    if k >= 0 and text[k] == ".":
        return True
    return k >= 1 and text[k - 1 : k + 1] == "->"


def line_number_at(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def compact_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def has_direct_call(stmt: str) -> bool:
    s = blank_literals_keep_lines(stmt)
    return any(m.group(1) not in C_KEYWORDS and not is_preceded_by_member_op(s, m.start()) for m in RE_CALL.finditer(s))


def has_indirect_call(stmt: str) -> bool:
    s = blank_literals_keep_lines(stmt)
    if RE_INDIRECT_CALL.search(s):
        return True
    m = RE_DOT_CALL.search(s)
    return bool(m and m.group(1) not in C_KEYWORDS)


# ---------------------------------------------------------------------------
# Scanning & indexing
# ---------------------------------------------------------------------------

def collect_macros(clean: str, rel_path: str, index: ProjectIndex) -> None:
    lines = clean.splitlines()
    i, n = 0, len(lines)
    while i < n:
        m = RE_DEFINE.match(lines[i])
        if not m:
            i += 1
            continue
        mname, params, val = m.group(1), m.group(2), m.group(3).rstrip()
        ln_no = i + 1
        while val.endswith("\\") and i + 1 < n:
            val = val[:-1].rstrip()
            i += 1
            val += " " + lines[i].strip()
        disp = compact_ws(f"({params}) {val}" if params is not None else val)
        if len(disp) > 100:
            disp = disp[:97] + "..."
        index.macros[mname].append((rel_path, ln_no, disp))
        i += 1


def parse_func_header(header_chunk: str) -> Optional[Tuple[str, str, bool]]:
    cleaned = strip_pp_lines(header_chunk).strip()
    if not cleaned or not cleaned.endswith(")") or "=" in cleaned:
        return None

    # Linux kernel syscall definitions: SYSCALL_DEFINE3(read, ...) -> sys_read
    sm = RE_SYSCALL_DEFINE.search(cleaned)
    if sm:
        return f"sys_{sm.group(2)}", compact_ws(cleaned), False

    open_p = find_matching_paren_backward(cleaned, len(cleaned) - 1)
    if open_p <= 0:
        return None
    before_paren = cleaned[:open_p].rstrip()
    m = re.search(r"\b([A-Za-z_]\w*)$", before_paren)
    if not m or m.group(1) in C_KEYWORDS or not before_paren[: m.start()].strip():
        return None
    return m.group(1), compact_ws(cleaned), bool(re.search(r"\bstatic\b", before_paren[: m.start()]))


def extract_code_facts(code: str) -> Tuple[List[str], List[Tuple[str, str]], Set[str], Set[str], Set[str]]:
    """Extract facts from already-literal-blanked C body text (avoids double-blanking!)."""
    direct_calls: List[str] = []
    seen_direct: Set[str] = set()
    for m in RE_CALL.finditer(code):
        name = m.group(1)
        if name not in C_KEYWORDS and not is_preceded_by_member_op(code, m.start()) and name not in seen_direct:
            seen_direct.add(name)
            direct_calls.append(name)

    indirect_calls: List[Tuple[str, str]] = []
    seen_indirect: Set[Tuple[str, str]] = set()
    for m in RE_INDIRECT_CALL.finditer(code):
        key = (f"{compact_ws(m.group(1))}->{m.group(2)}", m.group(2))
        if key not in seen_indirect:
            seen_indirect.add(key)
            indirect_calls.append(key)
    for m in RE_DOT_CALL.finditer(code):
        if m.group(1) not in C_KEYWORDS:
            key = (f"{m.group(1)}.{m.group(2)}", m.group(2))
            if key not in seen_indirect:
                seen_indirect.add(key)
                indirect_calls.append(key)

    idents = {m.group(1) for m in RE_IDENT.finditer(code) if m.group(1) not in C_KEYWORDS}
    fields_written = {m.group(1) for m in RE_FIELD_WRITE.finditer(code)}
    fields_read = {m.group(1) for m in RE_FIELD_READ.finditer(code)} - fields_written
    return direct_calls, indirect_calls, idents, fields_read, fields_written


def scan_c_file(path: Path, rel_path: str, index: ProjectIndex, raw_bindings: List[FieldBinding]) -> None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    clean = strip_comments_keep_lines(raw)
    collect_macros(clean, rel_path, index)

    i, n, depth, last_boundary = 0, len(clean), 0, 0
    pp_stack: List[Tuple[int, int, bool]] = []
    at_line_start = True
    is_c_file = path.suffix == ".c"

    while i < n:
        ch = clean[i]
        if ch in ('"', "'"):
            i = skip_literal(clean, i)
            at_line_start = False
            continue
        if at_line_start and ch == "#":
            m = RE_PP_DIR.match(clean, i)
            if m:
                kw = m.group(1)
                if kw in ("if", "ifdef", "ifndef"):
                    pp_stack.append((depth, depth, False))
                elif kw in ("else", "elif") and pp_stack:
                    entry_d, max_d, _ = pp_stack[-1]
                    pp_stack[-1] = (entry_d, max(max_d, depth), True)
                    depth = entry_d
                elif kw == "endif" and pp_stack:
                    _, max_d, saw_else = pp_stack.pop()
                    if saw_else:
                        depth = max(depth, max_d)
            i = skip_pp_directive(clean, i)
            if depth == 0:
                last_boundary = i
            at_line_start = True
            continue
        if ch == "\n":
            at_line_start = True
            i += 1
            continue
        if ch not in " \t\r":
            at_line_start = False

        if depth == 0:
            if ch == ";":
                stmt = compact_ws(strip_pp_lines(clean[last_boundary:i]))
                gm = RE_GLOBAL_ADDR_ALIAS.search(stmt)
                if gm and gm.group(1) not in C_KEYWORDS and gm.group(2) not in C_KEYWORDS:
                    index.global_aliases[gm.group(1)].add(gm.group(2))
                am = RE_ALIAS.search(stmt)
                if am:
                    index.aliases[am.group(2)] = am.group(1)
                em = RE_EXPORT_SYMBOL.search(stmt)
                if em:
                    index.exported_symbols.add(em.group(1))
                im = RE_INITCALL.search(stmt)
                if im:
                    index.initcalls.append((im.group(1), im.group(2), rel_path, line_number_at(clean, last_boundary)))
                last_boundary = i + 1
                i += 1
                continue

            if ch == "{":
                header_chunk = clean[last_boundary:i]
                close_idx = find_matching_brace(clean, i)
                if close_idx == -1:
                    index.unbalanced_files.append(rel_path)
                    break
                code_body = blank_literals_keep_lines(clean[i + 1 : close_idx])
                parsed = parse_func_header(header_chunk)
                if parsed is not None:
                    fname, sig, is_static = parsed
                    if is_c_file or "inline" in sig:
                        direct, indirect, idents, fread, fwrite = extract_code_facts(code_body)
                        index.definitions[fname].append(
                            FuncDef(
                                name=fname, file=rel_path,
                                start_line=line_number_at(clean, i),
                                end_line=line_number_at(clean, close_idx),
                                signature=sig,
                                direct_calls=direct, indirect_calls=indirect,
                                referenced_idents=idents, fields_read=fread,
                                fields_written=fwrite, is_static=is_static,
                            )
                        )
                    for bm in RE_FIELD_ASSIGN.finditer(code_body):
                        raw_bindings.append(FieldBinding(bm.group(1), bm.group(2), rel_path, line_number_at(clean, i + 1 + bm.start()), fname, None))
                else:
                    hclean = strip_pp_lines(header_chunk)
                    sm = RE_STRUCT_INIT.search(hclean)
                    if sm:
                        owner_type, owner = sm.group(1), sm.group(2)
                    else:
                        im = RE_INIT_VAR.search(hclean)
                        owner_type, owner = None, (im.group(1) if im else None)
                    for bm in RE_FIELD_ASSIGN.finditer(code_body):
                        raw_bindings.append(FieldBinding(bm.group(1), bm.group(2), rel_path, line_number_at(clean, i + 1 + bm.start()), owner, owner_type))
                i = close_idx + 1
                last_boundary = i
                continue
        else:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            i += 1
            continue
        i += 1


def scan_asm_file(path: Path, rel_path: str, index: ProjectIndex) -> None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for m in RE_ASM_GLOBAL.finditer(raw):
        sym = m.group(1)
        if not sym.startswith(".L"):
            index.asm_symbols[sym].append((rel_path, line_number_at(raw, m.start())))


