"""Incremental per-file SQLite index store."""
from __future__ import annotations
import hashlib, json, sqlite3, sys, tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from .models import FieldBinding, FuncDef, ProjectIndex
from .scanner import (
    CACHE_SCHEMA_VERSION, DEFAULT_SKIP_DIRS, DEFAULT_SKIP_FILES,
    detect_arches, should_skip_for_arch, scan_c_file, scan_asm_file,
)
from .resolver import build_reverse_indexes

# Incremental per-file SQLite cache (Linux-scale engine foundation)
# ---------------------------------------------------------------------------

def get_cache_file(root: Path, arch: Optional[str], include_tests: bool, scopes: Tuple[str, ...] = ()) -> Path:
    scope_key = ",".join(sorted(scopes))
    key = hashlib.sha1(f"{root}:{arch or 'all'}:tests={int(include_tests)}:scope={scope_key}:v{CACHE_SCHEMA_VERSION}".encode()).hexdigest()[:16]
    for base in (Path.home() / ".cache" / "blackbox", Path(tempfile.gettempdir()) / "blackbox"):
        try:
            base.mkdir(parents=True, exist_ok=True)
            return base / f"{key}.sqlite"
        except OSError:
            continue
    return Path(tempfile.gettempdir()) / f"blackbox_{key}.sqlite"


def _init_incremental_db(conn: sqlite3.Connection) -> None:
    cur = conn.cursor()
    ver_ok = False
    try:
        row = cur.execute("SELECT val FROM meta WHERE key='schema_version'").fetchone()
        ver_ok = bool(row and row[0] == str(CACHE_SCHEMA_VERSION))
    except sqlite3.Error:
        ver_ok = False
    if not ver_ok:
        for tbl in ("meta", "files", "funcs", "bindings", "macros", "aliases", "global_aliases", "exports", "initcalls", "asm_symbols"):
            cur.execute(f"DROP TABLE IF EXISTS {tbl}")
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, val TEXT);
        CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, mtime_ns INT, size INT, kind TEXT, unbalanced INT);
        CREATE TABLE IF NOT EXISTS funcs (
            name TEXT, file TEXT, start_line INT, end_line INT, signature TEXT,
            direct_calls TEXT, indirect_calls TEXT, idents TEXT, fread TEXT, fwrite TEXT, is_static INT
        );
        CREATE INDEX IF NOT EXISTS idx_funcs_name ON funcs(name);
        CREATE INDEX IF NOT EXISTS idx_funcs_file ON funcs(file);
        CREATE TABLE IF NOT EXISTS bindings (field_name TEXT, target_func TEXT, file TEXT, line INT, owner TEXT, owner_type TEXT);
        CREATE INDEX IF NOT EXISTS idx_bind_file ON bindings(file);
        CREATE TABLE IF NOT EXISTS macros (name TEXT, file TEXT, line INT, val TEXT);
        CREATE INDEX IF NOT EXISTS idx_macros_file ON macros(file);
        CREATE TABLE IF NOT EXISTS aliases (alias TEXT, target TEXT, file TEXT);
        CREATE INDEX IF NOT EXISTS idx_aliases_file ON aliases(file);
        CREATE TABLE IF NOT EXISTS global_aliases (name TEXT, target TEXT, file TEXT);
        CREATE INDEX IF NOT EXISTS idx_galiases_file ON global_aliases(file);
        CREATE TABLE IF NOT EXISTS exports (sym TEXT, file TEXT);
        CREATE INDEX IF NOT EXISTS idx_exports_file ON exports(file);
        CREATE TABLE IF NOT EXISTS initcalls (kind TEXT, func TEXT, file TEXT, line INT);
        CREATE INDEX IF NOT EXISTS idx_initcalls_file ON initcalls(file);
        CREATE TABLE IF NOT EXISTS asm_symbols (sym TEXT, file TEXT, line INT);
        CREATE INDEX IF NOT EXISTS idx_asm_file ON asm_symbols(file);
        """
    )
    cur.execute("INSERT OR REPLACE INTO meta VALUES ('schema_version', ?)", (str(CACHE_SCHEMA_VERSION),))


def _delete_file_rows(cur: sqlite3.Cursor, rel_paths: List[str]) -> None:
    if not rel_paths:
        return
    params = [(rp,) for rp in rel_paths]
    cur.executemany("DELETE FROM files WHERE path = ?", params)
    for tbl in ("funcs", "bindings", "macros", "aliases", "global_aliases", "exports", "initcalls", "asm_symbols"):
        cur.executemany(f"DELETE FROM {tbl} WHERE file = ?", params)


def _insert_scanned_file(cur: sqlite3.Cursor, rel: str, mtime_ns: int, size: int, kind: str, tmp_idx: ProjectIndex, tmp_raw: List[FieldBinding]) -> None:
    unbal = 1 if tmp_idx.unbalanced_files else 0
    cur.execute("INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)", (rel, mtime_ns, size, kind, unbal))
    cur.executemany(
        "INSERT INTO funcs VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (
            (d.name, d.file, d.start_line, d.end_line, d.signature,
             json.dumps(d.direct_calls), json.dumps(d.indirect_calls),
             json.dumps(sorted(d.referenced_idents)), json.dumps(sorted(d.fields_read)),
             json.dumps(sorted(d.fields_written)), int(d.is_static))
            for defs in tmp_idx.definitions.values() for d in defs
        ),
    )
    cur.executemany("INSERT INTO bindings VALUES (?,?,?,?,?,?)", ((b.field_name, b.target_func, b.file, b.line, b.owner, b.owner_type) for b in tmp_raw))
    cur.executemany("INSERT INTO macros VALUES (?,?,?,?)", ((nm, f, ln, val) for nm, ml in tmp_idx.macros.items() for f, ln, val in ml))
    cur.executemany("INSERT INTO aliases VALUES (?,?,?)", ((al, tg, rel) for al, tg in tmp_idx.aliases.items()))
    cur.executemany("INSERT INTO global_aliases VALUES (?,?,?)", ((k, t, rel) for k, ts in tmp_idx.global_aliases.items() for t in ts))
    cur.executemany("INSERT INTO exports VALUES (?,?)", ((sym, rel) for sym in tmp_idx.exported_symbols))
    cur.executemany("INSERT INTO initcalls VALUES (?,?,?,?)", tmp_idx.initcalls)
    cur.executemany("INSERT INTO asm_symbols VALUES (?,?,?)", ((sym, f, ln) for sym, sl in tmp_idx.asm_symbols.items() for f, ln in sl))


def _load_index_from_db(conn: sqlite3.Connection, root: Path, arch: Optional[str], scope_tuple: Tuple[str, ...]) -> Tuple[ProjectIndex, List[FieldBinding]]:
    cur = conn.cursor()
    c_cnt = asm_cnt = 0
    unbalanced: List[str] = []
    for path_s, kind, unbal in cur.execute("SELECT path, kind, unbalanced FROM files"):
        if kind == "c":
            c_cnt += 1
        else:
            asm_cnt += 1
        if unbal:
            unbalanced.append(path_s)

    index = ProjectIndex(root=root, arch=arch, scopes=scope_tuple, file_count=c_cnt, asm_file_count=asm_cnt, unbalanced_files=unbalanced)
    for r in cur.execute("SELECT name,file,start_line,end_line,signature,direct_calls,indirect_calls,idents,fread,fwrite,is_static FROM funcs"):
        fd = FuncDef(
            name=r[0], file=r[1], start_line=r[2], end_line=r[3], signature=r[4],
            direct_calls=json.loads(r[5]),
            indirect_calls=[tuple(x) for x in json.loads(r[6])],
            referenced_idents=set(json.loads(r[7])),
            fields_read=set(json.loads(r[8])),
            fields_written=set(json.loads(r[9])),
            is_static=bool(r[10]),
        )
        index.definitions[fd.name].append(fd)
    raw_bindings = [FieldBinding(r[0], r[1], r[2], r[3], r[4], r[5]) for r in cur.execute("SELECT field_name,target_func,file,line,owner,owner_type FROM bindings")]
    for r in cur.execute("SELECT name,file,line,val FROM macros"):
        index.macros[r[0]].append((r[1], r[2], r[3]))
    for al, tg in cur.execute("SELECT alias,target FROM aliases"):
        index.aliases[al] = tg
    for k, tg in cur.execute("SELECT name,target FROM global_aliases"):
        index.global_aliases[k].add(tg)
    for (sym,) in cur.execute("SELECT sym FROM exports"):
        index.exported_symbols.add(sym)
    index.initcalls = [tuple(r) for r in cur.execute("SELECT kind,func,file,line FROM initcalls")]
    for sym, f, ln in cur.execute("SELECT sym,file,line FROM asm_symbols"):
        index.asm_symbols[sym].append((f, ln))
    return index, raw_bindings


def collect_target_files(root: Path, arch: Optional[str], include_tests: bool, scopes: Tuple[str, ...]) -> Tuple[List[Path], List[Path]]:
    skip_dirs = {".git", "build", "obj", "out", "__pycache__"} if include_tests else DEFAULT_SKIP_DIRS
    skip_files = set() if include_tests else DEFAULT_SKIP_FILES
    known_arches = detect_arches(root) if arch else set()
    walk_roots = [root / s.strip("/") for s in scopes] if scopes else [root]
    seen_paths: Set[Path] = set()
    c_files: List[Path] = []
    asm_files: List[Path] = []
    for wr in walk_roots:
        if not wr.exists():
            continue
        candidates = [wr] if wr.is_file() else sorted(wr.rglob("*"))
        for p in candidates:
            if p in seen_paths:
                continue
            try:
                if not p.is_file() or p.name in skip_files:
                    continue
                rel_parts = p.relative_to(root).parts
            except (OSError, ValueError):
                continue
            seen_paths.add(p)
            if any(part in skip_dirs for part in rel_parts):
                continue
            if arch and should_skip_for_arch(rel_parts, arch, known_arches):
                continue
            if p.suffix in (".c", ".h"):
                c_files.append(p)
            elif p.suffix in (".s", ".S"):
                asm_files.append(p)
    return c_files, asm_files


def index_project(
    root: Path,
    arch: Optional[str] = None,
    use_cache: bool = True,
    include_tests: bool = False,
    scopes: Optional[List[str]] = None,
) -> ProjectIndex:
    scope_tuple = tuple(sorted({s.strip("/") for s in (scopes or []) if s.strip("/")}))
    c_files, asm_files = collect_target_files(root, arch, include_tests, scope_tuple)

    if not use_cache:
        index = ProjectIndex(root=root, arch=arch, scopes=scope_tuple, file_count=len(c_files), asm_file_count=len(asm_files))
        raw_bindings: List[FieldBinding] = []
        total_c = len(c_files)
        for idx_i, p in enumerate(c_files, start=1):
            if total_c >= 150 and (idx_i % 100 == 0 or idx_i == total_c):
                print(f"  scanning {idx_i}/{total_c} C/H files...", file=sys.stderr, flush=True)
            scan_c_file(p, p.relative_to(root).as_posix(), index, raw_bindings)
        for p in asm_files:
            scan_asm_file(p, p.relative_to(root).as_posix(), index)
        build_reverse_indexes(index, raw_bindings=raw_bindings)
        index.last_stats = {"scanned": len(c_files) + len(asm_files), "reused": 0, "removed": 0}
        return index

    cache_path = get_cache_file(root, arch, include_tests, scope_tuple)
    try:
        conn = sqlite3.connect(str(cache_path))
        _init_incremental_db(conn)
        cur = conn.cursor()
        db_files = {row[0]: (row[1], row[2]) for row in cur.execute("SELECT path, mtime_ns, size FROM files")}

        current: Dict[str, Tuple[int, int, str, Path]] = {}
        for kind, plist in (("c", c_files), ("asm", asm_files)):
            for p in plist:
                rel = p.relative_to(root).as_posix()
                try:
                    st = p.stat()
                    current[rel] = (st.st_mtime_ns, st.st_size, kind, p)
                except OSError:
                    continue

        removed = sorted(set(db_files.keys()) - set(current.keys()))
        changed = [rel for rel, (mt, sz, _, _) in current.items() if db_files.get(rel) != (mt, sz)]
        reused = len(current) - len(changed)

        if removed or changed:
            _delete_file_rows(cur, removed + changed)
            total_ch = len(changed)
            for idx_i, rel in enumerate(changed, start=1):
                if total_ch >= 150 and (idx_i % 100 == 0 or idx_i == total_ch):
                    print(f"  indexing {idx_i}/{total_ch} changed files...", file=sys.stderr, flush=True)
                mt, sz, kind, path_obj = current[rel]
                tmp_idx = ProjectIndex(root=root, arch=arch, scopes=scope_tuple)
                tmp_raw: List[FieldBinding] = []
                if kind == "c":
                    scan_c_file(path_obj, rel, tmp_idx, tmp_raw)
                else:
                    scan_asm_file(path_obj, rel, tmp_idx)
                _insert_scanned_file(cur, rel, mt, sz, kind, tmp_idx, tmp_raw)
            conn.commit()

        index, all_raw_bindings = _load_index_from_db(conn, root, arch, scope_tuple)
        conn.close()
        build_reverse_indexes(index, raw_bindings=all_raw_bindings)
        index.loaded_from_cache = (len(changed) == 0 and len(removed) == 0 and reused > 0)
        index.last_stats = {"scanned": len(changed), "reused": reused, "removed": len(removed)}
        return index
    except (sqlite3.Error, OSError, ValueError, json.JSONDecodeError):
        # Fallback cleanly to non-cached scan if SQLite cache is unavailable/corrupted
        return index_project(root, arch=arch, use_cache=False, include_tests=include_tests, scopes=list(scope_tuple) or None)
