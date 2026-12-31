#!/usr/bin/env python3
"""Blackbox CLI entry point (thin wrapper around modular bb/ package)."""
from __future__ import annotations
import argparse, curses, json, sys, time
from pathlib import Path
from typing import Any, Dict, Optional
from bb.models import *
from bb.scanner import *
from bb.resolver import *
from bb.cache import *
from bb.views import *
from bb.tui import *
from bb.analysis import build_xray_payload, format_xray_text, build_audit_payload, format_audit_text

def safe_print(text: str) -> bool:
    try:
        print(text)
        return True
    except BrokenPipeError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Blackbox v{BLACKBOX_VERSION} — Linux-ready C explorer (TUI + JSON).")
    parser.add_argument("repo_root", help="Path to the C codebase (e.g. ./linux, ./musl, ./tinycc)")
    parser.add_argument("header", nargs="?", help="Optional header file")
    parser.add_argument("function", nargs="?", help="Optional function to open immediately")
    parser.add_argument("--arch", help="Filter to a single architecture (e.g. arm64, aarch64, x86_64)")
    parser.add_argument("--scope", action="append", help="Limit indexing to subdirectory (repeatable, e.g. --scope mm --scope kernel/sched)")
    parser.add_argument("--sub", help="Subsystem name for arch view")
    parser.add_argument("--overlay", help="Path to .blackbox.json conceptual overlay file")
    parser.add_argument("--depth", type=int, default=5, help="Initial trace depth (default: 5)")
    parser.add_argument("--max-flow-lines", type=int, default=400, help="Max steps per flow")
    parser.add_argument("--include-tests", action="store_true", help="Include tests/, examples/, win32/, conftest.c")
    parser.add_argument("--no-cache", action="store_true", help="Ignore/bypass SQLite cache")
    parser.add_argument("--xray", action="store_true", help="Print reverse-engineering X-Ray report")
    parser.add_argument("--audit", action="store_true", help="Print whole-repo header resolution audit")
    parser.add_argument("--cli", action="store_true", help="Print plain-text output instead of TUI")
    parser.add_argument("--json", choices=["arch", "front", "card", "trace", "flow", "source", "map", "xray", "audit"], help="Emit pure JSON view")
    args = parser.parse_args()

    root = Path(args.repo_root).resolve()
    if not root.is_dir():
        print(f"Error: repo_root is not a directory: {root}", file=sys.stderr)
        return 1

    iface: Optional[HeaderInterface] = None
    if args.header:
        hp = Path(args.header)
        if not hp.is_file():
            hp = root / args.header
        if not hp.is_file():
            print(f"Error: header not found: {args.header}", file=sys.stderr)
            return 1
        try:
            rel_h = hp.resolve().relative_to(root).as_posix()
        except ValueError:
            rel_h = str(hp)
        iface = parse_header_interface(hp, rel_h)

    overlay: Optional[Dict[str, Any]] = None
    if args.overlay:
        ovp = Path(args.overlay)
        if not ovp.is_file():
            print(f"Error: overlay not found: {ovp}", file=sys.stderr)
            return 1
        overlay = json.loads(ovp.read_text(encoding="utf-8"))

    log_stream = sys.stderr if args.json else sys.stdout
    t0 = time.perf_counter()
    print("Loading Blackbox index...", file=log_stream, flush=True)
    index = index_project(root, arch=args.arch, use_cache=not args.no_cache, include_tests=args.include_tests, scopes=args.scope)
    dt = time.perf_counter() - t0
    st = index.last_stats
    if st:
        label = f"cache: {st['scanned']} scanned, {st['reused']} reused, {st['removed']} removed"
    else:
        label = "SQLite cache" if index.loaded_from_cache else "fresh index"
    print(f"Ready in {dt:.2f}s ({label}).", file=log_stream, flush=True)

    entry: Optional[FuncDef] = None
    if args.function:
        entry, _ = pick_public_def(index, args.function)
        if not entry:
            print(f"Error: function '{args.function}' not found under {root}", file=sys.stderr)
            return 1

    if args.xray and not args.json:
        for ln in format_xray_text(build_xray_payload(index)):
            if not safe_print(ln):
                return 0
        return 0

    if args.audit and not args.json:
        for ln in format_audit_text(build_audit_payload(index)):
            if not safe_print(ln):
                return 0
        return 0

    if args.json:
        if args.json == "front" and iface is None:
            print("Error: --json front requires a header argument", file=sys.stderr)
            return 1
        if args.json in ("card", "trace", "flow", "source") and entry is None:
            print(f"Error: --json {args.json} requires a function argument", file=sys.stderr)
            return 1
        if args.json == "xray":
            safe_print(json.dumps(build_xray_payload(index), indent=2))
        elif args.json == "audit":
            safe_print(json.dumps(build_audit_payload(index), indent=2))
        else:
            safe_print(json.dumps(build_json_payload(args.json, index, iface, entry, args.depth, args.max_flow_lines, args.sub, overlay=overlay), indent=2))
        return 0

    if args.cli or not sys.stdout.isatty():
        if entry:
            sections = [build_card_lines(index, entry, iface, overlay=overlay), build_trace_lines(index, entry, args.depth), build_flow_lines(entry, args.max_flow_lines, root=index.root)]
        elif overlay and not iface:
            sections = [build_map_lines(index, overlay)]
        elif iface:
            sections = [build_front_lines(index, iface)]
        else:
            sections = [build_arch_lines(index, args.sub)]
        for sec in sections:
            for vl in sec:
                if not safe_print(vl.text):
                    return 0
            if not safe_print(""):
                return 0
        return 0

    curses.wrapper(run_tui, index, iface, entry, args.depth, args.max_flow_lines, overlay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
