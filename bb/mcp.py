"""Zero-dependency stdio MCP server exposing Blackbox to AI coding agents (JSON-RPC 2.0)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .cache import index_project
from .models import ProjectIndex
from .scanner import BLACKBOX_VERSION
from .analysis import build_xray_payload, build_audit_payload
from .views import build_json_payload, parse_header_interface, resolve_overlay_member

_INDEX_CACHE: Dict[Tuple[str, Optional[str], Tuple[str, ...]], ProjectIndex] = {}

_BASE_PROPS: Dict[str, Any] = {
    "repo_root": {"type": "string", "description": "Path to the C codebase root."},
    "arch": {"type": "string", "description": "Optional architecture filter (e.g. arm64, aarch64, i386, x86_64)."},
    "scopes": {"type": "array", "items": {"type": "string"}, "description": "Optional subdirectories/files to scope indexing."},
}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "blackbox_arch",
        "description": "Whole-repo subsystem map, dependencies, top hubs, initcalls, and vtable slots. Pass `sub` to drill into one subsystem.",
        "inputSchema": {"type": "object", "properties": {**_BASE_PROPS, "sub": {"type": "string"}}, "required": ["repo_root"]},
    },
    {
        "name": "blackbox_front",
        "description": "Inspect a C header as a black-box front panel (includes, globals, declared functions with provenance).",
        "inputSchema": {"type": "object", "properties": {**_BASE_PROPS, "header": {"type": "string"}}, "required": ["repo_root", "header"]},
    },
    {
        "name": "blackbox_card",
        "description": "Compact component interface card: source-confirmed facts, state reads/writes, callers, vtable wiring, and optional overlay meaning.",
        "inputSchema": {
            "type": "object",
            "properties": {**_BASE_PROPS, "function": {"type": "string"}, "header": {"type": "string"}, "overlay": {"type": "string"}, "file": {"type": "string"}},
            "required": ["repo_root", "function"],
        },
    },
    {
        "name": "blackbox_trace",
        "description": "Cross-file call and struct-vtable trace tree with explicit source-confirmed vs inferred provenance.",
        "inputSchema": {
            "type": "object",
            "properties": {**_BASE_PROPS, "function": {"type": "string"}, "depth": {"type": "integer", "default": 4}, "file": {"type": "string"}},
            "required": ["repo_root", "function"],
        },
    },
    {
        "name": "blackbox_flow",
        "description": "Structured control-flow steps for a single function (lazy-loaded from source).",
        "inputSchema": {
            "type": "object",
            "properties": {**_BASE_PROPS, "function": {"type": "string"}, "max_lines": {"type": "integer", "default": 200}, "file": {"type": "string"}},
            "required": ["repo_root", "function"],
        },
    },
    {
        "name": "blackbox_source",
        "description": "Return exact C source lines for a single function with line numbers and context.",
        "inputSchema": {
            "type": "object",
            "properties": {**_BASE_PROPS, "function": {"type": "string"}, "file": {"type": "string"}},
            "required": ["repo_root", "function"],
        },
    },
    {
        "name": "blackbox_map",
        "description": "Return a .blackbox.json conceptual overlay map verified live against source (includes drift list).",
        "inputSchema": {
            "type": "object",
            "properties": {**_BASE_PROPS, "overlay": {"type": "string"}},
            "required": ["repo_root", "overlay"],
        },
    },
]


def _get_index(args: Dict[str, Any]) -> ProjectIndex:
    root = Path(args["repo_root"]).resolve()
    if not root.is_dir():
        raise ValueError(f"repo_root is not a directory: {root}")
    arch = args.get("arch") or None
    scopes = tuple(sorted({s.strip("/") for s in (args.get("scopes") or []) if s.strip("/")}))
    key = (str(root), arch, scopes)
    if key not in _INDEX_CACHE:
        _INDEX_CACHE[key] = index_project(root, arch=arch, use_cache=True, scopes=list(scopes) or None)
    return _INDEX_CACHE[key]


def call_tool(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    view_map = {
        "blackbox_arch": "arch",
        "blackbox_front": "front",
        "blackbox_card": "card",
        "blackbox_trace": "trace",
        "blackbox_flow": "flow",
        "blackbox_source": "source",
        "blackbox_map": "map",
        "blackbox_xray": "xray",
    }
    if tool_name == "blackbox_xray":
        return build_xray_payload(_get_index(args))
    if tool_name not in view_map:
        raise ValueError(f"Unknown tool: {tool_name}")

    view = view_map[tool_name]
    index = _get_index(args)

    iface = None
    if args.get("header"):
        hp = Path(args["header"])
        if not hp.is_file():
            hp = index.root / args["header"]
        if not hp.is_file():
            raise ValueError(f"Header not found: {args['header']}")
        try:
            rel_h = hp.resolve().relative_to(index.root).as_posix()
        except ValueError:
            rel_h = str(hp)
        iface = parse_header_interface(hp, rel_h)

    overlay = None
    if args.get("overlay"):
        ovp = Path(args["overlay"])
        if not ovp.is_file():
            raise ValueError(f"Overlay not found: {ovp}")
        overlay = json.loads(ovp.read_text(encoding="utf-8"))

    entry = None
    if view in ("card", "trace", "flow", "source"):
        fname = args.get("function", "")
        fhint = args.get("file") or (overlay.get("components", {}).get(fname, {}).get("file") if overlay else None)
        entry = resolve_overlay_member(index, fname, fhint)
        if not entry:
            raise ValueError(f"Function not found: {fname}")

    return build_json_payload(
        view=view,
        index=index,
        iface=iface,
        entry=entry,
        depth=int(args.get("depth", 4)),
        max_flow_lines=int(args.get("max_lines", 200)),
        sub=args.get("sub") or None,
        overlay=overlay,
    )


def handle_rpc(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "blackbox", "version": BLACKBOX_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            payload = call_tool(params.get("name", ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"blackbox-mcp: invalid JSON: {exc}\n")
            continue
        resp = handle_rpc(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
