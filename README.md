# Blackbox

A zero-dependency, progressive C codebase explorer for **humans** (tabbed `curses` TUI) and **AI coding agents** (`--json` CLI + stdio MCP server).

Blackbox treats software like hardware components: understand what a box *does* (purpose, inputs, outputs, state, dependencies, contracts) before opening its internals, and always keep **source-confirmed facts** strictly separate from **inferred architecture**.

## Features
- **7-level zoom TUI (`0:Arch` -> `1:Front` -> `2:Card` -> `3:Trace` -> `4:Flow` -> `5:Src` -> `6:Map`)** with horizontal scrolling (`powertop`/`strace` style).
- **Incremental per-file SQLite cache** (`~/.cache/blackbox/`) + **lazy source loading** (no function bodies stored in DB).
- **C linkage & kernel wiring**: `weak_alias`/`strong_alias`, `.h` `static inline` visibility, `.s`/`.S` `.global` symbols, `SYSCALL_DEFINE0..6`, `EXPORT_SYMBOL*`, `module_init`/`*_initcall`, and `--arch` / `--scope` filtering.
- **Typed struct-vtable resolution (`bb/types.py`)**: traces indirect calls like `file->f_op->read()` and `mapping->a_ops->direct_IO()` through `struct` definitions.
- **Conceptual overlays (`.blackbox.json`)**: plain-English purpose, inputs, outputs, invariants, and reproduction notes with live `[VERIFIED]` / `[DRIFT]` checks.
- **Built-in X-Ray & Header Audit** (`--xray`, `--audit`) for measuring box sizes, mutual tangles, and state mutations.
- **AI-agent interface**: pure `--json` output and a zero-dependency stdio MCP server (`python3 -m bb.mcp`).

## Verified Benchmarks
- **musl (`aarch64`)**: `1,510` funcs + `40` macros + `4` asm / `1,560` declarations (**99.6%** across all 116 headers; **100%** of implemented symbols; `stdio.h` `89/89`, `setjmp.h` `6/6`).
- **TinyCC (`arm64`)**: `23/23` on `libtcc.h`, `1,066` functions, `0` unbalanced files.
- **Linux `2.6.11` (scoped)**: `schedule()` card (`0.25s` cached) and `vfs_read()` traced across two nested vtables (`struct file_operations` -> `struct address_space_operations` -> `ext2_direct_IO`) in `0.06s` cached.

## Architecture (`bb/`)
```text
bb/
  models.py    # Data structures (FuncDef, FieldBinding, ProjectIndex, ViewLine)
  scanner.py   # C/ASM scanning, literal blanking, pp-aware brace matching
  resolver.py  # C-linkage rules, alias chains, arch filtering, reverse indexes
  cache.py     # Incremental per-file SQLite index store
  types.py     # Lightweight C struct-field & vtable type resolution
  views.py     # Level 0..6 TUI/CLI view builders, overlays, JSON agent API
  analysis.py  # Whole-repo X-Ray & header resolution Audit
  tui.py       # Tabbed curses TUI with horizontal scrolling
  mcp.py       # Zero-dependency stdio JSON-RPC 2.0 MCP server
```

## Quick Start
Requires Python 3 standard library only (`curses`, `sqlite3`, `json`).

```bash
python3 blackbox.py /path/to/musl include/stdio.h --arch aarch64
python3 blackbox.py /path/to/linux-2.6.11 --scope kernel --scope mm --scope fs/ext2 --arch i386 --overlay overlays/linux_sched.blackbox.json
python3 blackbox.py /path/to/linux-2.6.11 --scope fs/read_write.c --scope fs/ext2 --scope mm/filemap.c --scope include/linux/fs.h --arch i386 include/linux/fs.h vfs_read --depth 5 --cli
python3 blackbox.py /path/to/musl include/stdio.h printf --arch aarch64 --json card
python3 blackbox.py /path/to/musl --arch aarch64 --audit
python3 blackbox.py /path/to/musl --arch aarch64 --xray
python3 -m bb.mcp
python3 -m unittest test_blackbox.py -v
```
