"""Tabbed curses TUI with horizontal scrolling and history navigation."""
from __future__ import annotations
import curses
from typing import Any, Dict, List, Optional, Tuple
from .models import FuncDef, HeaderInterface, ProjectIndex, ViewLine
from .views import (
    resolve_overlay_member, build_arch_lines, build_front_lines,
    build_card_lines, build_trace_lines, build_flow_lines,
    build_source_lines, build_map_lines,
)

# Tabbed Curses TUI
# ---------------------------------------------------------------------------

TAB_LABELS = ["0:Arch", "1:Front", "2:Card", "3:Trace", "4:Flow", "5:Src", "6:Map"]


def init_colors() -> Dict[str, int]:
    styles = {k: curses.A_NORMAL for k in ("normal", "header", "confirmed", "inferred", "macro", "alias", "dim", "warn", "tab_active", "tab_idle", "cursor", "status")}
    styles.update({"header": curses.A_BOLD, "tab_active": curses.A_REVERSE | curses.A_BOLD, "cursor": curses.A_REVERSE, "status": curses.A_REVERSE, "dim": curses.A_DIM})
    try:
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
            curses.init_pair(4, curses.COLOR_MAGENTA, -1)
            curses.init_pair(5, curses.COLOR_WHITE, curses.COLOR_BLUE)
            curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_CYAN)
            styles.update({
                "header": curses.color_pair(1) | curses.A_BOLD,
                "confirmed": curses.color_pair(2),
                "inferred": curses.color_pair(3) | curses.A_BOLD,
                "warn": curses.color_pair(3),
                "macro": curses.color_pair(4),
                "alias": curses.color_pair(1),
                "tab_active": curses.color_pair(5) | curses.A_BOLD,
                "status": curses.color_pair(6),
            })
    except curses.error:
        pass
    return styles


def safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    h, w = win.getmaxyx()
    if 0 <= y < h and x < w:
        avail = w - x - (1 if y == h - 1 else 0)
        if avail > 0:
            try:
                win.addstr(y, x, text[:avail], attr)
            except curses.error:
                pass


def prompt_search(stdscr: Any, styles: Dict[str, int]) -> str:
    h, w = stdscr.getmaxyx()
    safe_addstr(stdscr, h - 1, 0, " " * max(0, w - 1), styles["status"])
    safe_addstr(stdscr, h - 1, 0, "/", styles["status"])
    stdscr.refresh()
    curses.echo()
    curses.curs_set(1)
    try:
        return stdscr.getstr(h - 1, 1, max(1, w - 3)).decode("utf-8", errors="ignore").strip()
    except curses.error:
        return ""
    finally:
        curses.noecho()
        curses.curs_set(0)


def run_tui(stdscr: Any, index: ProjectIndex, iface: Optional[HeaderInterface], initial_func: Optional[FuncDef], initial_depth: int, max_flow_lines: int, overlay: Optional[Dict[str, Any]] = None) -> None:
    curses.curs_set(0)
    stdscr.keypad(True)
    styles = init_colors()

    active_tab = 3 if initial_func else (6 if overlay else (1 if iface else 0))
    active_sub: Optional[str] = None
    active_func = initial_func
    depth = initial_depth
    cursor = scroll_y = scroll_x = 0
    history: List[Tuple[int, Optional[str], Optional[FuncDef], int, int, int]] = []
    cache: Dict[Tuple[Any, ...], List[ViewLine]] = {}
    search_term = ""
    notice = "loaded from SQLite cache" if index.loaded_from_cache else "indexed fresh (cached)"

    def get_lines(tab: int) -> List[ViewLine]:
        fkey = (active_func.file, active_func.name) if active_func else (None, None)
        ckey = (tab, active_sub if tab == 0 else None, fkey[0], fkey[1], depth)
        if ckey not in cache:
            if tab == 0:
                cache[ckey] = build_arch_lines(index, active_sub)
            elif tab == 1:
                cache[ckey] = build_front_lines(index, iface)
            elif active_func is None:
                cache[ckey] = [ViewLine("No active component selected yet. Pick one from [0:Arch] or [1:Front] and press Enter.", "warn")]
            elif tab == 2:
                cache[ckey] = build_card_lines(index, active_func, iface, overlay=overlay)
            elif tab == 3:
                cache[ckey] = build_trace_lines(index, active_func, depth)
            elif tab == 4:
                cache[ckey] = build_flow_lines(active_func, max_lines=max_flow_lines, root=index.root)
            elif tab == 5:
                cache[ckey] = build_source_lines(index, active_func)
            else:
                cache[ckey] = build_map_lines(index, overlay)
        return cache[ckey]

    def switch_tab(new_tab: int) -> None:
        nonlocal active_tab, cursor, scroll_y, scroll_x
        active_tab = new_tab % len(TAB_LABELS)
        cursor = scroll_y = scroll_x = 0

    def find_next(lines: List[ViewLine], start_idx: int) -> Optional[int]:
        if not search_term or not lines:
            return None
        needle = search_term.lower()
        for off in range(1, len(lines) + 1):
            idx = (start_idx + off) % len(lines)
            if needle in lines[idx].text.lower():
                return idx
        return None

    while True:
        h, w = stdscr.getmaxyx()
        body_h = max(1, h - 3)
        lines = get_lines(active_tab) or [ViewLine("(empty)", "dim")]
        cursor = max(0, min(cursor, len(lines) - 1))
        if cursor < scroll_y:
            scroll_y = cursor
        elif cursor >= scroll_y + body_h:
            scroll_y = cursor - body_h + 1
        scroll_y = max(0, min(scroll_y, max(0, len(lines) - body_h)))
        scroll_x = max(0, scroll_x)

        stdscr.erase()
        tx = 0
        for i, lbl in enumerate(TAB_LABELS):
            text = f" {lbl} "
            safe_addstr(stdscr, 0, tx, text, styles["tab_active"] if i == active_tab else styles["tab_idle"])
            tx += len(text)

        if active_tab == 0 and active_sub:
            ctx = f" Subsystem: {active_sub}/  |  arch={index.arch or 'all'}"
        elif active_func:
            ctx = f" Active: {active_func.name}() [{active_func.file}:{active_func.start_line}]  |  arch={index.arch or 'all'}"
        elif iface:
            ctx = f" Header: {iface.path}  |  arch={index.arch or 'all'}"
        else:
            ctx = f" Repo: {index.root.name}  |  arch={index.arch or 'all'}"
        if active_tab == 3:
            ctx += f"  |  depth={depth} (+/-)"
        safe_addstr(stdscr, 1, 0, ctx.ljust(max(0, w - 1)), styles["header"])

        more_right = False
        for row in range(body_h):
            idx = scroll_y + row
            if idx >= len(lines):
                break
            vl = lines[idx]
            sl = vl.text[scroll_x : scroll_x + w]
            more_right = more_right or len(vl.text) > scroll_x + w
            attr = styles["cursor"] if idx == cursor else styles.get(vl.style, styles["normal"])
            safe_addstr(stdscr, 2 + row, 0, sl.ljust(w) if idx == cursor else sl, attr)

        horiz = f"{'<' if scroll_x > 0 else ' '}{'>' if more_right else ' '} c:{scroll_x}"
        bar = f" {notice} | {cursor + 1}/{len(lines)} {horiz}" if notice else f" {cursor + 1}/{len(lines)} {horiz} | ←→/hl scroll  ^ home  Enter open  b back  / find  q quit"
        safe_addstr(stdscr, h - 1, 0, bar.ljust(max(0, w - 1)), styles["status"])
        stdscr.refresh()
        notice = ""

        key = stdscr.getch()
        if key in (ord("q"), ord("Q")):
            break
        elif key == curses.KEY_RESIZE:
            continue
        elif key in (curses.KEY_DOWN, ord("j")):
            cursor = min(len(lines) - 1, cursor + 1)
        elif key in (curses.KEY_UP, ord("k")):
            cursor = max(0, cursor - 1)
        elif key in (curses.KEY_NPAGE, ord(" ")):
            cursor = min(len(lines) - 1, cursor + body_h)
        elif key == curses.KEY_PPAGE:
            cursor = max(0, cursor - body_h)
        elif key == ord("g"):
            cursor = 0
        elif key == ord("G"):
            cursor = len(lines) - 1
        elif key in (curses.KEY_RIGHT, ord("l")):
            scroll_x += 4
        elif key in (curses.KEY_LEFT, ord("h")):
            scroll_x = max(0, scroll_x - 4)
        elif key == ord("L"):
            scroll_x += 16
        elif key == ord("H"):
            scroll_x = max(0, scroll_x - 16)
        elif key in (ord("^"), curses.KEY_HOME):
            scroll_x = 0
        elif key == 9:
            switch_tab(active_tab + 1)
        elif key == curses.KEY_BTAB:
            switch_tab(active_tab - 1)
        elif ord("0") <= key <= ord("6"):
            switch_tab(key - ord("0"))
        elif key in (ord("+"), ord("=")) and active_tab == 3:
            depth = min(12, depth + 1)
            notice = f"depth -> {depth}"
        elif key == ord("-") and active_tab == 3:
            depth = max(1, depth - 1)
            notice = f"depth -> {depth}"
        elif key in (curses.KEY_ENTER, 10, 13):
            vl = lines[cursor]
            if vl.jump_sub:
                history.append((active_tab, active_sub, active_func, cursor, scroll_y, scroll_x))
                active_sub = vl.jump_sub
                cursor = scroll_y = scroll_x = 0
                notice = f"subsystem {active_sub}/"
            elif vl.jump_func:
                tdef = resolve_overlay_member(index, vl.jump_func, vl.jump_file)
                if tdef:
                    history.append((active_tab, active_sub, active_func, cursor, scroll_y, scroll_x))
                    active_func = tdef
                    if active_tab == 6:
                        active_tab = 2
                    elif active_tab in (0, 1):
                        active_tab = 3
                    cursor = scroll_y = scroll_x = 0
                    notice = f"opened {tdef.name}()"
                else:
                    notice = f"no definition for {vl.jump_func}"
            else:
                notice = "line is not jumpable"
        elif key in (ord("b"), curses.KEY_BACKSPACE, 127, 8):
            if history:
                active_tab, active_sub, active_func, cursor, scroll_y, scroll_x = history.pop()
                notice = "back"
            else:
                notice = "history empty"
        elif key == ord("/"):
            q = prompt_search(stdscr, styles)
            if q:
                search_term = q
                hit = find_next(lines, cursor)
                if hit is not None:
                    cursor = hit
                    scroll_y = max(0, hit - body_h // 3)
                    notice = f"found '{search_term}'"
                else:
                    notice = f"not found: '{search_term}'"
        elif key == ord("n") and search_term:
            hit = find_next(lines, cursor)
            if hit is not None:
                cursor = hit
                scroll_y = max(0, hit - body_h // 3)


