#!/usr/bin/env python3
"""
Blackbox regression test suite — protects every real-world fix earned on musl & TinyCC
before we refactor the engine for Linux kernel scale.

Run:
    python3 -m unittest test_blackbox.py -v
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import blackbox as bb


class BlackboxRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_01_extern_c_header(self) -> None:
        hp = self.write(
            "include/demo.h",
            """
            #ifdef __cplusplus
            extern "C" {
            #endif
            extern int *const gptr;
            int hello(const char *s);
            #ifdef __cplusplus
            }
            #endif
            """,
        )
        iface = bb.parse_header_interface(hp, "include/demo.h")
        names = [n for n, _ in iface.functions_declared]
        self.assertIn("hello", names)
        self.assertTrue(any("gptr" in g for g in iface.globals_declared))

    def test_02_pp_unbalanced_braces_multiline(self) -> None:
        # Modeled on tinycc/tccgen.c write_ldouble()
        self.write(
            "weird.c",
            """
            static void write_ldouble(void *s)
            {
            #ifdef CROSS_TEST
                if (1) {
                    int a = 1;
            #else
                if (2) {
            #endif
                    int b = 2;
                } else {
                    int c = 3;
                }
            }

            int after_weird(void) { return 42; }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertEqual(idx.unbalanced_files, [])
        self.assertIn("write_ldouble", idx.definitions)
        self.assertIn("after_weird", idx.definitions)

    def test_03_string_literal_no_fake_calls(self) -> None:
        self.write(
            "errs.c",
            """
            void skip(void) {
                my_print("expected(%s) leak(1) chunk(x)");
            }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertEqual(idx.definitions["skip"][0].direct_calls, ["my_print"])

    def test_04_cross_file_static_isolation(self) -> None:
        self.write("a.c", "static int secret(void) { return 1; }\n")
        self.write("b.c", "int caller(void) { return secret(); }\n")
        idx = bb.index_project(self.root, use_cache=False)
        caller = idx.definitions["caller"][0]
        rk, _, _ = bb.resolve_callee(idx, caller, "secret")
        self.assertEqual(rk, "external")

    def test_05_same_file_macro_beats_cross_file_static(self) -> None:
        self.write("math.c", "static int S(int x) { return x * 2; }\n")
        self.write(
            "fmt.c",
            """
            #define S(x) ((x) - 1)
            int f(int x) { return S(x); }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        fdef = idx.definitions["f"][0]
        rk, target, _ = bb.resolve_callee(idx, fdef, "S")
        self.assertEqual(rk, "macro")
        self.assertEqual(target[0], "fmt.c")

    def test_06_global_alias_ignores_local_vars(self) -> None:
        self.write(
            "stream.c",
            """
            struct file { int fd; };
            static struct file __stdout_FILE = { .fd = 1 };
            struct file *const stdout = &__stdout_FILE;
            void local_test(void) {
                int x = 0;
                int *ret;
                ret = &x;
            }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertEqual(idx.global_aliases.get("stdout"), {"__stdout_FILE"})
        self.assertNotIn("ret", idx.global_aliases)

    def test_07_weak_alias_chain(self) -> None:
        self.write(
            "fd.c",
            """
            int __fdopen(int fd) { return fd; }
            weak_alias(__fdopen, fdopen);
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        fdef, note = bb.pick_public_def(idx, "fdopen")
        self.assertIsNotNone(fdef)
        self.assertEqual(fdef.name, "__fdopen")
        self.assertEqual(note, "fdopen -> __fdopen")

    def test_08_pointer_slot_filter_drops_data_fields(self) -> None:
        self.write(
            "ops.c",
            """
            int real_write(void) { return 1; }
            int time(void) { return 2; }
            struct ops { int (*write)(void); int tv_sec; };
            struct ops my_ops = { .write = real_write, .tv_sec = time };
            int run(struct ops *p) { return p->write(); }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertIn("write", idx.field_bindings)
        self.assertNotIn("tv_sec", idx.field_bindings)

    def test_09_asm_global_symbols(self) -> None:
        self.write(
            "src/setjmp/aarch64/setjmp.s",
            """
            .global _setjmp
            .globl _longjmp
            .global .Linternal
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertIn("_setjmp", idx.asm_symbols)
        self.assertIn("_longjmp", idx.asm_symbols)
        self.assertNotIn(".Linternal", idx.asm_symbols)

    def test_10_overlay_file_hint_and_drift(self) -> None:
        self.write("crypt.c", "static void pad(void) {}\n")
        self.write("vfprintf.c", "static void pad(void) {}\n")
        idx = bb.index_project(self.root, use_cache=False)
        fd = bb.resolve_overlay_member(idx, "pad", "vfprintf.c")
        self.assertIsNotNone(fd)
        self.assertEqual(fd.file, "vfprintf.c")
        self.assertIsNone(bb.resolve_overlay_member(idx, "does_not_exist", None))

    def test_11_sqlite_cache_roundtrip(self) -> None:
        self.write("hello.c", "int hi(void) { return 7; }\n")
        fresh = bb.index_project(self.root, use_cache=True)
        self.assertFalse(fresh.loaded_from_cache)
        cached = bb.index_project(self.root, use_cache=True)
        self.assertTrue(cached.loaded_from_cache)
        self.assertIn("hi", cached.definitions)
        # Clean up temporary cache file
        cache_file = bb.get_cache_file(self.root.resolve(), None, False)
        if cache_file.exists():
            cache_file.unlink()

    def test_12_flat_backend_arch_filter(self) -> None:
        self.write("x86_64-gen.c", "int emit(void) { return 1; }\n")
        self.write("arm64-gen.c", "int emit(void) { return 2; }\n")
        idx = bb.index_project(self.root, arch="arm64", use_cache=False)
        fdef, _ = bb.pick_public_def(idx, "emit")
        self.assertIsNotNone(fdef)
        self.assertEqual(fdef.file, "arm64-gen.c")


    def test_13_linux_syscall_export_initcall_vtable(self) -> None:
        self.write(
            "fs/demo/file.c",
            """
            static int demo_open(void *i, void *f) { return 0; }
            static const struct file_operations demo_fops = {
                .open = demo_open,
            };
            SYSCALL_DEFINE3(read, unsigned int, fd, char *, buf, unsigned long, count)
            {
                return demo_open(0, buf);
            }
            static int demo_init(void) { return 0; }
            module_init(demo_init);
            EXPORT_SYMBOL_GPL(sys_read);
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertIn("sys_read", idx.definitions)
        self.assertIn("sys_read", idx.exported_symbols)
        self.assertTrue(any(k == "module_init" and fn == "demo_init" for k, fn, _, _ in idx.initcalls))
        self.assertIn("open", idx.field_bindings)
        self.assertEqual(idx.field_bindings["open"][0].owner_type, "file_operations")

    def test_14_scope_and_lazy_flow(self) -> None:
        self.write("mm/alloc.c", "int my_alloc(int n) { if (n > 0) return n; return 0; }\n")
        self.write("drivers/other.c", "int ignored_drv(void) { return 99; }\n")
        idx = bb.index_project(self.root, use_cache=False, scopes=["mm"])
        self.assertIn("my_alloc", idx.definitions)
        self.assertNotIn("ignored_drv", idx.definitions)
        fd = idx.definitions["my_alloc"][0]
        self.assertEqual(fd.body, "")
        steps = bb.extract_flow_steps(fd, root=self.root)
        self.assertTrue(any(st["kind"] == "branch" for st in steps))


    def test_15_integrated_overlay_map_card_json(self) -> None:
        self.write("crypt.c", "static void pad(void) {}\n")
        self.write("fmt.c", "static void pad(void) {}\n")
        idx = bb.index_project(self.root, use_cache=False)
        ov = {
            "title": "Demo",
            "boxes": [{"name": "Fmt", "members": ["pad", "missing_sym"]}],
            "components": {"pad": {"provenance": "human-verified", "file": "fmt.c", "purpose": "Pads output."}},
        }
        mlines = bb.build_map_lines(idx, ov)
        pad_line = next(vl for vl in mlines if "pad" in vl.text)
        self.assertEqual(pad_line.jump_file, "fmt.c")
        self.assertTrue(any("[DRIFT" in vl.text for vl in mlines))
        pad_fd = bb.resolve_overlay_member(idx, "pad", "fmt.c")
        clines = bb.build_card_lines(idx, pad_fd, None, overlay=ov)
        self.assertTrue(any("MEANING  [OVERLAY: HUMAN-VERIFIED]" in vl.text for vl in clines))
        payload = bb.build_json_payload("card", idx, None, pad_fd, 3, 50, None, overlay=ov)
        self.assertEqual(payload["component"]["overlay"]["purpose"], "Pads output.")
        mpayload = bb.build_json_payload("map", idx, None, None, 3, 50, None, overlay=ov)
        self.assertEqual(mpayload["drift"], ["missing_sym"])


    def test_16_incremental_reindex(self) -> None:
        import os
        fa = self.write("a.c", "int alpha(void) { return 1; }\n")
        fb = self.write("b.c", "int beta(void) { return 2; }\n")
        cache_file = bb.get_cache_file(self.root.resolve(), None, False, ())
        if cache_file.exists():
            cache_file.unlink()
        try:
            i1 = bb.index_project(self.root, use_cache=True)
            self.assertEqual(i1.last_stats, {"scanned": 2, "reused": 0, "removed": 0})
            self.assertIn("alpha", i1.definitions)
            self.assertIn("beta", i1.definitions)

            i2 = bb.index_project(self.root, use_cache=True)
            self.assertTrue(i2.loaded_from_cache)
            self.assertEqual(i2.last_stats, {"scanned": 0, "reused": 2, "removed": 0})

            # Modify only a.c (force distinct mtime_ns + size)
            fa.write_text("int alpha_v2(void) { return 10; }\n", encoding="utf-8")
            st = fa.stat()
            os.utime(fa, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            i3 = bb.index_project(self.root, use_cache=True)
            self.assertEqual(i3.last_stats, {"scanned": 1, "reused": 1, "removed": 0})
            self.assertIn("alpha_v2", i3.definitions)
            self.assertNotIn("alpha", i3.definitions)
            self.assertIn("beta", i3.definitions)

            # Delete b.c
            fb.unlink()
            i4 = bb.index_project(self.root, use_cache=True)
            self.assertEqual(i4.last_stats, {"scanned": 0, "reused": 1, "removed": 1})
            self.assertNotIn("beta", i4.definitions)
            self.assertIn("alpha_v2", i4.definitions)
        finally:
            if cache_file.exists():
                cache_file.unlink()


    def test_17_struct_vtable_type_resolution(self) -> None:
        self.write(
            "include/linux/fs.h",
            """
            struct file_operations {
                int (*open)(void);
            };
            struct file {
                const struct file_operations *f_op;
            };
            struct tty_operations {
                int (*open)(void);
            };
            """,
        )
        self.write(
            "fs/ext2/file.c",
            """
            static int ext2_open(void) { return 0; }
            static int tty_open(void) { return 0; }
            static const struct file_operations ext2_fops = { .open = ext2_open };
            static const struct tty_operations bad_tty_ops = { .open = tty_open };
            int vfs_open(struct file *file) {
                return file->f_op->open();
            }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        entry, _ = bb.pick_public_def(idx, "vfs_open")
        tlines = bb.build_trace_lines(idx, entry, 3)
        joined = "\n".join(vl.text for vl in tlines)
        self.assertIn("struct file_operations.open", joined)
        self.assertIn("ext2_open", joined)
        self.assertNotIn("tty_open", joined)


    def test_18_field_read_no_backtrack(self) -> None:
        self.write(
            "rw.c",
            """
            int f(struct file *file) {
                if (file->f_op->read)
                    return file->f_op->read();
                return file->f_op->aio_read();
            }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        fr = idx.definitions["f"][0].fields_read
        self.assertNotIn("rea", fr)
        self.assertNotIn("aio_rea", fr)
        self.assertIn("f_op", fr)


    def test_19_mcp_server_protocol(self) -> None:
        from bb import mcp
        self.write("demo.c", "int add(int a, int b) { return a + b; }\n")
        init = mcp.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "blackbox")
        tlist = mcp.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tlist["result"]["tools"]]
        self.assertIn("blackbox_card", names)
        self.assertIn("blackbox_trace", names)
        call = mcp.handle_rpc({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "blackbox_card", "arguments": {"repo_root": str(self.root), "function": "add"}},
        })
        self.assertFalse(call["result"]["isError"])
        import json as _json
        data = _json.loads(call["result"]["content"][0]["text"])
        self.assertEqual(data["component"]["name"], "add")


    def test_20_header_static_inline_visible(self) -> None:
        self.write("include/helpers.h", "static inline int add_one(int x) { return x + 1; }\n")
        self.write("main.c", "int run(int x) { return add_one(x); }\n")
        idx = bb.index_project(self.root, use_cache=False)
        caller = idx.definitions["run"][0]
        rk, target, _ = bb.resolve_callee(idx, caller, "add_one")
        self.assertEqual(rk, "func")
        self.assertEqual(target.file, "include/helpers.h")


    def test_21_xray_and_audit(self) -> None:
        from bb.analysis import build_xray_payload, build_audit_payload
        from bb import mcp
        self.write("include/m.h", "int ok_fn(void);\n")
        self.write("a/a.c", "int b_fn(void);\nint ok_fn(void) { return b_fn(); }\n")
        self.write("b/b.c", "int b_fn(void) { return ok_fn(); }\n")
        idx = bb.index_project(self.root, use_cache=False)
        xr = build_xray_payload(idx)
        self.assertEqual(xr["summary"]["tangled_pairs"], 1)
        au = build_audit_payload(idx)
        self.assertEqual(au["resolution_pct"], 100.0)
        mc = mcp.handle_rpc({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "blackbox_xray", "arguments": {"repo_root": str(self.root)}}})
        self.assertFalse(mc["result"]["isError"])


    def test_22_ifdef_without_else_tcphdr(self) -> None:
        # Modeled on musl/include/netinet/tcp.h struct tcphdr
        self.write(
            "include/netinet/tcp.h",
            """
            struct tcphdr {
            #ifdef _GNU_SOURCE
                union { struct {
                    int source;
                }; struct {
            #endif
                    int th_sport;
            #ifdef _GNU_SOURCE
                }; };
            #endif
            };
            static inline int tcp_ok(void) { return 1; }
            """,
        )
        idx = bb.index_project(self.root, use_cache=False)
        self.assertEqual(idx.unbalanced_files, [])
        self.assertIn("tcp_ok", idx.definitions)


if __name__ == "__main__":
    unittest.main()
