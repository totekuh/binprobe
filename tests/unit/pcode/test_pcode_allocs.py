"""Unit tests for allocation sizing (``allocs``) and sink specs (``sinks``).

Pure-python: Funcs built in memory with the shared builders. See the Docker e2e
suite for integrated detection on real compiled code.
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.allocs import find_allocations
from binprobe.pcode.analysis.sinks import SINK_DEST, SINK_SPECS, find_sinks


class TestAllocSize:
    def test_known_allocator_reads_size_arg_not_flags(self):
        # __kmalloc(size, flags): a variable size yields no constant capacity; the
        # GFP-flags constant in arg1 must never be read as the size.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [vn("v1"), const(0x20)])]),
        )
        assert find_allocations(f) == []
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__kmalloc", [const(0x100), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x100]

    def test_skb_allocator_reads_arg0_only(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__alloc_skb", [vn("v1"), const(0x20), const(0)])]),
        )
        assert find_allocations(f) == []

    def test_calloc_family_is_count_times_size(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "kcalloc", [const(0x10), const(0x20), const(0xCC0)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x200]

    def test_unknown_wrapper_uses_single_plausible_constant(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "RTMP_SomeAllocateThing", [const(0), const(0x800)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x800]

    def test_page_allocator_is_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "__get_free_pages", [const(0x20), const(3)])]),
        )
        assert find_allocations(f) == []

    def test_devm_kmalloc_reads_size_arg1_not_device_or_flags(self):
        # devm_kmalloc(dev, size, flags): device is arg0, size arg1, GFP arg2.
        # Only arg1 (64) is the capacity; the flags const must not be read.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "devm_kmalloc", [vn("vdev"), const(64), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [64]

    def test_devm_kcalloc_is_count_times_size_at_shifted_args(self):
        # devm_kcalloc(dev, count, size): product of arg1*arg2.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "devm_kcalloc", [vn("vdev"), const(8), const(16), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [128]

    def test_krealloc_reads_size_arg1(self):
        # krealloc(ptr, size, flags): ptr arg0, size arg1.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "krealloc", [vn("vptr"), const(256), const(0x20)])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [256]

    def test_vmalloc_node_reads_arg0(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "vmalloc_node", [const(0x1000), vn("vnode")])]),
        )
        assert [a["size"] for a in find_allocations(f)] == [0x1000]

    def test_unknown_wrapper_lone_const_recorded_with_variable_arg(self):
        # acme_alloc(ptr /*var*/, 2048): the lone plausible constant is taken as
        # the size even though a variable argument (often a context pointer) is
        # present. Whether that constant is trustworthy is decided later, in
        # recover_capacity (see TestCapacity), not here.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [vn("vptr"), const(0x800)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [0x800]
        assert allocs[0]["unknown"] is True
        assert allocs[0]["var_arg_vns"] == ["vptr"]

    def test_unknown_wrapper_two_plausible_constants_is_refused(self):
        # Two plausible constants, no argument order known: ambiguous -> refuse.
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "acme_alloc", [const(0x800), const(0x1000)])]),
        )
        assert find_allocations(f) == []

    def test_outparam_wrapper_keeps_lone_const_size(self):
        # alloc_buf(&p, 64): void return, the pointer arg is variable and the
        # lone constant is the size — recovered despite the variable argument.
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],  # no output: out-param allocator
            calls=_calls([(0, "alloc_buf", [vn("voutp"), const(64)])]),
        )
        allocs = find_allocations(f)
        assert [a["size"] for a in allocs] == [64]
        assert allocs[0]["has_output"] is False


class TestSinkSpecs:
    def test_strscpy_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "strscpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "strscpy"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_strlcat_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "strlcat", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1 and sinks[0].length_vn == "vn"

    def test_stpncpy_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "stpncpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "stpncpy"
        assert sinks[0].length_vn == "vn"

    def test_vsnprintf_is_a_sink_with_length_at_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "vsnprintf", [vn("vdst"), vn("vn"), vn("vfmt")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "vsnprintf"
        assert sinks[0].length_vn == "vn"

    def test_recv_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "recv", [vn("vfd"), vn("vbuf"), vn("vlen"), vn("vflags")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "recv"
        assert sinks[0].length_vn == "vlen"
        assert sinks[0].dest_vn == "vbuf"

    def test_recvfrom_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "recvfrom", [vn("vfd"), vn("vbuf"), vn("vlen"), vn("vf")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vlen"

    def test_read_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "read", [vn("vfd"), vn("vbuf"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "read"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vbuf"

    def test_fgets_is_a_sink_with_length_at_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fgets", [vn("vbuf"), vn("vn"), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "fgets"
        assert sinks[0].length_vn == "vn"

    def test_pread_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "pread", [vn("vfd"), vn("vbuf"), vn("vn"), vn("voff")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vn"

    def test_write_dest_is_source_buffer_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "write", [vn("vfd"), vn("vbuf"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vbuf"
        assert sinks[0].length_vn == "vn"

    def test_send_dest_is_source_buffer_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "send", [vn("vfd"), vn("vbuf"), vn("vn"), vn("vflags")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vbuf"
        assert sinks[0].length_vn == "vn"

    def test_sendto_dest_is_source_buffer_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "sendto", [vn("vfd"), vn("vbuf"), vn("vn"), vn("vf")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vbuf"

    def test_copy_to_user_dest_is_kernel_source_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "copy_to_user", [vn("vuser"), vn("vkern"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vkern"
        assert sinks[0].length_vn == "vn"

    def test_wmemcpy_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wmemcpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "wmemcpy"
        assert sinks[0].length_vn == "vn"

    def test_wmemmove_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wmemmove", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "wmemmove"
        assert sinks[0].length_vn == "vn"

    def test_wmemset_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wmemset", [vn("vdst"), vn("vc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "wmemset"
        assert sinks[0].length_vn == "vn"

    def test_wcsncpy_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wcsncpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "wcsncpy"
        assert sinks[0].length_vn == "vn"

    def test_wcsncat_is_a_sink_with_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wcsncat", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "wcsncat"
        assert sinks[0].length_vn == "vn"

    def test_fread_product_sink_const_size(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vbuf"), const(4), vn("vcount"), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "fread"
        assert sinks[0].length_vn == "vcount"
        assert sinks[0].length_multiplier == 4

    def test_fread_product_sink_const_count(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vbuf"), vn("vsize"), const(10), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vsize"
        assert sinks[0].length_multiplier == 10

    def test_fread_both_variable_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vbuf"), vn("vsize"), vn("vcount"), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 0

    def test_fread_both_const_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vbuf"), const(4), const(8), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 0

    def test_fwrite_product_sink_const_size(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fwrite", [vn("vbuf"), const(4), vn("vcount"), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "fwrite"
        assert sinks[0].length_vn == "vcount"
        assert sinks[0].length_multiplier == 4

    def test_xmalloc_reads_size_at_arg0(self):
        f = mkfunc(
            ops=[op(0, "CALL", out="v", addr="1000")],
            calls=_calls([(0, "xmalloc", [const(0x100)])]),
        )
        allocs = find_allocations(f)
        assert len(allocs) == 1
        assert allocs[0]["size"] == 0x100

    def test_gets_s_is_sink_with_length_at_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "gets_s", [vn("buf"), vn("n")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "gets_s"
        assert sinks[0].length_vn == "n"
        assert sinks[0].dest_vn == "buf"

    def test_realpath_in_sink_specs(self):
        assert SINK_SPECS["realpath"] is None
        assert SINK_DEST["realpath"] == 1

    def test_gets_in_sink_specs(self):
        assert SINK_SPECS["gets"] is None

    def test_getwd_in_sink_specs(self):
        assert SINK_SPECS["getwd"] is None

    def test_os_memcpy_is_sink_at_arg2(self):
        assert SINK_SPECS["os_memcpy"] == 2

    def test_os_memmove_is_sink_at_arg2(self):
        assert SINK_SPECS["os_memmove"] == 2

    def test_os_memset_is_sink_at_arg2(self):
        assert SINK_SPECS["os_memset"] == 2

    def test_zmemcpy_is_sink_at_arg2(self):
        assert SINK_SPECS["zmemcpy"] == 2

    def test_comparison_sinks_at_arg2(self):
        for name in ("memcmp", "strncmp", "strncasecmp", "bcmp"):
            assert SINK_SPECS[name] == 2, name
