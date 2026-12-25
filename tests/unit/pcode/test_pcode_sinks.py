"""Unit tests for sink specs (``sinks.SINK_SPECS`` / ``find_sinks``).

Split from test_pcode_allocs.py (400-line rule).
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.sinks import SINK_DEST, SINK_SPECS, find_sinks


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
        assert find_sinks(f) == []

    def test_fread_both_const_skipped(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vbuf"), const(4), const(8), vn("vfp")])]),
        )
        assert find_sinks(f) == []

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
