"""Unit tests for expanded sink specs: kernel copy, mempcpy, FORTIFY_SOURCE, wchar.

Split from test_pcode_sinks.py (400-line rule).
"""

from _pcode_builders import calls as _calls
from _pcode_builders import const, mkfunc, op, vn

from binprobe.pcode.analysis.sinks import SINK_DEST, SINK_SPECS, WCHAR_SINKS, find_sinks


class TestKernelCopyVariants:
    def test_copy_from_user_underscore_prefix(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "__copy_from_user", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "__copy_from_user"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_copy_to_user_underscore_dest_is_kernel_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "__copy_to_user", [vn("vuser"), vn("vkern"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].dest_vn == "vkern"

    def test_single_underscore_copy_to_user(self):
        assert SINK_SPECS["_copy_to_user"] == 2
        assert SINK_DEST["_copy_to_user"] == 1

    def test_strncpy_from_user(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "strncpy_from_user", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"


class TestMempcpy:
    def test_mempcpy_recognized(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "mempcpy", [vn("vdst"), vn("vsrc"), vn("vn")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "mempcpy"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_dunder_mempcpy_recognized(self):
        assert SINK_SPECS["__mempcpy"] == 2


class TestFortifySinks:
    def test_memcpy_chk_length_at_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "__memcpy_chk", [vn("vdst"), vn("vsrc"), vn("vn"), vn("vdl")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].callee == "__memcpy_chk"
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_snprintf_chk_length_at_arg1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls(
                [(0, "__snprintf_chk", [vn("vdst"), vn("vn"), vn("vf"), vn("vs"), vn("vfmt")])]
            ),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vdst"

    def test_fgets_chk_length_shifted_to_arg2(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "__fgets_chk", [vn("vbuf"), vn("vdl"), vn("vn"), vn("vfp")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vbuf"

    def test_fread_chk_product_shifted(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls(
                [(0, "__fread_chk", [vn("vbuf"), vn("vdl"), const(4), vn("vcnt"), vn("vfp")])]
            ),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vcnt"
        assert sinks[0].length_multiplier == 4

    def test_recv_chk_dest_via_sink_dest(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls(
                [(0, "__recv_chk", [vn("vfd"), vn("vbuf"), vn("vn"), vn("vdl"), vn("vf")])]
            ),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_vn == "vn"
        assert sinks[0].dest_vn == "vbuf"


class TestFortifyMembership:
    """All 24 new entries present in SINK_SPECS with correct arg indices."""

    def test_fortify_copy_string_at_arg2(self):
        for name in (
            "__memcpy_chk",
            "__memmove_chk",
            "__memset_chk",
            "__mempcpy_chk",
            "__strncpy_chk",
            "__strncat_chk",
            "__stpncpy_chk",
            "__strlcpy_chk",
            "__strlcat_chk",
        ):
            assert SINK_SPECS[name] == 2, name

    def test_fortify_printf_at_arg1(self):
        for name in ("__snprintf_chk", "__vsnprintf_chk"):
            assert SINK_SPECS[name] == 1, name

    def test_fortify_io_at_arg2(self):
        for name in ("__read_chk", "__pread_chk", "__pread64_chk", "__recv_chk", "__recvfrom_chk"):
            assert SINK_SPECS[name] == 2, name

    def test_fortify_io_sink_dest(self):
        for name in ("__read_chk", "__pread_chk", "__pread64_chk", "__recv_chk", "__recvfrom_chk"):
            assert SINK_DEST[name] == 1, name

    def test_fgets_chk_shifted(self):
        assert SINK_SPECS["__fgets_chk"] == 2

    def test_fread_chk_product_shifted(self):
        spec = SINK_SPECS["__fread_chk"]
        assert spec == {"count": 3, "size": 2}

    def test_kernel_variants(self):
        for name in ("__copy_from_user", "__copy_to_user", "_copy_to_user", "strncpy_from_user"):
            assert SINK_SPECS[name] == 2, name

    def test_mempcpy_variants(self):
        for name in ("mempcpy", "__mempcpy"):
            assert SINK_SPECS[name] == 2, name


class TestWcharSinkMultiplier:
    def test_wmemcpy_gets_multiplier_4(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wmemcpy", [vn("vd"), vn("vs"), vn("vn", 4)])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_multiplier == 4

    def test_wmemmove_gets_multiplier_4(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "wmemmove", [vn("vd"), vn("vs"), vn("vn", 4)])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_multiplier == 4

    def test_all_wchar_sinks_in_set(self):
        for name in WCHAR_SINKS:
            assert name in SINK_SPECS, f"{name} not in SINK_SPECS"

    def test_memcpy_keeps_multiplier_1(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "memcpy", [vn("vd"), vn("vs"), vn("vn", 4)])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_multiplier == 1

    def test_fread_product_not_multiplied_by_wchar(self):
        f = mkfunc(
            ops=[op(0, "CALL", addr="1000")],
            calls=_calls([(0, "fread", [vn("vd"), const(4), vn("vn", 4), vn("vf")])]),
        )
        sinks = find_sinks(f)
        assert len(sinks) == 1
        assert sinks[0].length_multiplier == 4  # from fread size=4, not wchar
