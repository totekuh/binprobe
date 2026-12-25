"""Unit tests for ELF metadata struct blocklist and minimum catalog size.

The blocklist prevents ELF metadata structs (GnuBuildId, Elf32_Ehdr, etc.)
from being selected by ``infer_type``.  The minimum catalog size rejects
inference when the catalog has too few non-blocklisted types to be reliable.
Together they eliminate ~25 false positives on stripped binaries where
GnuBuildId is the sole struct and its offsets {0, 4, 8, 12, 16} match
nearly every function.
"""

import json

import pytest

from binprobe.pcode.analysis.struct_map import (
    _BLOCKLIST_STRUCTS,
    _MIN_CATALOG_SIZE,
    StructMap,
)

GNU_BUILD_ID = {
    "GnuBuildId": {
        "size": 36,
        "fields": [
            {"offset": 0, "name": "namesz", "size": 4, "type": "u32"},
            {"offset": 4, "name": "descsz", "size": 4, "type": "u32"},
            {"offset": 8, "name": "type", "size": 4, "type": "u32"},
            {"offset": 12, "name": "name", "size": 4, "type": "char[4]"},
            {"offset": 16, "name": "desc", "size": 20, "type": "u8[20]"},
        ],
    },
}

REAL_STRUCT_A = {
    "my_struct_a": {
        "size": 128,
        "fields": [
            {"offset": 0, "name": "header", "size": 8, "type": "ptr"},
            {"offset": 8, "name": "buf", "size": 64, "type": "u8[64]"},
            {"offset": 72, "name": "len", "size": 4, "type": "u32"},
            {"offset": 76, "name": "flags", "size": 4, "type": "u32"},
        ],
    },
}

REAL_STRUCT_B = {
    "my_struct_b": {
        "size": 256,
        "fields": [
            {"offset": 0, "name": "next", "size": 8, "type": "ptr"},
            {"offset": 8, "name": "data", "size": 128, "type": "u8[128]"},
            {"offset": 136, "name": "count", "size": 4, "type": "u32"},
        ],
    },
}

REAL_STRUCT_C = {
    "my_struct_c": {
        "size": 64,
        "fields": [
            {"offset": 0, "name": "id", "size": 4, "type": "u32"},
            {"offset": 4, "name": "type", "size": 4, "type": "u32"},
            {"offset": 8, "name": "value", "size": 8, "type": "u64"},
            {"offset": 16, "name": "name", "size": 32, "type": "char[32]"},
            {"offset": 48, "name": "refcount", "size": 4, "type": "u32"},
        ],
    },
}

ELF_SHDR = {
    "Elf32_Shdr": {
        "size": 40,
        "fields": [
            {"offset": 0, "name": "sh_name", "size": 4, "type": "u32"},
            {"offset": 4, "name": "sh_type", "size": 4, "type": "u32"},
            {"offset": 8, "name": "sh_flags", "size": 4, "type": "u32"},
            {"offset": 12, "name": "sh_addr", "size": 4, "type": "u32"},
            {"offset": 16, "name": "sh_offset", "size": 4, "type": "u32"},
        ],
    },
}


def _make_smap(struct_dicts):
    """Build StructMap from one or more struct definition dicts."""
    merged = {}
    for d in struct_dicts:
        merged.update(d)
    return StructMap(merged)


def _load_smap(tmp_path, struct_dicts):
    """Write struct_map.json and load via StructMap.load."""
    merged = {}
    for d in struct_dicts:
        merged.update(d)
    p = tmp_path / "struct_map.json"
    p.write_text(json.dumps({"schema_version": 1, "structs": merged}))
    return StructMap.load(str(p))


class TestBlocklistContents:
    """Verify the blocklist covers all expected ELF metadata types."""

    def test_gnubuildid_in_blocklist(self):
        assert "GnuBuildId" in _BLOCKLIST_STRUCTS

    @pytest.mark.parametrize(
        "prefix",
        [
            "Elf32_Ehdr",
            "Elf64_Ehdr",
            "Elf32_Shdr",
            "Elf64_Shdr",
            "Elf32_Phdr",
            "Elf64_Phdr",
            "Elf32_Sym",
            "Elf64_Sym",
            "Elf32_Rel",
            "Elf64_Rel",
            "Elf32_Rela",
            "Elf64_Rela",
            "Elf32_Dyn",
            "Elf64_Dyn",
            "Elf32_Note",
            "Elf64_Note",
        ],
    )
    def test_elf_struct_in_blocklist(self, prefix):
        assert prefix in _BLOCKLIST_STRUCTS

    def test_real_struct_not_in_blocklist(self):
        assert "mwifiex_private" not in _BLOCKLIST_STRUCTS
        assert "my_struct_a" not in _BLOCKLIST_STRUCTS

    def test_blocklist_is_frozenset(self):
        assert isinstance(_BLOCKLIST_STRUCTS, frozenset)


class TestGnuBuildIdOnly:
    """Catalog has only GnuBuildId — the stripped-binary case."""

    def test_infer_type_returns_none(self):
        smap = _make_smap([GNU_BUILD_ID])
        offsets = {0, 4, 8, 12, 16}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_infer_type_subset_offsets(self):
        smap = _make_smap([GNU_BUILD_ID])
        offsets = {0, 4, 8}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_field_at_still_works(self):
        """Blocklist doesn't affect direct field lookup."""
        smap = _make_smap([GNU_BUILD_ID])
        name, size = smap.field_at("GnuBuildId", 0)
        assert name == "namesz"
        assert size == 4

    def test_field_capacity_still_works(self):
        """Blocklist doesn't affect direct capacity lookup."""
        smap = _make_smap([GNU_BUILD_ID])
        cap, detail = smap.field_capacity("GnuBuildId", 0)
        assert cap == 4
        assert "namesz" in detail

    def test_struct_size_still_works(self):
        smap = _make_smap([GNU_BUILD_ID])
        assert smap.struct_size("GnuBuildId") == 36


class TestMinCatalogSize:
    """Catalog too small (fewer than _MIN_CATALOG_SIZE non-blocklisted)."""

    def test_one_real_struct_rejected(self):
        smap = _make_smap([REAL_STRUCT_A])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_two_real_structs_rejected(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_three_real_structs_accepted(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_a"
        assert score == 4

    def test_blocklisted_dont_count_toward_minimum(self):
        smap = _make_smap([GNU_BUILD_ID, ELF_SHDR, REAL_STRUCT_A])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_blocklisted_plus_enough_real_works(self):
        smap = _make_smap(
            [
                GNU_BUILD_ID,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ]
        )
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_a"
        assert score == 4

    def test_min_catalog_size_constant(self):
        assert _MIN_CATALOG_SIZE == 3


class TestBlocklistInLargeCatalog:
    """GnuBuildId in a catalog with enough real types — still skipped."""

    def test_gnubuildid_skipped_despite_perfect_match(self):
        smap = _make_smap(
            [
                GNU_BUILD_ID,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ]
        )
        offsets = {0, 4, 8, 12, 16}
        name, score = smap.infer_type(offsets)
        assert name != "GnuBuildId"

    def test_gnubuildid_skipped_real_struct_wins(self):
        smap = _make_smap(
            [
                GNU_BUILD_ID,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ]
        )
        offsets = {0, 4, 8, 48}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_c"
        assert score == 4

    def test_elf_shdr_skipped_in_large_catalog(self):
        smap = _make_smap(
            [
                ELF_SHDR,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ]
        )
        offsets = {0, 4, 8, 12, 16}
        name, score = smap.infer_type(offsets)
        assert name != "Elf32_Shdr"

    def test_multiple_blocklisted_all_skipped(self):
        smap = _make_smap(
            [
                GNU_BUILD_ID,
                ELF_SHDR,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ]
        )
        offsets = {0, 4, 8, 12, 16}
        name, score = smap.infer_type(offsets)
        if name is not None:
            assert name not in _BLOCKLIST_STRUCTS


class TestNoFalseSuppressionOfRealTypes:
    """Blocklist must not suppress legitimate struct matches."""

    def test_real_struct_still_found(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 8, 136}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_b"
        assert score == 3

    def test_real_struct_c_matched(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 4, 8, 16, 48}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_c"
        assert score == 5

    def test_tiebreaker_smallest_struct(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 8}
        name, _ = smap.infer_type(offsets)
        assert name is None

    def test_ratio_filter_still_applied(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 8, 72, 100, 200, 300, 400, 500, 600, 700}
        name, _ = smap.infer_type(offsets)
        assert name is None


class TestLoadIntegration:
    """Load from JSON and verify blocklist applies through full path."""

    def test_load_gnubuildid_only(self, tmp_path):
        smap = _load_smap(tmp_path, [GNU_BUILD_ID])
        assert smap is not None
        offsets = {0, 4, 8, 12, 16}
        name, score = smap.infer_type(offsets)
        assert name is None
        assert score == 0

    def test_load_mixed_catalog(self, tmp_path):
        smap = _load_smap(
            tmp_path,
            [
                GNU_BUILD_ID,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ],
        )
        assert smap is not None
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_a"
        assert score == 4

    def test_load_gnubuildid_not_in_results(self, tmp_path):
        smap = _load_smap(
            tmp_path,
            [
                GNU_BUILD_ID,
                REAL_STRUCT_A,
                REAL_STRUCT_B,
                REAL_STRUCT_C,
            ],
        )
        offsets = {0, 4, 8, 12, 16}
        name, _ = smap.infer_type(offsets)
        assert name != "GnuBuildId"


class TestEdgeCases:
    """Boundary conditions and corner cases."""

    def test_empty_catalog(self):
        smap = StructMap({})
        name, score = smap.infer_type({0, 4, 8})
        assert name is None
        assert score == 0

    def test_all_blocklisted(self):
        smap = _make_smap([GNU_BUILD_ID, ELF_SHDR])
        name, score = smap.infer_type({0, 4, 8, 12, 16})
        assert name is None
        assert score == 0

    def test_exactly_min_catalog_real_structs(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B, REAL_STRUCT_C])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name == "my_struct_a"

    def test_one_below_min_catalog(self):
        smap = _make_smap([REAL_STRUCT_A, REAL_STRUCT_B])
        offsets = {0, 8, 72, 76}
        name, score = smap.infer_type(offsets)
        assert name is None

    def test_common_offsets_no_false_match(self):
        """Offsets 0, 4, 8 are extremely common — must not match blocklisted."""
        smap = _make_smap([GNU_BUILD_ID])
        name, _ = smap.infer_type({0, 4, 8})
        assert name is None

    def test_superset_offsets_still_blocked(self):
        smap = _make_smap([GNU_BUILD_ID])
        offsets = {0, 4, 8, 12, 16, 20, 24, 28, 32}
        name, _ = smap.infer_type(offsets)
        assert name is None
