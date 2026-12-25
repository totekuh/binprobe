"""Unit tests for struct_map.StructMap — loader, field lookup, type inference."""

import json

import pytest

from binprobe.pcode.analysis.struct_map import StructMap

SAMPLE = {
    "schema_version": 1,
    "structs": {
        "mwifiex_private": {
            "size": 8192,
            "fields": [
                {"offset": 0, "name": "adapter", "size": 8, "type": "ptr"},
                {"offset": 498, "name": "wmm_ie", "size": 50, "type": "WmmParam"},
                {"offset": 548, "name": "wmm_enabled", "size": 1, "type": "u8"},
                {"offset": 1752, "name": "qosinfo", "size": 4, "type": "u32"},
            ],
        },
        "small_struct": {
            "size": 32,
            "fields": [
                {"offset": 0, "name": "a", "size": 8, "type": "ptr"},
                {"offset": 8, "name": "b", "size": 16, "type": "buf"},
                {"offset": 24, "name": "c", "size": 4, "type": "u32"},
            ],
        },
        "third_struct": {
            "size": 64,
            "fields": [
                {"offset": 0, "name": "id", "size": 4, "type": "u32"},
                {"offset": 32, "name": "payload", "size": 24, "type": "buf"},
                {"offset": 56, "name": "crc", "size": 4, "type": "u32"},
            ],
        },
    },
}


@pytest.fixture()
def smap(tmp_path):
    p = tmp_path / "struct_map.json"
    p.write_text(json.dumps(SAMPLE))
    return StructMap.load(str(p))


class TestLoad:
    def test_load_valid(self, smap):
        assert smap is not None

    def test_load_missing(self, tmp_path):
        assert StructMap.load(str(tmp_path / "nope.json")) is None

    def test_load_empty(self, tmp_path):
        p = tmp_path / "struct_map.json"
        p.write_text('{"schema_version": 1, "structs": {}}')
        assert StructMap.load(str(p)) is None


class TestFieldAt:
    def test_exact_match(self, smap):
        name, size = smap.field_at("mwifiex_private", 498)
        assert name == "wmm_ie"
        assert size == 50

    def test_no_match(self, smap):
        assert smap.field_at("mwifiex_private", 999) == (None, None)

    def test_unknown_type(self, smap):
        assert smap.field_at("nonexistent", 0) == (None, None)


class TestFieldCapacity:
    def test_exact_field_size(self, smap):
        cap, detail = smap.field_capacity("mwifiex_private", 498)
        assert cap == 50
        assert "wmm_ie" in detail

    def test_gap_to_next_field(self, smap):
        cap, detail = smap.field_capacity("mwifiex_private", 500)
        assert cap == 48
        assert "500..548" in detail

    def test_tail_capacity(self, smap):
        cap, detail = smap.field_capacity("mwifiex_private", 1752)
        assert cap == 4
        assert "qosinfo" in detail

    def test_tail_fallback(self, smap):
        cap, detail = smap.field_capacity("mwifiex_private", 8000)
        assert cap == 192
        assert "8000..8192" in detail

    def test_unknown_type(self, smap):
        assert smap.field_capacity("nope", 0) == (None, None)


class TestInferType:
    def test_good_match(self, smap):
        offsets = {0, 498, 548, 1752}
        name, score = smap.infer_type(offsets)
        assert name == "mwifiex_private"
        assert score == 4

    def test_below_count_threshold(self, smap):
        offsets = {0, 498}
        name, score = smap.infer_type(offsets)
        assert name is None

    def test_below_ratio_threshold(self, smap):
        offsets = {0, 498, 548, 100, 200, 300, 400, 500, 600, 700}
        name, score = smap.infer_type(offsets)
        assert name is None

    def test_tiebreaker_smaller_struct(self, smap):
        offsets = {0, 8, 24}
        name, score = smap.infer_type(offsets)
        assert name == "small_struct"
        assert score == 3

    def test_empty_offsets(self, smap):
        assert smap.infer_type(set()) == (None, 0)

    def test_null_size_no_typeerror(self, tmp_path):
        data = {
            "schema_version": 1,
            "structs": {
                "has_null_size": {
                    "size": None,
                    "fields": [
                        {"offset": 0, "name": "a", "size": 8, "type": "ptr"},
                        {"offset": 8, "name": "b", "size": 8, "type": "ptr"},
                        {"offset": 16, "name": "c", "size": 8, "type": "ptr"},
                    ],
                },
                "has_real_size": {
                    "size": 32,
                    "fields": [
                        {"offset": 0, "name": "x", "size": 8, "type": "ptr"},
                        {"offset": 8, "name": "y", "size": 8, "type": "ptr"},
                        {"offset": 16, "name": "z", "size": 8, "type": "ptr"},
                    ],
                },
                "filler": {
                    "size": 64,
                    "fields": [{"offset": 100, "name": "f", "size": 4, "type": "u32"}],
                },
            },
        }
        p = tmp_path / "null_size.json"
        p.write_text(json.dumps(data))
        sm = StructMap.load(str(p))
        name, score = sm.infer_type({0, 8, 16})
        assert name == "has_real_size"
        assert score == 3
