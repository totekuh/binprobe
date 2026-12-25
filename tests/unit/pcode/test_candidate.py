"""Tests for the Candidate dataclass: None==absent contract + serialization.

Guards the _ALWAYS_INCLUDE serialization list against the silent-drop bug: if a
dataclass field named in _ALWAYS_INCLUDE is renamed, the stale literal entry
would no longer match a real field and the renamed field would vanish from
``to_dict`` output when None. The subset assertion below catches that.
"""

from dataclasses import fields

from binprobe.pcode.candidate import _ALWAYS_INCLUDE, Candidate


class TestAlwaysInclude:
    def test_every_entry_is_a_real_field(self):
        names = {f.name for f in fields(Candidate)}
        unknown = _ALWAYS_INCLUDE - names
        assert unknown == set(), f"_ALWAYS_INCLUDE names non-fields: {unknown}"

    def test_matches_all_field_names_helper(self):
        assert _ALWAYS_INCLUDE <= Candidate.all_field_names()

    def test_always_include_fields_serialized_even_when_none(self):
        c = Candidate()
        c.guard_const = None  # declared, set to None
        d = c.to_dict()
        for name in _ALWAYS_INCLUDE:
            assert name in d, f"{name} dropped from to_dict despite _ALWAYS_INCLUDE"


class TestNoneAbsentContract:
    def test_none_reads_as_absent(self):
        c = Candidate()
        assert c.guard_const is None
        assert "guard_const" not in c
        assert c.get("guard_const", "fallback") == "fallback"

    def test_present_when_set(self):
        c = Candidate(guard_const=16)
        assert "guard_const" in c
        assert c.get("guard_const") == 16

    def test_false_and_zero_read_as_present(self):
        # A real False/0 is NOT None, so the mapping API reports it present.
        c = Candidate(signed=False, alloc_size=0)
        assert "signed" in c
        assert "alloc_size" in c

    def test_setdefault_overwrites_none(self):
        c = Candidate()
        assert c.setdefault("guard_const", 8) == 8
        assert c.guard_const == 8
        # Already set: setdefault leaves it.
        assert c.setdefault("guard_const", 99) == 8
