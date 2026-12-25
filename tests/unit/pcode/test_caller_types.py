"""Tests for _parse_struct_type in caller_types.py."""

from __future__ import annotations

from binprobe.pcode.analysis.caller_types import _parse_struct_type

# -- Positive: single pointer to struct ---------------------------------


def test_single_pointer():
    assert _parse_struct_type("my_struct *") == "my_struct"


def test_struct_prefix():
    """``struct my_struct *`` should strip the ``struct`` keyword."""
    assert _parse_struct_type("struct my_struct *") == "my_struct"


def test_const_prefix():
    """``const my_struct *`` should strip the ``const`` qualifier."""
    assert _parse_struct_type("const my_struct *") == "my_struct"


def test_const_struct_prefix():
    """``const struct foo *`` should strip both qualifiers."""
    assert _parse_struct_type("const struct foo *") == "foo"


def test_volatile_prefix():
    assert _parse_struct_type("volatile my_struct *") == "my_struct"


def test_unsigned_struct_prefix():
    """Unusual but legal: ``unsigned struct`` should strip both."""
    assert _parse_struct_type("unsigned my_struct *") == "my_struct"


def test_const_volatile_struct():
    assert _parse_struct_type("const volatile my_struct *") == "my_struct"


def test_real_world_name():
    """Long Ghidra-style struct names must pass through."""
    assert (
        _parse_struct_type("mwifiex_ie_types_vendor_param_set *")
        == "mwifiex_ie_types_vendor_param_set"
    )


# -- Negative: double / triple / no pointer -----------------------------


def test_double_pointer_returns_none():
    """``my_struct **`` is a double pointer -- not a struct-to-field lookup."""
    assert _parse_struct_type("my_struct **") is None


def test_triple_pointer_returns_none():
    assert _parse_struct_type("void ***") is None


def test_no_pointer():
    assert _parse_struct_type("int") is None


def test_empty_string():
    assert _parse_struct_type("") is None


def test_none_input():
    assert _parse_struct_type(None) is None


# -- Negative: primitive pointer ----------------------------------------


def test_primitive_u8_pointer():
    assert _parse_struct_type("u8 *") is None


def test_primitive_uint8_t_pointer():
    assert _parse_struct_type("uint8_t *") is None


def test_primitive_void_pointer():
    assert _parse_struct_type("void *") is None


def test_primitive_char_pointer():
    assert _parse_struct_type("char *") is None


def test_primitive_int_pointer():
    assert _parse_struct_type("int *") is None


def test_primitive_undefined_pointer():
    """Ghidra's ``undefined`` types are primitives."""
    assert _parse_struct_type("undefined *") is None
    assert _parse_struct_type("undefined4 *") is None


def test_const_primitive_pointer():
    """``const char *`` should still be rejected as primitive."""
    assert _parse_struct_type("const char *") is None


def test_const_unsigned_char_pointer():
    """``const unsigned char *`` -- qualifiers stripped, primitive remains."""
    assert _parse_struct_type("const unsigned char *") is None


# -- Edge: only asterisk / only whitespace ------------------------------


def test_bare_star():
    """``*`` alone has no name after stripping."""
    assert _parse_struct_type("*") is None


def test_whitespace_star():
    assert _parse_struct_type("  *  ") is None
