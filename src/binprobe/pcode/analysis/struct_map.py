"""Struct type catalog from ``struct_map.json``.

Loads the struct map exported by ``ghidra-decomp --struct-map`` and provides
field-level capacity lookup and offset-based type inference.  The struct map
carries every resolved struct/union type from the binary's type database
(DWARF, applied GDT, or Ghidra auto-analysis).

Type inference matches a set of observed field-access offsets against the
catalog to identify which struct a pointer likely points to — no DWARF or
debug info needed, just the GDT struct definitions and the pcode offsets.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)

_MIN_MATCH_COUNT = 3
_MIN_MATCH_RATIO = 0.4
_MIN_CATALOG_SIZE = 3

_BLOCKLIST_STRUCTS: frozenset[str] = frozenset(
    {
        "GnuBuildId",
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
    }
)


class StructMap:
    """Struct type catalog indexed for field lookup and type inference."""

    def __init__(self, structs):
        self._structs = structs
        self._field_index = {}
        for name, info in structs.items():
            idx = {}
            for f in info.get("fields", []):
                off = f.get("offset")
                if off is not None:
                    idx[off] = f
            self._field_index[name] = idx

    @classmethod
    def load(cls, path):
        """Load from a ``struct_map.json`` file."""
        p = Path(path)
        if not p.exists():
            log.debug("struct_map.json not found at %s", p)
            return None
        try:
            with open(p) as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, OSError):
            log.warning("corrupt or unreadable struct_map.json, skipping")
            return None
        structs = data.get("structs", {})
        if not structs:
            log.debug("struct_map.json is empty")
            return None
        log.debug("loaded struct_map: %d types", len(structs))
        return cls(structs)

    def field_at(self, type_name, offset):
        """Return ``(field_name, field_size)`` or ``(None, None)``."""
        idx = self._field_index.get(type_name)
        if idx is None:
            return None, None
        f = idx.get(offset)
        if f is None:
            return None, None
        return f.get("name"), f.get("size")

    def field_capacity(self, type_name, offset):
        """Field size at *offset*, or gap to next field.

        Returns ``(capacity, detail)`` or ``(None, None)``.
        """
        idx = self._field_index.get(type_name)
        if idx is None:
            return None, None
        f = idx.get(offset)
        if f is not None:
            name = f.get("name", f"field@{offset}")
            size = f.get("size")
            if size and size > 0:
                return size, f"struct_map {type_name}.{name}[{size}]"
        higher = sorted(o for o in idx if o > offset)
        if higher:
            gap = higher[0] - offset
            if gap > 0:
                return gap, f"struct_map {type_name} gap {offset}..{higher[0]}"
        struct_size = self._structs[type_name].get("size")
        if struct_size and struct_size > offset:
            tail = struct_size - offset
            if tail > 0:
                return tail, f"struct_map {type_name} tail {offset}..{struct_size}"
        return None, None

    def struct_size(self, type_name: str) -> int | None:
        """Total size of *type_name* in bytes, or None if unknown."""
        info = self._structs.get(type_name)
        if info is None:
            return None
        size = info.get("size")
        return int(size) if size is not None else None

    def infer_type(self, accessed_offsets):
        """Score each struct by matching field offsets. Return best match.

        Returns ``(type_name, score)`` or ``(None, 0)``.
        """
        if not accessed_offsets or len(accessed_offsets) < _MIN_MATCH_COUNT:
            return None, 0
        usable = sum(1 for n in self._field_index if n not in _BLOCKLIST_STRUCTS)
        if usable < _MIN_CATALOG_SIZE:
            return None, 0
        best_name = None
        best_score = 0
        best_size = float("inf")
        for name, idx in self._field_index.items():
            if name in _BLOCKLIST_STRUCTS:
                continue
            field_offsets = set(idx.keys())
            matches = accessed_offsets & field_offsets
            score = len(matches)
            if score < _MIN_MATCH_COUNT:
                continue
            ratio = score / len(accessed_offsets)
            if ratio < _MIN_MATCH_RATIO:
                continue
            struct_size = self._structs[name].get("size") or float("inf")
            if score > best_score or (score == best_score and struct_size < best_size):
                best_name = name
                best_score = score
                best_size = struct_size
        return best_name, best_score
