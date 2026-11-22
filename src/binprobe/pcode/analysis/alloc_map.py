"""Cross-function allocation map from ghidra-decomp ``--alloc-map`` output.

Loads ``alloc_map.json`` and indexes it by struct-field offset for fast lookup
during capacity recovery. When a sink's destination traces to a struct field
but no in-function allocation stores to that field, the global map provides
the allocation size from whichever function DID allocate it.
"""

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)


def load_field_caps(decomp_dir):
    """Build ``{field_offset: [(size, detail), ...]}`` from alloc_map.json.

    Returns None when the file does not exist (ghidra-decomp was run without
    ``--alloc-map``).
    """
    path = Path(decomp_dir) / "alloc_map.json"
    if not path.exists():
        return None
    with open(path) as f:
        data = json.load(f)
    by_offset: dict[int, list[tuple[int, str]]] = {}
    for entry in data.get("entries", []):
        size = entry.get("size")
        if size is None:
            continue
        for store in entry.get("stores", []):
            off = store.get("field_offset")
            if off is None:
                continue
            detail = f"{entry['callee']}({size}) @{entry['function']}"
            by_offset.setdefault(off, []).append((size, detail))
    n_entries = len(data.get("entries", []))
    log.debug("alloc map: %d field offsets from %d entries", len(by_offset), n_entries)
    return by_offset
