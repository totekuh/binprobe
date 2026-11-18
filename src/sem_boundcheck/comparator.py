"""
Compare allocation sites vs bounds checks per function.
Flag any function where a guard constant > allocation constant.

Extracts constants from semgrep message strings and source lines,
since semgrep metavars may not be available in OSS mode.
"""

import json
import re
from pathlib import Path


def extract_raw_constants(text):
    constants = set()
    for m in re.finditer(r'0[xX][0-9a-fA-F]+', text):
        constants.add(int(m.group(), 16))
    for m in re.finditer(r'(?<![0-9a-fA-FxX_])\b([1-9]\d{1,})\b(?![0-9a-fA-FxX_])', text):
        constants.add(int(m.group(1)))
    return constants


def extract_comparison_constants(text):
    """Extract constants from comparison expressions, filtering Ghidra struct offsets."""
    cleaned = re.sub(r'field_0x[0-9a-fA-F]+', 'FIELD', text)
    # param_N + 0xNNNN in any context (casts, derefs, nested parens)
    cleaned = re.sub(r'param_\d+\s*\+\s*0x[0-9a-fA-F]+', 'PTR', cleaned)
    # Ghidra cast+deref pointer arithmetic: *(type *)(X + 0xNNNN)
    cleaned = re.sub(r'\*\s*\([^)]*\*\s*\)\s*\([^)]*\+\s*0x[0-9a-fA-F]+\)', 'PTR', cleaned)
    # Ghidra array index patterns: [expr * 0xNNN + 0xNNN] and [0xNNN]
    cleaned = re.sub(r'\[[^\]]*\*\s*0x[0-9a-fA-F]+\s*\+\s*0x[0-9a-fA-F]+\]', '[IDX]', cleaned)
    cleaned = re.sub(r'\w+\[0x[0-9a-fA-F]+\]', 'ARR', cleaned)
    return extract_raw_constants(cleaned)


def _read_source_line(finding):
    path = finding.get("path", "")
    line_no = finding.get("start", {}).get("line", 0)
    if not path or not line_no:
        return ""
    try:
        with open(path) as f:
            lines = f.readlines()
        if 0 < line_no <= len(lines):
            return lines[line_no - 1]
    except (OSError, IndexError):
        pass
    return ""


def extract_alloc_size(finding):
    msg = finding.get("extra", {}).get("message", "")
    paren = re.search(r'\(([^)]+)\)\s*$', msg)
    if paren:
        sizes = extract_raw_constants(paren.group(1))
        sizes = {s for s in sizes if s > 0}
        if sizes:
            return sizes

    line_text = _read_source_line(finding)
    if line_text:
        m = re.search(r'(?:alloc|Alloc)\w*\([^)]*?(0[xX][0-9a-fA-F]+|\d+)[^)]*\)', line_text)
        if m:
            val = m.group(1)
            return {int(val, 16) if val.startswith(('0x', '0X')) else int(val)}
        return {s for s in extract_raw_constants(line_text) if s > 0}
    return set()


def extract_guard_const(finding):
    msg = finding.get("extra", {}).get("message", "")
    consts = extract_comparison_constants(msg)
    if not consts:
        line_text = _read_source_line(finding)
        if line_text:
            consts = extract_comparison_constants(line_text)
    return {c for c in consts if _plausible_guard(c)}


def _plausible_guard(val):
    """Filter out constants that are unlikely to be buffer size guards."""
    if val < 16:
        return False
    # Bitmasks: top bits set (0xffffff00, 0xfffff000, etc.)
    if val >= 0xfff00000:
        return False
    # Likely addresses or huge struct offsets (> 16 MiB)
    if val > 0x1000000:
        return False
    return True


def function_from_path(path):
    p = Path(path)
    if p.suffix == ".c":
        name = p.stem
        parts = name.split("_", 2)
        if len(parts) >= 3:
            return parts[2]
        return name
    return p.name


def address_from_path(path):
    """Extract function entry address hex string from ghidra-decomp filename."""
    stem = Path(path).stem
    return stem.split("_", 1)[0]


def parse_alloc_findings(findings):
    allocs = []
    for f in findings:
        func = function_from_path(f.get("path", ""))
        sizes = extract_alloc_size(f)
        if not sizes:
            continue
        line = f.get("start", {}).get("line", 0)
        call = f.get("extra", {}).get("message", "")
        for size in sizes:
            allocs.append({
                "function": func,
                "alloc_size": size,
                "line": line,
                "call": call,
                "file": f.get("path", ""),
            })
    return allocs


def parse_bound_findings(findings):
    bounds = []
    for f in findings:
        func = function_from_path(f.get("path", ""))
        consts = extract_guard_const(f)
        if not consts:
            continue
        line = f.get("start", {}).get("line", 0)
        check = f.get("extra", {}).get("message", "")
        for const in consts:
            bounds.append({
                "function": func,
                "guard_const": const,
                "line": line,
                "check": check,
                "file": f.get("path", ""),
            })
    return bounds


def compare(alloc_json_path, bounds_json_path):
    with open(alloc_json_path) as f:
        alloc_data = json.load(f)
    with open(bounds_json_path) as f:
        bounds_data = json.load(f)

    allocs = parse_alloc_findings(alloc_data.get("results", []))
    bounds = parse_bound_findings(bounds_data.get("results", []))

    alloc_by_func = {}
    for a in allocs:
        alloc_by_func.setdefault(a["function"], []).append(a)

    bound_by_func = {}
    for b in bounds:
        bound_by_func.setdefault(b["function"], []).append(b)

    candidates = []
    shared_funcs = set(alloc_by_func.keys()) & set(bound_by_func.keys())

    for func in sorted(shared_funcs):
        for alloc in alloc_by_func[func]:
            if alloc["alloc_size"] <= 0:
                continue
            for bound in bound_by_func[func]:
                if bound["guard_const"] > alloc["alloc_size"]:
                    gap = bound["guard_const"] - alloc["alloc_size"]
                    candidates.append({
                        "function": func,
                        "alloc_size": alloc["alloc_size"],
                        "alloc_hex": hex(alloc["alloc_size"]),
                        "guard_const": bound["guard_const"],
                        "guard_hex": hex(bound["guard_const"]),
                        "gap": gap,
                        "alloc_line": alloc["line"],
                        "guard_line": bound["line"],
                        "alloc_call": alloc["call"],
                        "guard_check": bound["check"],
                        "file": alloc["file"],
                        "func_addr_hex": address_from_path(alloc["file"]),
                    })

    seen = set()
    deduped = []
    for c in candidates:
        key = (c["function"], c["alloc_size"], c["guard_const"])
        if key not in seen:
            seen.add(key)
            deduped.append(c)

    deduped.sort(key=lambda c: c["gap"], reverse=True)
    return deduped, len(allocs), len(bounds)
