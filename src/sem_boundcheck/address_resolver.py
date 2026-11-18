"""Map semgrep candidates to binary addresses using ghidra-decomp sidecar data."""

import json
import re
from pathlib import Path


def address_from_path(path):
    """Extract function entry address from ghidra-decomp filename convention.

    Filename: 00087514_402ecb59197465e04c75977f_RTMPDeFragmentDataFrame.c
    Returns: 0x87514
    """
    stem = Path(path).stem
    addr_part = stem.split("_", 1)[0]
    return int(addr_part, 16)


def load_sidecar(decomp_dir, source_file):
    """Load sidecar JSON for a decompiled .c file."""
    decomp_dir = Path(decomp_dir)
    source = Path(source_file)

    if source.is_absolute():
        json_path = source.with_suffix(".json")
    else:
        functions_dir = decomp_dir / "functions"
        if not functions_dir.is_dir():
            functions_dir = decomp_dir
        json_path = functions_dir / source.with_suffix(".json").name

    if not json_path.exists():
        return None

    with open(json_path) as f:
        return json.load(f)


def _extract_alloc_name(alloc_call):
    """Extract allocation function name from semgrep message.

    'allocation: RTMP_AllocateFragPacketBuffer(0x800)' -> 'RTMP_AllocateFragPacketBuffer'
    'allocation: kmalloc(0x200)' -> 'kmalloc'
    """
    m = re.match(r"allocation:\s*(\w+)\(", alloc_call)
    if m:
        return m.group(1)
    return None


def find_alloc_call_site(sidecar, alloc_call):
    """Find binary address of allocation call from sidecar calls list."""
    name = _extract_alloc_name(alloc_call)
    if not name:
        return None

    for call in sidecar.get("calls", []):
        if call.get("name") == name or call.get("target_name") == name:
            return int(call["call_site"], 16)
    return None


def find_guard_address(asm_path, guard_const, body_start, body_end):
    """Find instruction address that loads or uses the guard constant.

    Searches assembly file for instructions containing the constant
    within the function body range.
    """
    asm_path = Path(asm_path)
    if not asm_path.exists():
        return None

    hex_const = f"0x{guard_const:x}"
    hex_const_upper = f"0x{guard_const:X}"
    # Also search for the raw value in addiu/ori-style immediates
    signed_const = guard_const if guard_const < 0x8000 else guard_const - 0x10000

    with open(asm_path) as f:
        for line in f:
            m = re.match(r"([0-9a-fA-F]+):", line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            if addr < body_start or addr > body_end:
                continue
            if hex_const in line or hex_const_upper in line:
                return addr
            if signed_const != guard_const and f"0x{signed_const & 0xffff:x}" in line:
                return addr
    return None


def _find_assembly_path(decomp_dir, source_file):
    """Find assembly file corresponding to a decompiled .c file."""
    decomp_dir = Path(decomp_dir)
    stem = Path(source_file).stem
    asm_dir = decomp_dir / "assembly"
    if asm_dir.is_dir():
        asm_path = asm_dir / f"{stem}.s"
        if asm_path.exists():
            return asm_path
    return None


def resolve_candidate(candidate, decomp_dir):
    """Enrich candidate dict with binary addresses from sidecar data.

    Returns dict with added keys: func_addr, alloc_call_site, guard_addr, func_end.
    Returns None if critical addresses cannot be resolved.
    """
    source_file = candidate.get("file", "")
    decomp_dir = Path(decomp_dir)

    func_addr = address_from_path(source_file)

    sidecar = load_sidecar(decomp_dir, source_file)
    if not sidecar:
        return None

    body_ranges = sidecar.get("body_ranges", [])
    if not body_ranges:
        return None
    body_start = int(body_ranges[0]["start"], 16)
    body_end = int(body_ranges[-1]["end"], 16)

    alloc_call_site = find_alloc_call_site(sidecar, candidate.get("alloc_call", ""))

    asm_path = _find_assembly_path(decomp_dir, source_file)
    guard_addr = None
    if asm_path:
        guard_addr = find_guard_address(
            asm_path, candidate["guard_const"], body_start, body_end
        )

    return {
        **candidate,
        "func_addr": func_addr,
        "func_end": body_end,
        "body_start": body_start,
        "body_end": body_end,
        "alloc_call_site": alloc_call_site,
        "guard_addr": guard_addr,
    }
