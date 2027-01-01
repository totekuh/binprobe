"""Sink identification from the resolved ``calls`` array.

v1 covers *call* sinks only: library copies and comparisons whose length operand
is a positional argument. Loop / ``STORE``-under-back-edge sinks are a documented
follow-up.

``SINK_SPECS`` maps a callee name to the positional index of its length/size
argument (0-based, as it appears in ``calls[].args`` with the call target already
stripped). ``None`` marks a sink whose copied length is not a simple positional
count (e.g. ``strcpy`` copies until NUL); these are tracked in ``SINK_SPECS`` for
future use but skipped by ``find_sinks`` (no positional length operand).

``READ_OOB_SINKS`` lists sinks where the overflow is a read (CWE-125), not a
write (CWE-787). Used by SARIF routing to assign the correct rule ID.
"""

SINK_SPECS = {
    # --- copy / move ---
    "memcpy": 2,
    "memmove": 2,
    "mempcpy": 2,
    "__memcpy": 2,
    "__memmove": 2,
    "__mempcpy": 2,
    "_memcpy": 2,
    "_memmove": 2,
    "memset": 2,
    # --- project-specific wrappers (same arg layout as libc) ---
    "os_memcpy": 2,  # wpa_supplicant (non-macro build)
    "os_memmove": 2,
    "os_memset": 2,
    "zmemcpy": 2,  # zlib
    # --- kernel copy ---
    "copy_from_user": 2,
    "_copy_from_user": 2,
    "__copy_from_user": 2,
    "copy_to_user": 2,
    "__copy_to_user": 2,
    "_copy_to_user": 2,
    "strncpy_from_user": 2,
    # --- string with length ---
    "strncpy": 2,
    "strncat": 2,
    "strlcpy": 2,
    "strlcat": 2,
    "strscpy": 2,
    "stpcpy": None,
    "stpncpy": 2,
    # --- wide-char copy / string ---
    "wmemcpy": 2,
    "wmemmove": 2,
    "wmemset": 2,
    "wcsncpy": 2,
    "wcsncat": 2,
    "wcscpy": None,
    "wcscat": None,
    # --- printf ---
    "snprintf": 1,
    "vsnprintf": 1,
    "strcpy": None,
    "strcat": None,
    "sprintf": None,
    "vsprintf": None,
    # --- I/O sinks (write into buffer) ---
    "recv": 2,
    "recvfrom": 2,
    "read": 2,
    "pread": 2,
    "pread64": 2,
    "fgets": 1,
    # --- I/O sinks (read from buffer — OOB read) ---
    "write": 2,
    "send": 2,
    "sendto": 2,
    # --- comparison sinks (read OOB of either buffer) ---
    "memcmp": 2,
    "strncmp": 2,
    "strncasecmp": 2,
    "bcmp": 2,
    # --- buffered I/O (length = size * count) ---
    "fread": {"count": 2, "size": 1},
    "fwrite": {"count": 2, "size": 1},
    # --- inherently unsafe / legacy ---
    "gets": None,
    "gets_s": 1,
    # --- path resolution (NUL-terminated, no length arg) ---
    "realpath": None,
    "getwd": None,
    # --- FORTIFY_SOURCE __*_chk variants ---
    # destlen appended; length arg index unchanged from base function.
    "__memcpy_chk": 2,
    "__memmove_chk": 2,
    "__memset_chk": 2,
    "__mempcpy_chk": 2,
    "__strncpy_chk": 2,
    "__strncat_chk": 2,
    "__stpncpy_chk": 2,
    "__strlcpy_chk": 2,
    "__strlcat_chk": 2,
    "__snprintf_chk": 1,
    "__vsnprintf_chk": 1,
    # I/O _chk: buflen appended, length index unchanged
    "__read_chk": 2,
    "__pread_chk": 2,
    "__pread64_chk": 2,
    "__recv_chk": 2,
    "__recvfrom_chk": 2,
    # shifted args: destsize inserted at arg 1
    "__fgets_chk": 2,
    "__fread_chk": {"count": 3, "size": 2},
}

WCHAR_SINKS = {"wmemcpy", "wmemmove", "wmemset", "wcsncpy", "wcsncat"}

# Search functions that return a pointer INTO their haystack argument (or NULL).
# A length computed as ``strchr(h, c) - h`` is therefore non-negative whenever
# the NULL return is excluded — used by the guard solver to suppress the
# signed-wrap artifact on pointer-difference lengths. Value = haystack arg index
# (0-based, as it appears in ``calls[].args`` with the call target stripped).
SEARCH_SINKS = {
    "strchr": 0,
    "strrchr": 0,
    "strchrnul": 0,
    "index": 0,
    "rindex": 0,
    "strstr": 0,
    "strcasestr": 0,
    "strpbrk": 0,
    "memchr": 0,
    "memrchr": 0,
}

READ_OOB_SINKS = {
    "memcmp",
    "strncmp",
    "strncasecmp",
    "bcmp",
    "write",
    "send",
    "sendto",
    "fwrite",
}

# Destination-buffer argument index, when it is NOT arg 0. ``copy_to_user`` writes
# the USER pointer at arg0; the bounded buffer at risk is the KERNEL source at
# arg1, so capacity must be recovered for arg1, not arg0.
SINK_DEST = {
    "copy_to_user": 1,
    "__copy_to_user": 1,
    "_copy_to_user": 1,
    # I/O read-into-buffer: fd is arg0, buffer is arg1
    "recv": 1,
    "recvfrom": 1,
    "read": 1,
    "pread": 1,
    "pread64": 1,
    # I/O read-from-buffer: fd is arg0, source buffer is arg1
    "write": 1,
    "send": 1,
    "sendto": 1,
    # path resolution: realpath(path, resolved_path) writes into arg1
    "realpath": 1,
    # FORTIFY I/O _chk: same dest index as base
    "__read_chk": 1,
    "__pread_chk": 1,
    "__pread64_chk": 1,
    "__recv_chk": 1,
    "__recvfrom_chk": 1,
}


class Sink:
    __slots__ = (
        "callee",
        "dest_vn",
        "length_multiplier",
        "length_size",
        "length_vn",
        "op",
        "seq",
    )

    def __init__(self, seq, callee, length_vn, length_size, dest_vn, op, length_multiplier=1):
        self.seq = seq
        self.callee = callee
        self.length_vn = length_vn  # varnode id of the length operand, or None
        self.length_size = length_size  # byte width of that operand, or None
        self.dest_vn = dest_vn  # varnode id of the destination pointer, or None
        self.op = op
        self.length_multiplier = length_multiplier  # for product sinks (fread: size*count)


def _resolve_product_sink(args, spec):
    """For a product sink (e.g. fread), resolve one constant factor and one variable.

    Returns ``(length_vn, length_size, multiplier)`` or ``(None, None, 1)``
    when both args are variable or both are constant.
    """
    size_idx, count_idx = spec["size"], spec["count"]
    size_arg = args[size_idx] if size_idx < len(args) else {}
    count_arg = args[count_idx] if count_idx < len(args) else {}
    sc, cc = size_arg.get("const"), count_arg.get("const")
    if sc is not None and cc is not None:
        return None, None, 1  # both constant — fixed-size, not interesting
    if sc is not None and sc >= 1:
        return count_arg.get("vn"), count_arg.get("size"), sc
    if cc is not None and cc >= 1:
        return size_arg.get("vn"), size_arg.get("size"), cc
    return None, None, 1  # both variable — can't reason about product


def find_sinks(func):
    """Return the write sinks in ``func`` that have a positional length operand.

    The destination buffer is positional arg 0 unless overridden in
    :data:`SINK_DEST` (e.g. ``copy_to_user``, whose bounded buffer is arg 1).
    Product sinks (e.g. ``fread``: length = size * count) are supported when one
    factor is a constant; the constant becomes :attr:`Sink.length_multiplier`.
    """
    out = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if callee not in SINK_SPECS:
            continue
        spec = SINK_SPECS[callee]
        args = call.get("args", [])
        length_vn = None
        length_size = None
        multiplier = 1
        if isinstance(spec, dict):
            length_vn, length_size, multiplier = _resolve_product_sink(args, spec)
        elif spec is not None and spec < len(args):
            arg = args[spec]
            length_vn = arg.get("vn")
            length_size = arg.get("size")
        if length_vn is None:
            continue
        if callee in WCHAR_SINKS:
            multiplier *= 4
        dest_idx = SINK_DEST.get(callee, 0)
        dest_vn = args[dest_idx].get("vn") if dest_idx < len(args) else None
        out.append(Sink(call["seq"], callee, length_vn, length_size, dest_vn, call, multiplier))
    return out
