"""Write-sink identification from the resolved ``calls`` array.

v1 covers *call* sinks only: library copies whose length operand is a positional
argument. Loop / ``STORE``-under-back-edge sinks are a documented follow-up.

``SINK_SPECS`` maps a callee name to the positional index of its length/size
argument (0-based, as it appears in ``calls[].args`` with the call target already
stripped). ``None`` marks a sink whose copied length is not a simple positional
count (e.g. ``strcpy`` copies until NUL); we still record it but cannot bound it
by a length operand yet.
"""

SINK_SPECS = {
    # --- copy / move ---
    "memcpy": 2,
    "memmove": 2,
    "__memcpy": 2,
    "__memmove": 2,
    "_memcpy": 2,
    "_memmove": 2,
    "memset": 2,
    # --- kernel copy ---
    "copy_from_user": 2,
    "_copy_from_user": 2,
    "copy_to_user": 2,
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
}

# Destination-buffer argument index, when it is NOT arg 0. ``copy_to_user`` writes
# the USER pointer at arg0; the bounded buffer at risk is the KERNEL source at
# arg1, so capacity must be recovered for arg1, not arg0.
SINK_DEST = {
    "copy_to_user": 1,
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
}


class Sink:
    __slots__ = ("callee", "dest_vn", "length_size", "length_vn", "op", "seq")

    def __init__(self, seq, callee, length_vn, length_size, dest_vn, op):
        self.seq = seq
        self.callee = callee
        self.length_vn = length_vn  # varnode id of the length operand, or None
        self.length_size = length_size  # byte width of that operand, or None
        self.dest_vn = dest_vn  # varnode id of the destination pointer, or None
        self.op = op


def find_sinks(func):
    """Return the write sinks in ``func`` that have a positional length operand.

    The destination buffer is positional arg 0 unless overridden in
    :data:`SINK_DEST` (e.g. ``copy_to_user``, whose bounded buffer is arg 1).
    """
    out = []
    for call in func.calls:
        callee = call.get("callee") or ""
        if callee not in SINK_SPECS:
            continue
        idx = SINK_SPECS[callee]
        args = call.get("args", [])
        length_vn = None
        length_size = None
        if idx is not None and idx < len(args):
            arg = args[idx]
            length_vn = arg.get("vn")
            length_size = arg.get("size")
        # Only sinks we can bound by a length varnode are useful downstream.
        if length_vn is None:
            continue
        dest_idx = SINK_DEST.get(callee, 0)
        dest_vn = args[dest_idx].get("vn") if dest_idx < len(args) else None
        out.append(Sink(call["seq"], callee, length_vn, length_size, dest_vn, call))
    return out
