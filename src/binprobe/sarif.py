"""SARIF 2.1.0 serialization of verification results.

Turns the dict returned by :func:`binprobe.verifier.verify_all` into a
SARIF log so findings drop into code-scanning dashboards and IDEs. Confirmed
(Z3-sat) candidates become ``error`` results; unconfirmed ones are omitted by
default. We only have addresses, not source lines, so the sink address goes into
a logical location and the raw candidate/z3 fields ride along in ``properties``.
"""

from . import __version__

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

RULE_ID = "guard-capacity-mismatch"
RULE_ID_UNGUARDED = "unguarded-copy"
RULE_ID_STORE_EXTENT = "store-extent-overflow"
RULE_ID_READ_OOB = "read-oob"
RULE_ID_CMD_INJECTION = "cmd-injection-provenance"
RULE_ID_INT_OVERFLOW = "integer-overflow-alloc"

_RULE = {
    "id": RULE_ID,
    "name": "GuardCapacityMismatch",
    "shortDescription": {
        "text": "Bounds check permits more bytes than the destination buffer holds"
    },
    "fullDescription": {
        "text": (
            "A write sink is guarded by a bounds check whose constant exceeds the "
            "destination buffer's allocated capacity, so a length exists that passes "
            "the guard yet overflows the buffer."
        )
    },
    "defaultConfiguration": {"level": "error"},
    "relationships": [
        {
            "target": {"id": "787", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_RULE_UNGUARDED = {
    "id": RULE_ID_UNGUARDED,
    "name": "UnguardedCopy",
    "shortDescription": {"text": "Copy sink with runtime-variable length and no bounds check"},
    "fullDescription": {
        "text": (
            "A write sink copies a runtime-variable number of bytes into a "
            "fixed-size buffer with no dominating branch constraining the length."
        )
    },
    "defaultConfiguration": {"level": "error"},
    "relationships": [
        {
            "target": {"id": "120", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_RULE_STORE_EXTENT = {
    "id": RULE_ID_STORE_EXTENT,
    "name": "StoreExtentOverflow",
    "shortDescription": {"text": "Aggregate writes through parameter exceed guard guarantee"},
    "fullDescription": {
        "text": (
            "A function's dominating bounds check on a size parameter guarantees "
            "fewer bytes than the aggregate constant-sized writes through the "
            "buffer parameter actually reach."
        )
    },
    "defaultConfiguration": {"level": "error"},
    "relationships": [
        {
            "target": {"id": "787", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_RULE_READ_OOB = {
    "id": RULE_ID_READ_OOB,
    "name": "ReadOutOfBounds",
    "shortDescription": {"text": "Read sink accesses more bytes than buffer holds"},
    "fullDescription": {
        "text": (
            "A read sink (comparison or I/O send) accesses a runtime-variable "
            "number of bytes from a fixed-size buffer. The guard permits more "
            "bytes than the buffer holds, or no guard exists."
        )
    },
    "defaultConfiguration": {"level": "error"},
    "relationships": [
        {
            "target": {"id": "125", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_RULE_CMD_INJECTION = {
    "id": RULE_ID_CMD_INJECTION,
    "name": "CmdInjectionProvenance",
    "shortDescription": {"text": "Command sink arg derives from non-constant source"},
    "fullDescription": {
        "text": (
            "A command execution sink receives an argument with a "
            "runtime-variable component. The data-flow origins are "
            "reported for manual review."
        )
    },
    "defaultConfiguration": {"level": "note"},
    "relationships": [
        {
            "target": {"id": "78", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_RULE_INT_OVERFLOW = {
    "id": RULE_ID_INT_OVERFLOW,
    "name": "IntegerOverflowAlloc",
    "shortDescription": {"text": "Allocation size wraps due to unchecked integer arithmetic"},
    "fullDescription": {
        "text": (
            "An allocator receives a size computed by multiplication or addition "
            "of a runtime-variable operand. The arithmetic can wrap past the "
            "bitvector width, producing a small allocation that subsequent "
            "writes overflow."
        )
    },
    "defaultConfiguration": {"level": "error"},
    "relationships": [
        {
            "target": {"id": "190", "toolComponent": {"name": "CWE"}},
            "kinds": ["superset"],
        }
    ],
}

_CWE_TAXONOMY = {
    "name": "CWE",
    "version": "4.15",
    "organization": "MITRE",
    "shortDescription": {"text": "Common Weakness Enumeration"},
    "isComprehensive": False,
    "taxa": [
        {"id": "787", "name": "Out-of-bounds Write"},
        {"id": "120", "name": "Buffer Copy without Checking Size of Input"},
        {"id": "125", "name": "Out-of-bounds Read"},
        {"id": "78", "name": "Improper Neutralization of Special Elements used in an OS Command"},
        {"id": "190", "name": "Integer Overflow or Wraparound"},
    ],
}


def _message(c):
    z = c.get("z3", {})
    parts = [
        f"{c.get('function', '?')}: {c.get('sink', '?')} overflow",
        f"capacity {c.get('alloc_hex', '?')} ({c.get('alloc_size', '?')} bytes)",
        f"guard {c.get('guard_check', '?')}",
        f"gap {z.get('gap', c.get('gap', '?'))} bytes",
        f"capacity link: {c.get('alloc_call', '?')} [{c.get('capacity_confidence', '?')}]",
    ]
    if z.get("data_size") is not None:
        parts.append(
            f"example: length {z['data_size']} bytes passes guard, "
            f"exceeds capacity by {z.get('overflow_bytes', '?')} bytes"
        )
    if z.get("signed_guard"):
        parts.append("signed guard: a negative length wraps to a huge copy")
    return " | ".join(str(p) for p in parts)


def _rule_id(c):
    from .pcode.analysis.sinks import READ_OOB_SINKS

    if c.get("sink") in READ_OOB_SINKS:
        return RULE_ID_READ_OOB
    model = c.get("z3", {}).get("model")
    if model == "cmd_injection":
        return RULE_ID_CMD_INJECTION
    if model == "int_overflow":
        return RULE_ID_INT_OVERFLOW
    if model == "unguarded_copy":
        return RULE_ID_UNGUARDED
    if model == "store_extent":
        return RULE_ID_STORE_EXTENT
    return RULE_ID


def _result(c, artifact_uri=None):
    # The analyzed artifact (the binary) when known; otherwise the per-function
    # pcode sidecar. The sidecar path is always kept in properties["pcode_file"].
    uri = artifact_uri or c.get("file", "")
    return {
        "ruleId": _rule_id(c),
        "level": "note" if c.get("guard_type") == "cmd_injection" else "error",
        "message": {"text": _message(c)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                },
                "logicalLocations": [
                    {
                        "name": c.get("function", ""),
                        "kind": "function",
                        "fullyQualifiedName": (
                            f"{c.get('function', '')}@{c.get('func_addr_hex', '')}"
                        ),
                    }
                ],
            }
        ],
        "properties": {
            **({"pcode_file": c["file"]} if c.get("file") else {}),
            **{
                k: c[k]
                for k in (
                    "function",
                    "sink",
                    "sink_addr",
                    "alloc_size",
                    "alloc_hex",
                    "alloc_call",
                    "guard_const",
                    "guard_hex",
                    "guard_check",
                    "guard_line",
                    "alloc_line",
                    "gap",
                    "cmp_op",
                    "signed",
                    "inclusive",
                    "width_bits",
                    "capacity_source",
                    "capacity_confidence",
                    "func_addr_hex",
                    "z3",
                )
                if k in c
            },
        },
    }


def to_sarif(results, artifact_uri=None):
    """Build a SARIF 2.1.0 log dict from a ``verify_all`` results dict.

    ``artifact_uri`` is the analyzed artifact (the binary) used for each result's
    physical location; without it the per-function pcode sidecar path is used.
    """
    confirmed = results.get("confirmed", [])
    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "binprobe",
                        "version": __version__,
                        "informationUri": "https://github.com/totekuh/binprobe",
                        "rules": [
                            _RULE,
                            _RULE_UNGUARDED,
                            _RULE_STORE_EXTENT,
                            _RULE_READ_OOB,
                            _RULE_CMD_INJECTION,
                            _RULE_INT_OVERFLOW,
                        ],
                    }
                },
                "taxonomies": [_CWE_TAXONOMY],
                "results": [_result(c, artifact_uri) for c in confirmed],
            }
        ],
    }
