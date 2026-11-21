# Testing

## Unit tests

```bash
make test   # fast pure-python unit tests (no Ghidra or Docker)
```

No driver binary lives in the repo. Unit tests build pcode models in memory.

## End-to-end tests

```bash
make e2e    # Docker: cross-compile authored MIPS C cases and run the full
            # ghidra-decomp -> detect -> Z3 pipeline against them
```

The end-to-end suite (`tests/e2e/`) cross-compiles its own `pos_*`/`neg_*` cases to
MIPS:LE:32 and ARM:LE:32 shared objects and exercises the real pipeline. Cases are
organized by category: `allocs/`, `guards/`, `negatives/`, `sinks/` (string, I/O,
wide-char, buffered I/O), `unguarded/`.

### Requirements

- Docker
- Host Ghidra (`GHIDRA_INSTALL_DIR`, Java 23+)
