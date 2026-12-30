# binprobe

[![CI](https://github.com/totekuh/binprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/totekuh/binprobe/actions/workflows/ci.yml)

**Static vulnerability scanner for compiled binaries.**

Feed it firmware, kernel modules, or any ELF and get back proven vulnerabilities: buffer overflows, command injection, integer overflows, and read-past-buffer — each backed by a Z3 bitvector proof.

## Quick demo

```c
// demo.c — minimal network service with a classic overflow
#include <sys/socket.h>
#include <string.h>
#include <stdio.h>

struct packet {
    unsigned int type;
    unsigned int length;
    char payload[];
};

void handle_packet(int sock) {
    char buf[256];
    struct packet hdr;
    recv(sock, &hdr, sizeof(hdr), 0);
    if (hdr.type == 1) {
        recv(sock, buf, hdr.length, 0);  // overflow: length is attacker-controlled
        printf("got %u bytes\n", hdr.length);
    }
}

int main() { return 0; }
```

```bash
$ gcc -o demo demo.c
$ binprobe scan demo
```

```
handle_packet @ 00101149_023abf722b60fc205f81808e_handle_packet.pcode.json
    sink:       recv
    capacity:   0x100 (256 bytes) via stack local local_108[256] [capacity: medium (estimated)]
    guard:      no bounds check
    example:    unbounded — attacker-controlled length, no upper bound
    confidence: high
    tier:       confirmed-bounded
    z3:         sat
```

The per-function filename carries an address-and-hash prefix (`00101149_<hash>_`)
that varies by binary; it is shown here in full but can be ignored when reading output.

binprobe decompiles the binary via Ghidra, extracts high-pcode, runs sink-anchored data-flow analysis, and uses Z3 to prove the overflow is reachable with a concrete witness value.

## Prerequisites

- [**Ghidra**](https://ghidra-sre.org/) 11.x+ — the NSA reverse engineering framework
  (~700 MB). Set `GHIDRA_INSTALL_DIR` to the install path.
- **Java 17+** (OpenJDK recommended) — required by Ghidra.
- **Python 3.10+**
- `ghidra-decomp` 1.7.1+ — installed automatically as a dependency. Wraps Ghidra's
  headless analyzer to produce high-pcode JSON. Not needed when passing a directory of
  pre-generated `*.pcode.json`.

## Installation

```bash
pipx install binprobe          # from a local clone
# or, once published to PyPI:
# pip install binprobe
```

## Documentation

| Guide | Description |
|-------|-------------|
| [Capabilities](docs/capabilities.md) | Detection strategies, Z3 usage, CVE validation |
| [How it works](docs/how-it-works.md) | Detection pipeline, capacity linking, checker architecture |
| [Limitations](docs/limitations.md) | Known gaps, reliability guarantees |

## Commands

```
binprobe [OPTIONS] COMMAND
  -v, --verbose              Enable debug logging
  -V, --version              Show version and exit

binprobe scan TARGET         Full pipeline: decompile + detect + verify
  -o, --output DIR           Results output directory
  --json-output              JSON instead of human-readable report
  --sarif                    SARIF 2.1.0 output
  --confidence [high|medium|low]  Minimum finding confidence level
  --min-gap N                Filter by minimum gap (bytes)
  --function NAME            Scan only this function (exact name match)
  --entry-point NAME         Only findings reachable from this entry point
                             (forward callgraph walk, repeatable)
  --checker NAME             Run only named checkers (repeatable)
  --gdt PATH                 Ghidra .gdt type archive for decompilation
  --jobs N                   Parallel workers (0 = per CPU, 1 = serial)
  --force-decomp             Force re-decompilation
  --force-rescan             Force re-detection even if cached results exist
  --deep                     Show caller templates for cmd-injection wrappers

binprobe cache list|clear|info   Manage decompilation cache
binprobe results list|show|clear Manage scan results cache

Exit codes: 0 = no findings, 1 = findings present, 2 = analysis error
```

## License

MIT
