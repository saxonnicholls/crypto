#!/usr/bin/env python3
#
#  compare_md.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Writes COMPARISON.md from the comparison benchmarks' JSON (compare/run.sh): one row an operation, one column a
#  library, and this library's time over the fastest other library's.
#

import argparse
import datetime
import json
import pathlib

OURS = "snicholls"
ORDER = ["libsecp256k1", "libsodium", "OpenSSL", "liboqs"]


def duration(ns):
    for unit, scale in (("s", 1e9), ("ms", 1e6), ("us", 1e3)):
        if ns >= scale:
            return f"{ns / scale:.2f} {unit}"
    return f"{ns:.0f} ns"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--environment", required=True)
    ap.add_argument("--min-time", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    environment = dict(line.split("=", 1) for line in pathlib.Path(args.environment).read_text().splitlines() if "=" in line)
    rows = {}   # operation (with its size) -> library -> nanoseconds
    for b in json.loads(pathlib.Path(args.json).read_text())["benchmarks"]:
        if b.get("run_type", "iteration") != "iteration" or b.get("error_occurred"):
            continue
        operation, library, *size = b["name"].split("/")
        scale = {"ns": 1, "us": 1e3, "ms": 1e6, "s": 1e9}[b["time_unit"]]
        key = operation + (f", {int(size[0]):,} bytes" if size else "")
        rows.setdefault(key, {})[library] = b["cpu_time"] * scale

    others = [lib for lib in ORDER if any(lib in r for r in rows.values())]
    out = [
        "# Comparison with other libraries",
        "",
        "The same operation on the same inputs, in one process on one machine: this library beside libsecp256k1,",
        "libsodium, OpenSSL and liboqs. Before anything is timed the libraries are made to agree, byte for byte where",
        "the operation is deterministic and by verifying each other's signature where it is not; a disagreement",
        "refuses the run (`compare/compare.cpp`). HQC is the one exception, explained below.",
        "",
        "**This file is generated.** Do not edit it: run `make compare` and commit the result.",
        "",
        "How to read it:",
        "",
        "- \"ratio\" is this library's time over the fastest other library's: 2.00x means this library takes twice as",
        "  long, 0.50x half as long.",
        "- The other libraries use hand-written assembly and vector instructions for these operations where they have",
        "  them (OpenSSL's AES-GCM, ChaCha20, P-256 and RSA; libsodium's ChaCha20 and Curve25519; libsecp256k1's field",
        "  arithmetic; liboqs's AVX2 or NEON code for ML-KEM and ML-DSA, chosen at run time, and OpenSSL's SHA-2",
        "  under its SLH-DSA). This library is portable C++ with none, and every secret path in it is constant time.",
        "- **HQC is timed, not matched.** It is not a standard yet: this library follows version 5.1 of its",
        "  specification (2026-11-09) and liboqs 0.16.0 the version of 2025-08-22, so neither opens the other's",
        "  ciphertext. The parameters, the sizes and the work are the same.",
        "- ML-DSA signing is hedged in both libraries: the number of rejected attempts varies, and the time is the",
        "  mean. liboqs's key generation and HQC encapsulation draw their randomness inside the timed call.",
        "- The numbers are from a container, so they rank and give ratios; they are not a machine's best.",
        "",
        "| | |",
        "| --- | --- |",
        f"| date | {datetime.date.today().isoformat()} |",
        f"| machine | {environment.get('cpu', 'unknown')} |",
        f"| OS | {environment.get('os', 'unknown')} (the oracle image) |",
        f"| compiler | {environment.get('compiler', 'unknown')}, Release |",
        f"| compared with | {environment.get('libraries', 'unknown')} |",
        f"| min time per benchmark | {args.min_time} s |",
        "",
        "| operation | snicholls | " + " | ".join(others) + " | ratio |",
        "| --- | ---: | " + " | ".join("---:" for _ in others) + " | ---: |",
    ]
    for operation, by_library in rows.items():
        ours = by_library.get(OURS)
        theirs = [by_library[lib] for lib in others if lib in by_library]
        ratio = f"{ours / min(theirs):.2f}x" if ours and theirs else ""
        cells = [duration(by_library[lib]) if lib in by_library else "" for lib in others]
        out.append(f"| `{operation}` | {duration(ours) if ours else ''} | " + " | ".join(cells) + f" | {ratio} |")
    out.append("")
    pathlib.Path(args.out).write_text("\n".join(out))
    print(f"compare_md: wrote {args.out}, {len(rows)} operations")


if __name__ == "__main__":
    main()
