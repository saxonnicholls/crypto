#!/usr/bin/env python3
#
#  generate_hqc_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts the known-answer tests of the HQC reference implementation, release v5.1.0, into tests/fixtures/hqc/.
#  The repository is cloned by hand into a directory of its own and passed here; nothing is fetched. Every source
#  file is pinned by SHA-256: a different file is refused.
#
#      git clone --branch v5.1.0 https://gitlab.com/pqc-hqc/hqc.git DIR
#      python3 -I scripts/generate_hqc_fixtures.py --source DIR           write the fixtures
#      python3 -I scripts/generate_hqc_fixtures.py --source DIR --check   compare, write nothing
#
#  kats/ref/hqc-N/PQCkemKAT_32.rsp (100 tests a parameter set) becomes hqc_N_kat.txt: every test, with the
#  encapsulation key and the ciphertext (kilobytes each) replaced by their SHA-256. The test reproduces both from
#  the seed and compares the hashes, which is a comparison of every byte.
#
#  kats/rs/hqc-N/rs.tv (8 scenarios of 100 Reed-Solomon decodings) becomes hqc_N_rs.txt: the first 25 of each
#  scenario, every field kept.
#

import argparse
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "tests", "fixtures", "hqc")

URL = "https://gitlab.com/pqc-hqc/hqc"
TAG = "v5.1.0"
COMMIT = "06567ccbad10580d78dd7863b15d23f41076d57f"
LICENCE = "public domain (the repository's LICENSE)"
RS_SAMPLES = 25

# parameter set: (ek bytes, ciphertext bytes, message bytes, code word bytes, SHA-256 of the KAT, SHA-256 of rs.tv)
SETS = {
    1: (2241, 4433, 16, 46, "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e",
        "745b727bbbd679649346d41e799bd8d07afd9fab1e955c5a4c8371786b41c2a3"),
    3: (4514, 8978, 24, 56, "7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff",
        "57b316d844a53d47dcdc9ee6e120cbe30d815bec4ac0aa753d8c10d0dcc81f76"),
    5: (7237, 14421, 32, 90, "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb",
        "c84b656037b87e1d880ddbee6297a06bb23ebcf4a715da738835947c0be07785"),
}


def die(message):
    sys.exit("generate_hqc_fixtures: " + message)


def read_pinned(path, sha256):
    with open(path, "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != sha256:
        die(f"{path} has SHA-256 {digest}, not the pinned {sha256}")
    return raw.decode("ascii")


def convert_kat(text, level):
    ek_bytes, ct_bytes, _, _, sha256, _ = SETS[level]
    if not text.startswith(f"# HQC-{level}\n"):
        die(f"the HQC-{level} KAT does not start with its name")
    lines = [
        f"# HQC-{level} known-answer tests: kats/ref/hqc-{level}/PQCkemKAT_32.rsp of {URL} at {TAG} ({COMMIT}),",
        f"# converted by scripts/generate_hqc_fixtures.py; source SHA-256 {sha256}; licence {LICENCE}",
        "# count seed(48 bytes, for the NIST AES-256 CTR DRBG) sha256(pk) sk sha256(ct) ss",
    ]
    tests = []
    current = {}
    for line in text.splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        if key == "count":
            current = {"count": value}
            tests.append(current)
        elif key in ("seed", "pk", "sk", "ct", "ss"):
            current[key] = bytes.fromhex(value)
        else:
            die(f"an unknown field {key!r}")
    if [t["count"] for t in tests] != [str(i) for i in range(100)]:
        die(f"the HQC-{level} KAT is not tests 0 to 99")
    for t in tests:
        if (len(t["seed"]), len(t["pk"]), len(t["sk"]), len(t["ct"]), len(t["ss"])) != (48, ek_bytes, 32, ct_bytes, 32):
            die(f"HQC-{level} test {t['count']} has a field of the wrong length")
        lines.append(" ".join([t["count"], t["seed"].hex(), hashlib.sha256(t["pk"]).hexdigest(), t["sk"].hex(),
                               hashlib.sha256(t["ct"]).hexdigest(), t["ss"].hex()]))
    return "\n".join(lines) + "\n"


def convert_rs(text, level):
    _, _, k, n1, _, sha256 = SETS[level]
    delta = (n1 - k) // 2
    lengths = {"message": k, "codeword": n1, "corrupted": n1, "syndromes": 2 * delta, "sigma": delta + 1,
               "error_positions": k, "decoded": k}
    order = list(lengths)
    lines = [
        f"# HQC-{level} Reed-Solomon vectors: kats/rs/hqc-{level}/rs.tv of {URL} at {TAG} ({COMMIT}), the first",
        f"# {RS_SAMPLES} samples of each scenario, converted by scripts/generate_hqc_fixtures.py; source SHA-256",
        f"# {sha256}; licence {LICENCE}",
        "# scenario " + " ".join(order),
    ]
    scenario, taken, sample, scenarios = None, 0, None, 0

    def flush():
        nonlocal sample, taken
        if sample is None:
            return
        if list(sample) != order:
            die(f"a sample of {scenario} does not have its seven fields in order")
        if taken < RS_SAMPLES:
            lines.append(" ".join([scenario] + [sample[f] for f in order]))
            taken += 1
        sample = None

    for line in text.splitlines():
        if line.startswith("# ===== BEGIN SCENARIO: "):
            scenario, taken = line.split(": ", 1)[1].split(" ")[0], 0
            scenarios += 1
        elif line.startswith("# ===== END SCENARIO"):
            flush()
            if taken != RS_SAMPLES:
                die(f"scenario {scenario} has fewer than {RS_SAMPLES} samples")
        elif line.startswith("# sample "):
            flush()
            sample = {}
        elif " = " in line:
            key, value = line.split(" = ", 1)
            data = bytes.fromhex(value.replace(" ", ""))
            if key not in lengths or len(data) != lengths[key]:
                die(f"field {key!r} of {scenario} is unknown or of the wrong length")
            sample[key] = data.hex()
    if scenarios != 8:
        die(f"the HQC-{level} Reed-Solomon vectors do not have 8 scenarios")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Convert the HQC reference implementation's known-answer tests into tests/fixtures/hqc/.")
    parser.add_argument("--source", required=True, help="a checkout of the HQC repository at v5.1.0")
    parser.add_argument("--check", action="store_true", help="compare with the fixtures, write nothing")
    args = parser.parse_args()
    outputs = {}
    for level, (_, _, _, _, kat_sha, rs_sha) in SETS.items():
        kat = read_pinned(os.path.join(args.source, "kats", "ref", f"hqc-{level}", "PQCkemKAT_32.rsp"), kat_sha)
        rs = read_pinned(os.path.join(args.source, "kats", "rs", f"hqc-{level}", "rs.tv"), rs_sha)
        outputs[f"hqc_{level}_kat.txt"] = convert_kat(kat, level)
        outputs[f"hqc_{level}_rs.txt"] = convert_rs(rs, level)
    stale = []
    for name, text in outputs.items():
        path = os.path.join(OUT, name)
        if args.check:
            if not os.path.exists(path) or open(path, encoding="ascii").read() != text:
                stale.append(name)
        else:
            os.makedirs(OUT, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
            print(f"wrote tests/fixtures/hqc/{name}: {text.count(chr(10)) - text.count('#')} rows")
    if stale:
        die("out of date: " + ", ".join(stale))
    if args.check:
        print("tests/fixtures/hqc is what the sources give")


if __name__ == "__main__":
    main()
