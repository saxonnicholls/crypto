#!/usr/bin/env python3
#
#  generate_fndsa_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts the known-answer tests of the Falcon round-3 submission (falcon-round3.zip, KAT/falcon512-KAT.rsp and
#  KAT/falcon1024-KAT.rsp) into tests/fixtures/fndsa/. The archive is downloaded by hand from
#  https://falcon-sign.info and unpacked into a directory of its own, which is passed here; nothing is fetched.
#  Each source file is pinned by SHA-256: a different file is refused.
#
#      python3 -I scripts/generate_fndsa_fixtures.py --source DIR           write the fixtures
#      python3 -I scripts/generate_fndsa_fixtures.py --source DIR --check   compare, write nothing
#
#  DIR is the directory holding falcon512-KAT.rsp and falcon1024-KAT.rsp (falcon-round3/KAT). The first 25 of each
#  file's 100 tests are kept (messages of 33 to 825 bytes): the public key, the message and the signed message of
#  the NIST API. The seed and the private key are not: this library does not sign.
#

import argparse
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "tests", "fixtures", "fndsa")

URL = "https://falcon-sign.info/falcon-round3.zip"
ARCHIVE_SHA256 = "d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47"
LICENCE = "MIT (the Falcon reference implementation and its test vectors)"
TESTS = 25

# degree: (public key bytes, SHA-256 of the KAT file)
SETS = {
    512: (897, "dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd"),
    1024: (1793, "036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d"),
}


def die(message):
    sys.exit("generate_fndsa_fixtures: " + message)


def convert(text, degree):
    pk_bytes, sha256 = SETS[degree]
    if not text.startswith(f"# Falcon-{degree}\n"):
        die(f"the Falcon-{degree} KAT does not start with its name")
    lines = [
        f"# Falcon-{degree} known-answer tests: KAT/falcon{degree}-KAT.rsp of {URL}",
        f"# (archive SHA-256 {ARCHIVE_SHA256}), the first {TESTS} of 100, converted by",
        f"# scripts/generate_fndsa_fixtures.py; source SHA-256 {sha256}; licence {LICENCE}",
        "# count pk msg sm      sm is the NIST API's signed message: length of the signature (2 bytes), nonce (40), msg, signature",
    ]
    tests, current = [], {}
    for line in text.splitlines():
        if " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        if key == "count":
            current = {"count": int(value)}
            tests.append(current)
        elif key in ("mlen", "smlen"):
            current[key] = int(value)
        elif key in ("seed", "msg", "pk", "sk", "sm"):
            current[key] = bytes.fromhex(value)
        else:
            die(f"an unknown field {key!r}")
    if [t["count"] for t in tests] != list(range(100)):
        die(f"the Falcon-{degree} KAT is not tests 0 to 99")
    for t in tests[:TESTS]:
        if len(t["pk"]) != pk_bytes or len(t["msg"]) != t["mlen"] or len(t["sm"]) != t["smlen"]:
            die(f"Falcon-{degree} test {t['count']} has a field of the wrong length")
        lines.append(" ".join([str(t["count"]), t["pk"].hex(), t["msg"].hex(), t["sm"].hex()]))
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Convert the Falcon round-3 known-answer tests into tests/fixtures/fndsa/.")
    parser.add_argument("--source", required=True, help="the directory holding falcon512-KAT.rsp and falcon1024-KAT.rsp")
    parser.add_argument("--check", action="store_true", help="compare with the fixtures, write nothing")
    args = parser.parse_args()
    stale = []
    for degree, (_, sha256) in SETS.items():
        with open(os.path.join(args.source, f"falcon{degree}-KAT.rsp"), "rb") as f:
            raw = f.read()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != sha256:
            die(f"falcon{degree}-KAT.rsp has SHA-256 {digest}, not the pinned {sha256}")
        text = convert(raw.decode("ascii"), degree)
        name = f"falcon{degree}_kat.txt"
        path = os.path.join(OUT, name)
        if args.check:
            if not os.path.exists(path) or open(path, encoding="ascii").read() != text:
                stale.append(name)
        else:
            os.makedirs(OUT, exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
            print(f"wrote tests/fixtures/fndsa/{name}: {TESTS} rows")
    if stale:
        die("out of date: " + ", ".join(stale))
    if args.check:
        print("tests/fixtures/fndsa is what the sources give")


if __name__ == "__main__":
    main()
