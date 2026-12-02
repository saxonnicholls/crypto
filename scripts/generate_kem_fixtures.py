#!/usr/bin/env python3
#
#  generate_kem_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts the official test vectors of the key-encapsulation mechanisms into the line-based fixtures the tests
#  read at run time:
#
#    - NIST's ACVP vectors for ML-KEM (https://github.com/usnistgov/ACVP-Server, gen-val/json-files/
#      ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203, each one's internalProjection.json), into
#      tests/fixtures/acvp/ml_kem_<512|768|1024>.txt: every test of every group;
#    - Wycheproof's ML-KEM files (https://github.com/C2SP/wycheproof, testvectors_v1/mlkem_<n>_test.json,
#      _encaps_test.json, _keygen_seed_test.json and _semi_expanded_decaps_test.json, Apache-2.0), into
#      tests/fixtures/wycheproof/mlkem_<512|768|1024>.txt: see SUBSET below for what is kept;
#    - the "unlucky" vectors of C2SP's CCTV (https://github.com/C2SP/CCTV, ML-KEM/unluckysample/ML-KEM-<n>.txt,
#      CC0 1.0), whose matrix needs far more SHAKE128 output than usual (more than 575 bytes for one entry, a
#      chance of 2^-38), into tests/fixtures/cctv/ml_kem_unlucky.txt. They were made for the draft of FIPS 203,
#      whose key generation differs from the standard's (G(d) became G(d || k)), so d and z are dropped and the
#      vector is kept as what the standard did not change: encapsulation to ek with m, and decapsulation with dk;
#    - X-Wing's own test vectors, appendix C of the Internet-Draft's plain text
#      (https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-<nn>.txt), into
#      tests/fixtures/xwing/draft_<nn>.txt.
#
#  The JSON is downloaded by hand into directories of its own and passed here; this script never fetches anything,
#  so a fixture is reproducible from the recorded source files alone (their SHA-256 values are in
#  tests/fixtures/README.md and in each fixture's header).
#
#      python3 -I scripts/generate_kem_fixtures.py --acvp DIR --acvp-commit SHA \
#          --wycheproof DIR --wycheproof-commit SHA --cctv DIR --cctv-commit SHA \
#          --xwing draft-connolly-cfrg-xwing-kem-11.txt [--check]
#
#  --acvp DIR holds ML-KEM-keyGen-FIPS203/internalProjection.json and ML-KEM-encapDecap-FIPS203/
#  internalProjection.json; --wycheproof DIR holds the twelve mlkem_*.json files; --cctv DIR holds
#  unluckysample/ML-KEM-<512|768|1024>.txt. --check compares and writes nothing.
#
#  Fixture lines are "kind tcId field field ...", hex fields, "-" for an empty field.
#
#  Keys are long (a decapsulation key of ML-KEM-1024 is 3168 bytes), so where a key is only an expected output it
#  is stored as its SHA-256 (key generation: the test hashes what it generated), and where it is an input it is
#  stored whole.
#
#  SUBSET of Wycheproof, per parameter set, chosen to keep each fixture to a few hundred kilobytes without losing
#  a kind of case:
#    - keygen_seed: all 100 (as hashes);
#    - mlkem_<n>_test (seed, ciphertext, shared secret): every case with a flag (Strcmp, MalleableCiphertext),
#      every invalid case (wrong lengths), and the first FIRST of the 100 plain valid cases;
#    - encaps: every ModulusOverflow case, every wrong length, the three zero-secret / zero-error cases, the first
#      FIRST plain valid cases and the first FIRST "Public key not reduced" cases;
#    - semi_expanded_decaps: all.
#

import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
SETS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
FIRST = 5

ACVP_KEYGEN = "ML-KEM-keyGen-FIPS203/internalProjection.json"
ACVP_ENCDEC = "ML-KEM-encapDecap-FIPS203/internalProjection.json"


def field(x):
    return x.lower() if x else "-"


def digest(hex_text):
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


def load(path):
    raw = open(path, "rb").read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def passed(t):
    return "passed" if t["testPassed"] else "failed"


def acvp(source, commit):
    """ACVP: {fixture name: lines}. Every test of every group of the parameter set."""
    keygen, keygen_sha = load(os.path.join(source, ACVP_KEYGEN))
    encdec, encdec_sha = load(os.path.join(source, ACVP_ENCDEC))
    out = {}
    for name in SETS:
        lines = [
            "# NIST ACVP vectors for %s (FIPS 203), converted by scripts/generate_kem_fixtures.py" % name,
            "# Source: https://github.com/usnistgov/ACVP-Server at commit %s, gen-val/json-files/" % commit,
            "#   %s SHA-256 %s" % (ACVP_KEYGEN, keygen_sha),
            "#   %s SHA-256 %s" % (ACVP_ENCDEC, encdec_sha),
            "# Lines, every test of every group of this parameter set:",
            "#   keygen tcId d z SHA-256(ek) SHA-256(dk)      key generation (AFT)",
            "#   encap tcId ek m c k                          encapsulation (AFT)",
            "#   decap tcId passed|failed dk c k              decapsulation (VAL): k is what Decaps returns; for a",
            "#                                                modified ciphertext (failed) the implicit-rejection key",
            "#   dkcheck tcId passed|failed dk                the decapsulation-key check (VAL)",
            "#   ekcheck tcId passed|failed ek                the encapsulation-key check (VAL)",
        ]
        for g in keygen["testGroups"]:
            if g["parameterSet"] != name:
                continue
            for t in g["tests"]:
                lines.append("keygen %d %s %s %s %s" % (t["tcId"], field(t["d"]), field(t["z"]), digest(t["ek"]), digest(t["dk"])))
        for g in encdec["testGroups"]:
            if g["parameterSet"] != name:
                continue
            for t in g["tests"]:
                f = g["function"]
                if f == "encapsulation":
                    lines.append("encap %d %s %s %s %s" % (t["tcId"], field(t["ek"]), field(t["m"]), field(t["c"]), field(t["k"])))
                elif f == "decapsulation":
                    lines.append("decap %d %s %s %s %s" % (t["tcId"], passed(t), field(t["dk"]), field(t["c"]), field(t["k"])))
                elif f == "decapsulationKeyCheck":
                    lines.append("dkcheck %d %s %s" % (t["tcId"], passed(t), field(t["dk"])))
                elif f == "encapsulationKeyCheck":
                    lines.append("ekcheck %d %s %s" % (t["tcId"], passed(t), field(t["ek"])))
                else:
                    raise SystemExit("generate_kem_fixtures: unknown ACVP function %s" % f)
        out[os.path.join("acvp", "ml_kem_%s.txt" % name.split("-")[2])] = lines
    return out


def wycheproof(source, commit):
    """Wycheproof: {fixture name: lines}. The subset described at the top of this file."""
    out = {}
    for name in SETS:
        n = name.split("-")[2]
        files = ["mlkem_%s_keygen_seed_test.json" % n, "mlkem_%s_test.json" % n, "mlkem_%s_encaps_test.json" % n,
                 "mlkem_%s_semi_expanded_decaps_test.json" % n]
        data = {}
        lines = [
            "# Wycheproof testvectors_v1 for %s, converted by scripts/generate_kem_fixtures.py" % name,
            "# Source: https://github.com/C2SP/wycheproof at commit %s" % commit,
        ]
        for f in files:
            data[f], sha = load(os.path.join(source, f))
            lines.append("#   %s SHA-256 %s" % (f, sha))
        lines += [
            "# Licence: Apache-2.0 (the Wycheproof project's test vectors)",
            "# A subset (scripts/generate_kem_fixtures.py, SUBSET). Lines:",
            "#   keygen tcId result seed SHA-256(ek) SHA-256(dk)   keygen_seed_test: seed is d || z",
            "#   seed tcId result seed c K                         mlkem_test: decapsulation by the key of a seed",
            "#   encaps tcId result ek m c K                       encaps_test",
            "#   dk tcId result dk c K                             semi_expanded_decaps_test: an expanded key",
        ]
        for g in data[files[0]]["testGroups"]:
            for t in g["tests"]:
                lines.append("keygen %d %s %s %s %s" % (t["tcId"], t["result"], field(t["seed"]), digest(t["ek"]), digest(t["dk"])))
        plain = 0
        for g in data[files[1]]["testGroups"]:
            for t in g["tests"]:
                if t["result"] == "valid" and not t.get("flags"):
                    plain += 1
                    if plain > FIRST:
                        continue
                lines.append("seed %d %s %s %s %s" % (t["tcId"], t["result"], field(t["seed"]), field(t["c"]), field(t.get("K", ""))))
        plain = 0
        unreduced = 0
        for g in data[files[2]]["testGroups"]:
            for t in g["tests"]:
                comment = t.get("comment", "")
                if comment.startswith("Test vector based on"):
                    plain += 1
                    if plain > FIRST:
                        continue
                if comment == "Public key not reduced":
                    unreduced += 1
                    if unreduced > FIRST:
                        continue
                lines.append("encaps %d %s %s %s %s %s" % (t["tcId"], t["result"], field(t["ek"]), field(t["m"]),
                                                          field(t.get("c", "")), field(t.get("K", ""))))
        for g in data[files[3]]["testGroups"]:
            for t in g["tests"]:
                lines.append("dk %d %s %s %s %s" % (t["tcId"], t["result"], field(t["dk"]), field(t["c"]), field(t.get("K", ""))))
        out[os.path.join("wycheproof", "mlkem_%s.txt" % n)] = lines
    return out


def cctv(source, commit):
    """CCTV's unlucky vectors: one line per parameter set, without the draft's d and z."""
    lines = [
        "# C2SP CCTV ML-KEM \"unlucky\" vectors, converted by scripts/generate_kem_fixtures.py",
        "# Source: https://github.com/C2SP/CCTV at commit %s, ML-KEM/unluckysample/" % commit,
    ]
    rows = []
    for name in SETS:
        path = os.path.join(source, "unluckysample", name + ".txt")
        raw = open(path, "rb").read()
        lines.append("#   %s.txt SHA-256 %s" % (name, hashlib.sha256(raw).hexdigest()))
        values = {}
        for line in raw.decode("ascii").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        rows.append("unlucky %s %s %s %s %s %s" % (name.split("-")[2], field(values["ek"]), field(values["dk"]),
                                                   field(values["m"]), field(values["c"]), field(values["K"])))
    lines += [
        "# Licence: CC0 1.0",
        "# The vectors' d and z are left out: they are the draft's key generation, which the standard changed.",
        "# Lines: unlucky 512|768|1024 ek dk m c K",
    ]
    return {os.path.join("cctv", "ml_kem_unlucky.txt"): lines + rows}


def xwing(path):
    """The X-Wing draft's appendix C: seed, sk, pk, eseed, ct and ss of each vector, the hex gathered across the
    line breaks and page breaks of the plain text."""
    raw = open(path, "rb").read()
    name = os.path.basename(path)
    revision = re.fullmatch(r"draft-connolly-cfrg-xwing-kem-(\d+)\.txt", name)
    if not revision:
        raise SystemExit("generate_kem_fixtures: --xwing takes draft-connolly-cfrg-xwing-kem-<nn>.txt")
    text = raw.decode("utf-8").splitlines()
    start = next(i for i, line in enumerate(text) if line.startswith("Appendix C.") and i > 200)
    end = next(i for i, line in enumerate(text) if line.startswith("Appendix D.") and i > start)
    names = ["seed", "sk", "pk", "eseed", "ct", "ss"]
    vectors, current, key = [], {}, None
    for line in text[start + 1:end]:
        words = line.split()
        if words and words[0] in names and not line.startswith(" "):
            key = words[0]
            if key == "seed" and current:
                vectors.append(current)
                current = {}
            current[key] = "".join(words[1:])
        elif key and len(words) == 1 and line.startswith("  ") and re.fullmatch(r"[0-9a-f]+", words[0]):
            current[key] += words[0]
    vectors.append(current)
    lengths = {"seed": 32, "sk": 32, "pk": 1216, "eseed": 64, "ct": 1120, "ss": 32}
    lines = [
        "# X-Wing test vectors: appendix C of %s, converted by scripts/generate_kem_fixtures.py" % name[:-4],
        "# Source: https://www.ietf.org/archive/id/%s, SHA-256 %s" % (name, hashlib.sha256(raw).hexdigest()),
        "# Lines: xwing number seed sk pk eseed ct ss",
        "#   (sk, pk) = GenerateKeyPairDerand(seed); (ss, ct) = EncapsulateDerand(pk, eseed); ss = Decapsulate(ct, sk)",
    ]
    for n, v in enumerate(vectors, 1):
        for k in names:
            if len(v.get(k, "")) != 2 * lengths[k]:
                raise SystemExit("generate_kem_fixtures: X-Wing vector %d: %s is not %d bytes" % (n, k, lengths[k]))
        lines.append("xwing %d %s" % (n, " ".join(v[k] for k in names)))
    return {os.path.join("xwing", "draft_%s.txt" % revision.group(1)): lines}


def main():
    parser = argparse.ArgumentParser(description="Convert the KEM test vectors into tests/fixtures/")
    parser.add_argument("--acvp", help="directory holding the two ACVP ML-KEM directories")
    parser.add_argument("--acvp-commit", help="the ACVP-Server commit the files were downloaded at")
    parser.add_argument("--wycheproof", help="directory holding Wycheproof's mlkem_*.json")
    parser.add_argument("--wycheproof-commit", help="the Wycheproof commit the files were downloaded at")
    parser.add_argument("--cctv", help="directory holding CCTV's ML-KEM/unluckysample files as unluckysample/")
    parser.add_argument("--cctv-commit", help="the CCTV commit the files were downloaded at")
    parser.add_argument("--xwing", help="the X-Wing Internet-Draft's plain text, under its own name")
    parser.add_argument("--check", action="store_true", help="compare with the fixtures, write nothing")
    args = parser.parse_args()

    fixtures = {}
    if args.acvp:
        if not args.acvp_commit:
            parser.error("--acvp needs --acvp-commit")
        fixtures.update(acvp(args.acvp, args.acvp_commit))
    if args.wycheproof:
        if not args.wycheproof_commit:
            parser.error("--wycheproof needs --wycheproof-commit")
        fixtures.update(wycheproof(args.wycheproof, args.wycheproof_commit))
    if args.cctv:
        if not args.cctv_commit:
            parser.error("--cctv needs --cctv-commit")
        fixtures.update(cctv(args.cctv, args.cctv_commit))
    if args.xwing:
        fixtures.update(xwing(args.xwing))
    if not fixtures:
        parser.error("nothing to convert: give --acvp, --wycheproof, --cctv and/or --xwing")

    stale = 0
    for name, lines in sorted(fixtures.items()):
        path = os.path.join(FIXTURES, name)
        text = "\n".join(lines) + "\n"
        tests = sum(1 for line in lines if not line.startswith("#"))
        if args.check:
            current = open(path, encoding="utf-8").read() if os.path.exists(path) else None
            if current != text:
                print("generate_kem_fixtures: %s is out of date" % name, file=sys.stderr)
                stale += 1
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("%s: %d tests, %d bytes" % (name, tests, len(text)))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
