#!/usr/bin/env python3
#
#  generate_hash_signature_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts NIST's ACVP test vectors for the hash-based signatures (https://github.com/usnistgov/ACVP-Server,
#  gen-val/json-files/<algorithm>/internalProjection.json) into the compact line-based fixtures under
#  tests/fixtures/slhdsa/, which the tests read at run time. The JSON is downloaded by hand into a directory of
#  its own, one sub-directory per algorithm as in the repository, and passed here; this script never fetches
#  anything, so a fixture is reproducible from the recorded source files alone (their SHA-256 values are in
#  tests/fixtures/README.md and in each fixture's header).
#
#      python3 -I scripts/generate_hash_signature_fixtures.py --source DIR --tag TAG          write every fixture
#      python3 -I scripts/generate_hash_signature_fixtures.py --source DIR --tag TAG --check  compare, write nothing
#
#  The SLH-DSA files are 38 MB and 31 MB, since a signature is up to 49,856 bytes, so the fixtures are a stated
#  subset, chosen by rule and never by hand (the rules are the tables below):
#
#    - keyGen: every test of the six fast (f) sets, and the first two of each small (s) set, whose key generation
#      is 2^9 WOTS+ key pairs.
#    - sigGen: the expected signature is kept as its SHA-256, which is all a byte-for-byte comparison needs. From
#      each group (a parameter set, deterministic or hedged, the internal, pure or pre-hash interface) the tests
#      SIGGEN names, taken in order of message length. Signing with an s set takes of the order of a second, so
#      those are few.
#    - sigVer: the signature is kept whole. One test for each of ACVP's seven reasons (the valid signature, the
#      modified message, R, FORS signature and hypertree signature, and the signature one byte short and one byte
#      long) for SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, and a valid and a modified signature for
#      SLH-DSA-SHA2-192s, SLH-DSA-SHAKE-256s and SLH-DSA-SHA2-128f. The other seven sets' verification is tested
#      on the sigGen signatures.
#
#  Every fixture line is space-separated, hex fields, "-" for an empty field.
#

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
REPOSITORY = "https://github.com/usnistgov/ACVP-Server"


def field(x):
    return x.lower() if x else "-"


def fast(parameter_set):
    return parameter_set.endswith("f")


def interface(group):
    """internal, pure or prehash: the three ways ACVP calls the signer."""
    if group["signatureInterface"] == "internal":
        return "internal"
    return "prehash" if group["preHash"] == "preHash" else "pure"


def slh_dsa_keygen(data):
    lines = []
    for g in data["testGroups"]:
        tests = sorted(g["tests"], key=lambda t: t["tcId"])
        for t in tests if fast(g["parameterSet"]) else tests[:2]:
            lines.append("%d %s %s %s %s %s %s" % (t["tcId"], g["parameterSet"], field(t["skSeed"]), field(t["skPrf"]),
                                                   field(t["pkSeed"]), field(t["sk"]), field(t["pk"])))
    return ["tcId", "parameterSet", "skSeed", "skPrf", "pkSeed", "sk", "pk"], lines


def siggen_count(parameter_set, deterministic, how):
    """How many tests of a sigGen group are kept."""
    if fast(parameter_set):
        if how == "prehash" and deterministic and "128" in parameter_set:
            return 12   # one for each of the twelve pre-hash functions, for both hash families
        return 1
    if deterministic and how == "internal":
        return 1
    if "128" in parameter_set and not deterministic and how != "internal":
        return 1
    return 0


def by_length(tests, at_least):
    """Shortest message first, those of at least at_least bytes before the rest; ties by tcId."""
    return sorted(tests, key=lambda t: (len(t["message"]) // 2 < at_least, len(t["message"]), t["tcId"]))


def slh_dsa_siggen(data):
    lines = []
    for g in data["testGroups"]:
        how = interface(g)
        count = siggen_count(g["parameterSet"], g["deterministic"], how)
        # A message of at least 200 bytes crosses a block of every hash; a pre-hash message is hashed by the test
        chosen = by_length(g["tests"], 0 if how == "prehash" else 200)[:count]
        for t in sorted(chosen, key=lambda t: t["tcId"]):
            lines.append("%d %s %s %s %s %s %s %s %s" % (
                t["tcId"], g["parameterSet"], how, t["hashAlg"] if how == "prehash" else "-", field(t["sk"]),
                field(t.get("additionalRandomness", "")), field(t["message"]), field(t.get("context", "")),
                hashlib.sha256(bytes.fromhex(t["signature"])).hexdigest()))
    return ["tcId", "parameterSet", "interface", "hashAlg", "sk", "addrnd", "message", "context", "SHA-256(signature)"], lines


SIGVER_REASONS = {
    "valid signature and message - signature should verify successfully": "valid",
    "modified message": "modified_message",
    "modified signature - R": "modified_r",
    "modified signature - SIGFORS": "modified_sig_fors",
    "modified signature - SIGHT": "modified_sig_ht",
    "invalid signature - too small": "too_small",
    "invalid signature - too large": "too_large",
}
SIGVER_SETS = {
    "SLH-DSA-SHA2-128s": list(SIGVER_REASONS.values()),
    "SLH-DSA-SHAKE-128s": list(SIGVER_REASONS.values()),
    "SLH-DSA-SHA2-192s": ["valid", "modified_sig_ht"],
    "SLH-DSA-SHAKE-256s": ["valid", "modified_sig_fors"],
    "SLH-DSA-SHA2-128f": ["valid", "modified_r"],
}


def slh_dsa_sigver(data):
    """For each kept reason of each kept set, the test with the shortest message among the set's three groups."""
    lines = []
    for parameter_set, reasons in SIGVER_SETS.items():
        candidates = []
        for g in data["testGroups"]:
            if g["parameterSet"] == parameter_set:
                candidates += [(t, interface(g)) for t in g["tests"]]
        for reason in reasons:
            matching = [(t, how) for t, how in candidates if SIGVER_REASONS[t["reason"]] == reason]
            t, how = min(matching, key=lambda c: (len(c[0]["message"]), c[0]["tcId"]))
            assert t["testPassed"] == (reason == "valid")
            lines.append("%d %s %s %s %s %s %s %s %s" % (
                t["tcId"], parameter_set, how, t["hashAlg"] if how == "prehash" else "-", field(t["pk"]), field(t["message"]),
                field(t.get("context", "")), field(t["signature"]), reason))
    return ["tcId", "parameterSet", "interface", "hashAlg", "pk", "message", "context", "signature", "reason"], sorted(
        lines, key=lambda line: int(line.split()[0]))


# algorithm directory -> (fixture, converter)
CONVERTERS = {
    "SLH-DSA-keyGen-FIPS205": ("slhdsa/acvp_keygen.txt", slh_dsa_keygen),
    "SLH-DSA-sigGen-FIPS205": ("slhdsa/acvp_siggen.txt", slh_dsa_siggen),
    "SLH-DSA-sigVer-FIPS205": ("slhdsa/acvp_sigver.txt", slh_dsa_sigver),
}


def header(algorithm, source_sha, tag, fields):
    return [
        "# NIST ACVP gen-val/json-files/%s/internalProjection.json, converted by" % algorithm,
        "# scripts/generate_hash_signature_fixtures.py (a subset where the script states one)",
        "# Source: %s at tag %s, SHA-256 %s" % (REPOSITORY, tag, source_sha),
        "# Fields: " + " ".join(fields),
    ]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True, help="directory holding <algorithm>/internalProjection.json")
    ap.add_argument("--tag", required=True, help="the ACVP-Server tag the files were downloaded from")
    ap.add_argument("--check", action="store_true", help="compare with the committed fixtures, write nothing")
    args = ap.parse_args()

    stale = []
    for algorithm, (target, convert) in sorted(CONVERTERS.items()):
        path = os.path.join(args.source, algorithm, "internalProjection.json")
        if not os.path.exists(path):
            print("skip %s (not in %s)" % (algorithm, args.source))
            continue
        raw = open(path, "rb").read()
        sha = hashlib.sha256(raw).hexdigest()
        fields, lines = convert(json.loads(raw))
        text = "\n".join(header(algorithm, sha, args.tag, fields) + lines) + "\n"
        out = os.path.join(FIXTURES, target)
        if args.check:
            if not os.path.exists(out) or open(out, encoding="utf-8").read() != text:
                stale.append(target)
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        print("%s: %d tests from %s (SHA-256 %s)" % (target, len(lines), algorithm, sha))
    if stale:
        print("stale: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
