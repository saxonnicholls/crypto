#!/usr/bin/env python3
#
#  generate_mldsa_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts the official ML-DSA (FIPS 204) test vectors into the line-based fixtures under tests/fixtures/mldsa/,
#  which tests/mldsa/ml_dsa_test.cpp reads at run time:
#
#    - NIST ACVP, https://github.com/usnistgov/ACVP-Server, gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/
#      internalProjection.json, saved as ML-DSA-keyGen-FIPS204.json and so on;
#    - Wycheproof, https://github.com/C2SP/wycheproof, testvectors_v1/mldsa_{44,65,87}_{sign_seed,sign_noseed,verify}_test.json.
#
#  The JSON is downloaded by hand into a directory of its own for each source and passed here; this script never
#  fetches anything, so a fixture is reproducible from the recorded source files alone (their SHA-256 values are in
#  tests/fixtures/README.md and in each fixture's header).
#
#      python3 -I scripts/generate_mldsa_fixtures.py --acvp DIR --acvp-commit SHA --wycheproof DIR --wycheproof-commit SHA
#      ... --check             compare with the committed fixtures, write nothing
#      ... --all --out DIR     every test of every file, nothing left out, into DIR/mldsa (not committed: megabytes)
#      python3 -I scripts/generate_mldsa_fixtures.py --rfc10073 rfc10073.txt [--check]
#
#  The last form reads RFC 10073's plain text (https://www.rfc-editor.org/rfc/rfc10073.txt, Composite ML-DSA) and
#  writes tests/fixtures/composite/rfc10073.txt: appendix E's test vectors for the algorithms this library has
#  (id-MLDSA65-Ed25519-SHA512, and the three ML-DSA parameter sets the appendix gives on their own).
#
#  An ML-DSA key or signature is thousands of bytes, so the committed fixtures are kept small in four ways, each
#  stated in the header of the fixture it applies to:
#
#    1. A value this library must reproduce exactly (a generated key, a signature made) is given as its SHA-256:
#       the test hashes what it made. Nothing is lost: equal digests are equal bytes.
#    2. A Wycheproof verification test whose public key, message, context and signature are those of a signing
#       test in the same parameter set's sign_seed file is left out: the signing test makes that signature, checks
#       it byte for byte by its digest, and verifies it.
#    3. A Wycheproof signature that differs from an earlier one in the file in a few bytes is written as that
#       difference: "@<tcId>:<offset>=<hex>,<offset>=<hex>...", decimal offsets into the earlier signature.
#    4. A subset is taken where a family of tests repeats one check: the rules are select_siggen, select_sigver
#       and thin_verify below, and --all turns them (and rule 2) off for a full run.
#
#  Every fixture line is space-separated fields, hex for bytes, "-" for an empty field and "none" for an absent one.
#

import argparse
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETS = ("44", "65", "87")
ACVP_FILES = ("ML-DSA-keyGen-FIPS204.json", "ML-DSA-sigGen-FIPS204.json", "ML-DSA-sigVer-FIPS204.json")
REASONS = {
    "valid signature and message - signature should verify successfully": "valid",
    "modified message": "message",
    "modified signature - z": "z",
    "modified signature - hint": "hint",
    "modified signature - commitment": "commitment",
}


def sha(hex_text):
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


def field(x):
    return x.lower() if x else "-"


def optional(t, key):
    """A field that may be absent from a test: "none" when absent, "-" when present and empty."""
    return field(t[key]) if key in t else "none"


def load(directory, name):
    raw = open(os.path.join(directory, name), "rb").read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def interface_of(group):
    if group["signatureInterface"] == "internal":
        return "mu" if group["externalMu"] else "internal"
    return "external"


# --- ACVP ---

def acvp_keygen(data):
    lines = []
    for g in data["testGroups"]:
        for t in g["tests"]:
            lines.append("%d %s %s %s %s" % (t["tcId"], g["parameterSet"], t["seed"].lower(), sha(t["pk"]), sha(t["sk"])))
    return lines


def select_siggen(data, everything):
    """Rule 4 for sigGen. From each group that is not pre-hash: the test with the shortest message (the first, for
    external mu). From each pre-hash group: two tests, those whose hash function has been taken fewest times so far
    in the file, the shorter message first; the six pre-hash groups so cover the twelve functions once each."""
    taken = {}
    for g in data["testGroups"]:
        tests = sorted(g["tests"], key=lambda t: (len(t.get("message", "")), t["tcId"]))
        if everything:
            chosen = tests
        elif g["preHash"] == "preHash":
            chosen = []
            for _ in range(2):
                rest = [t for t in tests if t not in chosen and t["hashAlg"] not in [c["hashAlg"] for c in chosen]]
                best = min(rest, key=lambda t: (taken.get(t["hashAlg"], 0), len(t["message"]), t["tcId"]))
                taken[best["hashAlg"]] = taken.get(best["hashAlg"], 0) + 1
                chosen.append(best)
        else:
            chosen = tests[:1]
        for t in sorted(chosen, key=lambda t: t["tcId"]):
            yield g, t


def acvp_siggen(data, everything):
    lines = []
    for g, t in select_siggen(data, everything):
        prehash = t["hashAlg"] if g["preHash"] == "preHash" else g["preHash"]
        lines.append("%d %s %s %s %s %s %s %s %s %s" % (
            t["tcId"], g["parameterSet"], interface_of(g), prehash, field(t.get("rnd", "")), t["sk"].lower(),
            field(t["mu"] if g["externalMu"] else t["message"]), field(t.get("context", "")), sha(t["pk"]), sha(t["signature"])))
    return lines


def select_sigver(data, everything):
    """Rule 4 for sigVer. From each group: the valid test with the shortest message, and the shortest-message test of
    one of the four ways a test fails: a modified message, z, hint or commitment, from a parameter set's first,
    second, third and fourth group in that order."""
    seen = {}
    for g in data["testGroups"]:
        index = seen.get(g["parameterSet"], 0)
        seen[g["parameterSet"]] = index + 1
        tests = sorted(g["tests"], key=lambda t: (len(t.get("message", "")), t["tcId"]))
        if everything:
            chosen = tests
        else:
            wanted = ("valid", ("message", "z", "hint", "commitment")[index % 4])
            chosen = [next(t for t in tests if REASONS[t["reason"]] == w) for w in wanted]
        for t in sorted(chosen, key=lambda t: t["tcId"]):
            yield g, t


def acvp_sigver(data, everything):
    lines = []
    for g, t in select_sigver(data, everything):
        prehash = t["hashAlg"] if g["preHash"] == "preHash" else g["preHash"]
        assert t["testPassed"] == (REASONS[t["reason"]] == "valid")
        lines.append("%d %s %s %s %s %s %s %s %s" % (
            t["tcId"], g["parameterSet"], interface_of(g), prehash, t["pk"].lower(),
            field(t["mu"] if g["externalMu"] else t["message"]), field(t.get("context", "")), t["signature"].lower(),
            REASONS[t["reason"]]))
    return lines


# --- Wycheproof ---

def flags_of(t):
    return ",".join(t["flags"]) if t["flags"] else "-"


def sign_test_line(t):
    """tcId result msg ctx mu rnd sha256(sig) flags"""
    return "%d %s %s %s %s %s %s %s" % (t["tcId"], t["result"], optional(t, "msg"), optional(t, "ctx"), optional(t, "mu"),
                                         optional(t, "rnd"), sha(t["sig"]) if t.get("sig") else "-", flags_of(t))


def wycheproof_sign_seed(data):
    lines = []
    for g in data["testGroups"]:
        lines.append("key - %s %s" % (field(g.get("privateSeed") or ""), sha(g["publicKey"]) if g.get("publicKey") else "none"))
        lines += [sign_test_line(t) for t in g["tests"]]
    return lines


def wycheproof_sign_noseed(data, seeds):
    """A group whose public key is that of a seed in the sign_seed file gives the seed and the SHA-256 of its
    expanded private key (rule 1: the test expands the seed, checks the digest, and reads those bytes back as an
    expanded key); any other group gives the expanded private key itself."""
    lines = []
    for g in data["testGroups"]:
        seed = seeds.get(g.get("publicKey"))
        lines.append("key - %s %s %s %s" % (seed.lower() if seed else "none", "none" if seed else field(g.get("privateKey") or ""),
                                            sha(g.get("privateKey") or ""), sha(g["publicKey"]) if g.get("publicKey") else "none"))
        lines += [sign_test_line(t) for t in g["tests"]]
    return lines


def thin_verify(tests):
    """Rule 4 for the verification files: of the tests "violate index N in the positive / negative direction" (one
    for each of many coefficients of z, all refused by the same norm check), every tenth of each direction, in the
    file's order. The two tests at exactly the bound are kept."""
    counts, out, left_out = {}, [], []
    for g, t in tests:
        m = re.fullmatch(r"violate index \d+ in the (positive|negative) direction", t["comment"])
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
            if counts[m.group(1)] % 10 != 1:
                left_out.append(t["tcId"])
                continue
        out.append((g, t))
    return out, left_out


def delta(sig, earlier):
    """Rule 3: sig as its difference from the closest earlier signature of its length, if at most 64 bytes differ."""
    best = None
    for tc, other in earlier:
        if len(other) != len(sig):
            continue
        x = int.from_bytes(sig, "big") ^ int.from_bytes(other, "big")
        count = len(sig) - x.to_bytes(len(sig), "big").count(0)
        if best is None or count < best[0]:
            best = (count, tc, other)
    if best is None or best[0] > 64:
        return None
    _, tc, other = best
    runs, i = [], 0
    while i < len(sig):
        if sig[i] != other[i]:
            j = i
            while j < len(sig) and sig[j] != other[j]:
                j += 1
            runs.append("%d=%s" % (i, sig[i:j].hex()))
            i = j
        else:
            i += 1
    return "@%d:%s" % (tc, ",".join(runs))


def wycheproof_verify(data, signed, everything):
    tests = [(g, t) for g in data["testGroups"] for t in g["tests"]]
    repeated, thinned = [], []
    if not everything:
        kept = []
        for g, t in tests:
            if t["result"] == "valid" and (g.get("publicKey"), t.get("msg"), t.get("ctx", ""), t["sig"]) in signed:
                repeated.append(t["tcId"])
            else:
                kept.append((g, t))
        tests, thinned = thin_verify(kept)
    lines, earlier, last = [], [], None
    for g, t in tests:
        if g is not last:
            lines.append("key - %s" % field(g.get("publicKey") or ""))
            last = g
        sig = bytes.fromhex(t["sig"])
        coded = delta(sig, earlier)
        if coded is None:
            earlier.append((t["tcId"], sig))
            coded = field(t["sig"])
        lines.append("%d %s %s %s %s %s" % (t["tcId"], t["result"], optional(t, "msg"), optional(t, "ctx"), coded, flags_of(t)))
    return lines, repeated, thinned


def ids(tc_ids):
    """A list of tcIds as ranges."""
    out, i = [], 0
    while i < len(tc_ids):
        j = i
        while j + 1 < len(tc_ids) and tc_ids[j + 1] == tc_ids[j] + 1:
            j += 1
        out.append("%d" % tc_ids[i] if i == j else "%d-%d" % (tc_ids[i], tc_ids[j]))
        i = j + 1
    return " ".join(out) if out else "none"


RFC10073_ALGORITHMS = ("id-ML-DSA-44", "id-ML-DSA-65", "id-ML-DSA-87", "id-MLDSA65-Ed25519-SHA512")


def rfc10073(raw):
    """RFC 10073, appendix E: one JSON object, word-wrapped in the RFC's text. Its values are base64 and its keys
    hold no spaces, so the object is the text from its first brace to its last with all white space removed."""
    import base64
    text = raw.decode("utf-8-sig")
    start = text.index('{\n   "m": ', text.index("\nAppendix E.  Test Vectors\n"))
    end = start + re.search(r"\n\S", text[start:]).start()   # the next unindented line: the following section
    data = json.loads(re.sub(r"\s+", "", text[start:text.rindex("}", start, end) + 1]))

    def hx(b64):
        return base64.b64decode(b64).hex()
    out = ["# RFC 10073 (Composite ML-DSA), appendix E, from https://www.rfc-editor.org/rfc/rfc10073.txt",
           "# Converted by scripts/generate_mldsa_fixtures.py --rfc10073; source SHA-256 %s" % hashlib.sha256(raw).hexdigest(),
           "# Copyright (c) 2026 IETF Trust and the persons identified as the RFC's authors (BCP 78); its test vectors, quoted",
           "# The appendix's algorithms that this library has: %d of its %d. Hex, converted from base64." % (
               len(RFC10073_ALGORITHMS), len(data["tests"])),
           "# Fields: algorithm pk sk s sWithContext (the first two lines: the message and the context of sWithContext)",
           "m %s" % hx(data["m"]), "ctx %s" % hx(data["ctx"])]
    tests = {t["tcId"]: t for t in data["tests"]}
    for name in RFC10073_ALGORITHMS:
        t = tests[name]
        out.append("%s %s %s %s %s" % (name, hx(t["pk"]), hx(t["sk"]), hx(t["s"]), hx(t["sWithContext"])))
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="ML-DSA fixtures from NIST ACVP and Wycheproof")
    ap.add_argument("--acvp", help="directory holding the three ACVP files")
    ap.add_argument("--acvp-commit", help="the ACVP-Server commit they were downloaded from")
    ap.add_argument("--wycheproof", help="directory holding the nine Wycheproof files")
    ap.add_argument("--wycheproof-commit", help="the Wycheproof commit they were downloaded from")
    ap.add_argument("--rfc10073", help="RFC 10073's plain text, to write tests/fixtures/composite/rfc10073.txt")
    ap.add_argument("--all", action="store_true", help="every test, nothing left out (needs --out)")
    ap.add_argument("--out", help="write DIR/mldsa instead of tests/fixtures/mldsa")
    ap.add_argument("--check", action="store_true", help="compare with the committed fixtures, write nothing")
    args = ap.parse_args()
    if args.rfc10073:
        text = rfc10073(open(args.rfc10073, "rb").read())
        path = os.path.join(ROOT, "tests", "fixtures", "composite", "rfc10073.txt")
        if args.check:
            return 0 if os.path.exists(path) and open(path, encoding="utf-8").read() == text else 1
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("composite/rfc10073.txt: %d algorithms, %d bytes" % (len(RFC10073_ALGORITHMS), len(text)))
        return 0
    if not (args.acvp and args.acvp_commit and args.wycheproof and args.wycheproof_commit):
        ap.error("--acvp, --acvp-commit, --wycheproof and --wycheproof-commit are required for the ML-DSA fixtures")
    if args.all and not args.out:
        ap.error("--all writes megabytes: give --out, outside the repository")
    out_dir = os.path.join(args.out or os.path.join(ROOT, "tests", "fixtures"), "mldsa")

    fixtures = {}

    def acvp_header(name, digest, fields, note):
        return ["# NIST ACVP %s, internalProjection.json, converted by scripts/generate_mldsa_fixtures.py" % name[:-5],
                "# Source: https://github.com/usnistgov/ACVP-Server at commit %s, gen-val/json-files/%s/, SHA-256 %s" % (
                    args.acvp_commit, name[:-5], digest),
                "# Licence: public domain (a work of the United States Government, NIST)",
                "# " + note,
                "# Fields: " + fields]

    data, digest = load(args.acvp, ACVP_FILES[0])
    fixtures["acvp_keygen.txt"] = acvp_header(
        ACVP_FILES[0], digest, "tcId parameter_set seed sha256(pk) sha256(sk)",
        "Every test; the public and private keys as their SHA-256.") + acvp_keygen(data)
    data, digest = load(args.acvp, ACVP_FILES[1])
    total = sum(len(g["tests"]) for g in data["testGroups"])
    lines = acvp_siggen(data, args.all)
    fixtures["acvp_siggen.txt"] = acvp_header(
        ACVP_FILES[1], digest,
        "tcId parameter_set interface(external|internal|mu) prehash(pure|none|hash) rnd sk message_or_mu context sha256(pk) sha256(signature)",
        "%d of the file's %d tests: from each group that is not pre-hash the test with the shortest message, from each "
        "pre-hash group two, so that the twelve hash functions are each taken once. The signature and the public key "
        "as their SHA-256." % (len(lines), total)) + lines
    data, digest = load(args.acvp, ACVP_FILES[2])
    total = sum(len(g["tests"]) for g in data["testGroups"])
    lines = acvp_sigver(data, args.all)
    fixtures["acvp_sigver.txt"] = acvp_header(
        ACVP_FILES[2], digest,
        "tcId parameter_set interface(external|internal|mu) prehash(pure|none|hash) pk message_or_mu context signature "
        "reason(valid|message|z|hint|commitment)",
        "%d of the file's %d tests: from each group the valid test with the shortest message and the shortest of one "
        "kind of failure (a modified message, z, hint, commitment: one from each of a parameter set's four groups)." % (
            len(lines), total)) + lines

    def wycheproof_header(name, digest, fields, notes):
        return ["# Wycheproof testvectors_v1/%s, converted by scripts/generate_mldsa_fixtures.py" % name,
                "# Source: https://github.com/C2SP/wycheproof at commit %s, SHA-256 %s" % (args.wycheproof_commit, digest),
                "# Licence: Apache-2.0 (the Wycheproof project's test vectors)"] + ["# " + n for n in notes] + ["# Fields: " + fields]

    for s in SETS:
        name = "mldsa_%s_sign_seed_test.json" % s
        seed_data, digest = load(args.wycheproof, name)
        fixtures["wycheproof_%s_sign_seed.txt" % s] = wycheproof_header(
            name, digest, "tcId result msg ctx mu rnd sha256(sig) flags (key lines: key - seed sha256(public_key))",
            ["Every test; the signature and the public key as their SHA-256."]) + wycheproof_sign_seed(seed_data)
        seeds, signed = {}, set()
        for g in seed_data["testGroups"]:
            if g.get("publicKey"):
                seeds[g["publicKey"]] = g["privateSeed"]
                for t in g["tests"]:
                    if t["result"] == "valid" and "msg" in t:
                        signed.add((g["publicKey"], t["msg"], t.get("ctx", ""), t["sig"]))
        name = "mldsa_%s_sign_noseed_test.json" % s
        data, digest = load(args.wycheproof, name)
        fixtures["wycheproof_%s_sign_noseed.txt" % s] = wycheproof_header(
            name, digest,
            "tcId result msg ctx mu rnd sha256(sig) flags (key lines: key - seed private_key sha256(private_key) sha256(public_key))",
            ["Every test; the signature and the public key as their SHA-256. A group whose public key is that of a seed in",
             "mldsa_%s_sign_seed_test.json gives that seed and its private key's SHA-256; the others give the private key." % s]
        ) + wycheproof_sign_noseed(data, seeds)
        name = "mldsa_%s_verify_test.json" % s
        data, digest = load(args.wycheproof, name)
        lines, repeated, thinned = wycheproof_verify(data, signed, args.all)
        fixtures["wycheproof_%s_verify.txt" % s] = wycheproof_header(
            name, digest, "tcId result msg ctx sig flags (key lines: key - public_key)",
            ["%d of the file's %d tests." % (sum(1 for x in lines if not x.startswith("key ")), data["numberOfTests"]),
             "Left out, being signatures the sign_seed fixture's tests make, check and verify: tcId " + ids(repeated),
             "Left out, of the tests that violate one coefficient's norm, all but every tenth: tcId " + ids(thinned),
             "A signature written @<tcId>:<offset>=<hex>,... is that test's signature with those bytes replaced."]) + lines

    stale = []
    for name, lines in sorted(fixtures.items()):
        text = "\n".join(lines) + "\n"
        path = os.path.join(out_dir, name)
        if args.check:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                stale.append(name)
            continue
        os.makedirs(out_dir, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print("%s: %d lines, %d bytes" % (name, sum(1 for x in lines if not x.startswith("#")), len(text)))
    if stale:
        print("stale: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
