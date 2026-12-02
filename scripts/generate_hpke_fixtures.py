#!/usr/bin/env python3
#
#  generate_hpke_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts RFC 9180's test vectors (appendix A; the whole set is test-vectors.json in the document's repository)
#  into tests/fixtures/rfc9180_hpke.txt. The file is downloaded by hand into a directory of its own and passed here;
#  nothing is fetched. The source is pinned by SHA-256: a different file is refused.
#
#  Kept: every vector whose suite this library has, in all four modes: DHKEM(P-256, HKDF-SHA256) and
#  DHKEM(X25519, HKDF-SHA256), with HKDF-SHA256 and HKDF-SHA512, with AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and
#  the export-only AEAD: 64 of the file's 128 vectors (the others are DHKEM(P-521) and DHKEM(X448)). Each has every
#  export, and of its 257 encryptions the six sequence numbers the RFC itself prints: 0, 1, 2, 4, 255 and 256.
#
#      python3 -I scripts/generate_hpke_fixtures.py --source DIR           write the fixture
#      python3 -I scripts/generate_hpke_fixtures.py --source DIR --check   compare, write nothing
#

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "tests", "fixtures", "rfc9180_hpke.txt")

NAME = "test-vectors.json"
URL = "https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json"
SHA256 = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"
LICENCE = "IETF Trust (RFC 9180, appendix A)"

KEMS = (0x0010, 0x0020)
KDFS = (0x0001, 0x0003)
AEADS = (0x0001, 0x0002, 0x0003, 0xFFFF)
SEQUENCES = (0, 1, 2, 4, 255, 256)

HEADER_ROWS = 6


def field(case, name):
    return case.get(name) or "-"


def convert(doc):
    lines = [
        f"# RFC 9180 test-vectors.json, from {URL}, converted by",
        f"# scripts/generate_hpke_fixtures.py; source SHA-256 {SHA256}; licence {LICENCE}",
        "# suite mode kem_id kdf_id aead_id info ikmE ikmR ikmS skEm skRm skSm pkEm pkRm pkSm psk psk_id enc shared_secret "
        "key_schedule_context secret key base_nonce exporter_secret      ids in hex; - for a field the mode or the AEAD has not",
        "# seal sequence aad plaintext nonce ciphertext       of the suite above; sequences 0, 1, 2, 4, 255 and 256",
        "# export exporter_context length value               of the suite above",
        "# DHKEM(P-256) and DHKEM(X25519), HKDF-SHA256 and HKDF-SHA512, every AEAD, every mode: 64 suites",
    ]
    assert len(lines) == HEADER_ROWS
    suites = 0
    for case in doc:
        if case["kem_id"] not in KEMS or case["kdf_id"] not in KDFS or case["aead_id"] not in AEADS:
            continue
        suites += 1
        lines.append(" ".join(["suite", str(case["mode"]), format(case["kem_id"], "04x"), format(case["kdf_id"], "04x"),
                               format(case["aead_id"], "04x")] +
                              [field(case, name) for name in (
                                  "info", "ikmE", "ikmR", "ikmS", "skEm", "skRm", "skSm", "pkEm", "pkRm", "pkSm", "psk", "psk_id", "enc",
                                  "shared_secret", "key_schedule_context", "secret", "key", "base_nonce", "exporter_secret")]))
        encryptions = case["encryptions"]
        if case["aead_id"] == 0xFFFF:
            if encryptions:
                sys.exit("generate_hpke_fixtures: an export-only vector with encryptions")
        else:
            if len(encryptions) != 257:
                sys.exit("generate_hpke_fixtures: a vector without 257 encryptions")
            for sequence in SEQUENCES:
                e = encryptions[sequence]
                if bytes.fromhex(e["aad"]) != b"Count-%d" % sequence:
                    sys.exit("generate_hpke_fixtures: an encryption that is not at the place of its sequence number")
                lines.append(" ".join(["seal", str(sequence), e["aad"], e["pt"], e["nonce"], e["ct"]]))
        for e in case["exports"]:
            lines.append(" ".join(["export", e["exporter_context"] or "-", str(e["L"]), e["exported_value"]]))
    if suites != len(KEMS) * len(KDFS) * len(AEADS) * 4:
        sys.exit(f"generate_hpke_fixtures: {suites} suites, not every mode of every suite")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Convert RFC 9180's test vectors into tests/fixtures/rfc9180_hpke.txt.")
    parser.add_argument("--source", required=True, help="the directory holding test-vectors.json")
    parser.add_argument("--check", action="store_true", help="compare with the fixture, write nothing")
    args = parser.parse_args()
    with open(os.path.join(args.source, NAME), "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SHA256:
        sys.exit(f"generate_hpke_fixtures: {NAME} has SHA-256 {digest}, not the pinned {SHA256}")
    text = convert(json.loads(raw))
    if args.check:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit("generate_hpke_fixtures: tests/fixtures/rfc9180_hpke.txt is not what the source converts to")
        print("generate_hpke_fixtures: ok")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"generate_hpke_fixtures: wrote {os.path.relpath(OUT, ROOT)} ({text.count(chr(10)) - HEADER_ROWS} rows)")


if __name__ == "__main__":
    main()
