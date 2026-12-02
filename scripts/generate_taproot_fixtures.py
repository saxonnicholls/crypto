#!/usr/bin/env python3
#
#  generate_taproot_fixtures.py
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Converts BIP-341's wallet test vectors (bip-0341/wallet-test-vectors.json) into tests/fixtures/bip341.txt. The
#  file is downloaded by hand into a directory of its own and passed here; nothing is fetched. The source is pinned
#  by SHA-256: a different file is refused.
#
#      python3 -I scripts/generate_taproot_fixtures.py --source DIR           write the fixture
#      python3 -I scripts/generate_taproot_fixtures.py --source DIR --check   compare, write nothing
#

import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "tests", "fixtures", "bip341.txt")

NAME = "wallet-test-vectors.json"
URL = "https://github.com/bitcoin/bips/blob/8455d73ddfd763c1057e176d4919b0b061c786f6/bip-0341/wallet-test-vectors.json"
SHA256 = "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"
LICENCE = "BSD-3-Clause (BIP-341)"


def leaves_of(tree):
    """The leaves of a script tree (None, a leaf, or a pair of trees), in the order the document lists them."""
    if tree is None:
        return []
    if isinstance(tree, dict):
        return [tree]
    if isinstance(tree, list) and len(tree) == 2:
        return leaves_of(tree[0]) + leaves_of(tree[1])
    sys.exit("generate_taproot_fixtures: a script tree that is not a leaf or a pair")


def convert(doc):
    if doc.get("version") != 1:
        sys.exit("generate_taproot_fixtures: not version 1 of the vectors")
    lines = [
        f"# BIP-341 wallet-test-vectors.json, from {URL}, converted by",
        f"# scripts/generate_taproot_fixtures.py; source SHA-256 {SHA256}; licence {LICENCE}",
        "# spk <n> internal_key merkle_root tweak output_key script_pubkey address",
        "# leaf <n> <id> leaf_version script leaf_hash control_block      the leaves of spk <n>'s script tree",
        "# key internal_private_key merkle_root internal_key tweak tweaked_private_key sighash signature(with its hash type, when not 0)",
    ]
    for n, case in enumerate(doc["scriptPubKey"]):
        given, mid, expected = case["given"], case["intermediary"], case["expected"]
        lines.append(" ".join(["spk", str(n), given["internalPubkey"], mid["merkleRoot"] or "-", mid["tweak"], mid["tweakedPubkey"],
                               expected["scriptPubKey"], expected["bip350Address"]]))
        leaves = leaves_of(given["scriptTree"])
        hashes = mid.get("leafHashes", [])
        blocks = expected.get("scriptPathControlBlocks", [])
        if len(leaves) != len(hashes) or len(leaves) != len(blocks) or [leaf["id"] for leaf in leaves] != list(range(len(leaves))):
            sys.exit(f"generate_taproot_fixtures: scriptPubKey case {n} does not list one hash and one control block for each leaf in order")
        for leaf, leaf_hash, block in zip(leaves, hashes, blocks):
            lines.append(" ".join(["leaf", str(n), str(leaf["id"]), format(leaf["leafVersion"], "02x"), leaf["script"], leaf_hash, block]))
    for spending in doc["keyPathSpending"]:
        for case in spending["inputSpending"]:
            given, mid, expected = case["given"], case["intermediary"], case["expected"]
            if len(expected["witness"]) != 1:
                sys.exit("generate_taproot_fixtures: a key-path witness that is not one signature")
            lines.append(" ".join(["key", given["internalPrivkey"], given["merkleRoot"] or "-", mid["internalPubkey"], mid["tweak"],
                                   mid["tweakedPrivkey"], mid["sigHash"], expected["witness"][0]]))
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Convert BIP-341's wallet test vectors into tests/fixtures/bip341.txt.")
    parser.add_argument("--source", required=True, help="the directory holding wallet-test-vectors.json")
    parser.add_argument("--check", action="store_true", help="compare with the fixture, write nothing")
    args = parser.parse_args()
    with open(os.path.join(args.source, NAME), "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SHA256:
        sys.exit(f"generate_taproot_fixtures: {NAME} has SHA-256 {digest}, not the pinned {SHA256}")
    text = convert(json.loads(raw))
    if args.check:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit("generate_taproot_fixtures: tests/fixtures/bip341.txt is not what the source converts to")
        print("generate_taproot_fixtures: ok")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"generate_taproot_fixtures: wrote {os.path.relpath(OUT, ROOT)} ({text.count(chr(10)) - 5} rows)")


if __name__ == "__main__":
    main()
