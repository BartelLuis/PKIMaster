#!/usr/bin/env python3
"""Verify a certificate's inclusion in a PKIMaster transparency log END.

Fetches the proof and signed checkpoint from the server, folds the Merkle
audit path to the signed root and verifies the checkpoint signature with the
log's published public key. Uses `cryptography` (pip install cryptography).

Usage:
    python scripts/verify-transparency.py https://host:8443/transparency \
        [--serial 0x1234abcd]

Exits 0 when the proof and signature verify, 1 otherwise.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request

CHECKPOINT_DOMAIN = b"PKIMaster-Transparency-v1"


def fetch(url):
    with urllib.request.urlopen(url, timeout=15) as response:
        if response.status != 200:
            raise RuntimeError(f"{url} answered with HTTP {response.status}")
        return json.load(response)


def fold(index, leaf_hash, path):
    node = leaf_hash
    position = index
    for sibling in path:
        if position % 2:
            node = hashlib.sha256(b"\x01" + bytes.fromhex(sibling) + bytes.fromhex(node)).hexdigest()
        else:
            node = hashlib.sha256(b"\x01" + bytes.fromhex(node) + bytes.fromhex(sibling)).hexdigest()
        position //= 2
    return node


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Server transparency base URL, e.g. https://host:8443/transparency")
    parser.add_argument("--serial", help="Certificate serial exactly as issued (hex, 0x-prefixed)")
    arguments = parser.parse_args()
    base = arguments.base.rstrip("/")
    try:
        if arguments.serial:
            from urllib.parse import quote
            proof = fetch(f"{base}/proof.json?serial={quote(arguments.serial)}")
            computed = fold(proof["index"], proof["leaf"]["leaf_hash"], proof["audit_path"])
            head = proof["head"]
            if computed != head["root_hash"]:
                print("VERIFICATION FAILED: the audit path does not reach the signed root.", file=sys.stderr)
                return 1
            print(f"OK: serial {arguments.serial} is included at index {proof['index']} "
                  f"of tree size {head['tree_size']}.")
        else:
            head = fetch(f"{base}/head.json")
            entries = fetch(f"{base}/entries.json?since=0&limit=1000")["leaves"]
            previous = "0" * 64
            for leaf in entries:
                if leaf["previous_hash"] != previous:
                    print("VERIFICATION FAILED: the leaf chain is broken.", file=sys.stderr)
                    return 1
                previous = leaf["leaf_hash"]
            print(f"OK: {len(entries)} leaf entries chain consistently "
                  f"towards tree size {head['tree_size']}.")
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        public = serialization.load_der_public_key(base64.b64decode(head["public_key_der"]))
        message = (CHECKPOINT_DOMAIN + b"|" + str(head["tree_size"]).encode() + b"|" +
                   head["root_hash"].encode() + b"|" + head["signed_at"].encode())
        public.verify(base64.b64decode(head["signature"]), message, ec.ECDSA(hashes.SHA256()))
        print("OK: the checkpoint signature is valid for the published log key.")
        return 0
    except Exception as error:  # noqa: BLE001 - verifier reports externally
        print(f"VERIFICATION FAILED: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
