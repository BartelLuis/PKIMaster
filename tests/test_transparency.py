"""Issuance transparency log: chaining, Merkle proofs and signed checkpoints."""

import base64
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_app

VERIFIER = Path(__file__).resolve().parents[1] / "scripts" / "verify-transparency.py"


class TransparencyTests(unittest.TestCase):
    base_url = test_app.PKIMasterTestCase.base_url
    setUpClass = classmethod(test_app.PKIMasterTestCase.setUpClass.__func__)
    setUp = test_app.PKIMasterTestCase.setUp
    get = test_app.PKIMasterTestCase.get
    post = test_app.PKIMasterTestCase.post
    form_token = test_app.PKIMasterTestCase.form_token
    local_ca = test_app.PKIMasterTestCase.local_ca
    create_ca = test_app.PKIMasterTestCase.create_ca
    activate_issuer = test_app.PKIMasterTestCase.activate_issuer
    issue_leaf = test_app.PKIMasterTestCase.issue_leaf
    import_root_crl = test_app.PKIMasterTestCase.import_root_crl

    def serial(self, identifier=1):
        with self.app.app_context():
            from app import get_db
            return get_db().execute("SELECT serial_number FROM certificates WHERE id=?",
                                    (identifier,)).fetchone()[0].lower()

    def test_issuance_appends_chained_public_leaves_and_signs_checkpoints(self):
        self.activate_issuer()
        self.issue_leaf()
        self.issue_leaf()
        head = self.get("/transparency/head.json").json
        self.assertEqual(head["tree_size"], 2)
        entries = self.get("/transparency/entries.json?since=0&limit=10").json["leaves"]
        self.assertEqual(len(entries), 2)
        self.assertNotEqual(entries[0]["leaf_hash"], entries[1]["leaf_hash"])
        self.assertIn("transparency", self.get("/transparency").data.decode())
        # Fold the returned audit path manually to the signed root for both serials.
        for identifier in (1, 2):
            proof = self.get(f"/transparency/proof.json?serial={self.serial(identifier)}").json
            node = proof["leaf"]["leaf_hash"]
            position = proof["index"]
            for sibling in proof["audit_path"]:
                left, right = (sibling, node) if position % 2 else (node, sibling)
                node = __import__("hashlib").sha256(
                    b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()
                position //= 2
            self.assertEqual(node, proof["head"]["root_hash"])

    def test_checkpoint_signature_verifies_with_the_published_log_key(self):
        self.activate_issuer()
        self.issue_leaf()
        head = self.get("/transparency/head.json").json
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        public = serialization.load_der_public_key(base64.b64decode(head["public_key_der"]))
        message = (b"PKIMaster-Transparency-v1|" + str(head["tree_size"]).encode() + b"|" +
                   head["root_hash"].encode() + b"|" + head["signed_at"].encode())
        public.verify(base64.b64decode(head["signature"]), message, ec.ECDSA(hashes.SHA256()))

    def test_unknown_serial_and_empty_log_answer_cleanly(self):
        self.activate_issuer()
        self.assertEqual(self.get("/transparency/head.json").status_code, 404)
        missing = self.get("/transparency/proof.json?serial=0xdeadbeef")
        self.assertEqual(missing.status_code, 404)

    def test_bundled_verifier_script_confirms_inclusion(self):
        import http.server
        import threading
        from urllib.parse import quote
        self.activate_issuer()
        self.issue_leaf()
        serial = self.serial(1)
        pages = {
            "/transparency/head.json": self.get("/transparency/head.json").data,
            f"/transparency/proof.json?serial={quote(serial)}": self.get(
                f"/transparency/proof.json?serial={quote(serial)}").data,
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server API
                body = pages.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        result = subprocess.run(
            [sys.executable, str(VERIFIER), f"http://127.0.0.1:{server.server_port}/transparency",
             "--serial", serial],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("is included", result.stdout)

    def test_leaves_are_append_only(self):
        self.activate_issuer()
        self.issue_leaf()
        with self.app.app_context():
            from app import get_db
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("DELETE FROM transparency_leaves")
            get_db().rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("UPDATE transparency_leaves SET common_name='forged'")
            get_db().rollback()


if __name__ == "__main__":
    unittest.main()
