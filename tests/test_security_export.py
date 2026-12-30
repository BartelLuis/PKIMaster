"""Forensic audit export and independent external verification of the chain."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import test_app

VERIFIER = Path(__file__).resolve().parents[1] / "scripts" / "verify-audit-export.py"


class SecurityExportTests(unittest.TestCase):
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

    def secret(self):
        with self.app.app_context():
            path = Path(self.app.config["INSTANCE_PATH"]) / "runtime-secrets.json"
            return json.loads(path.read_text(encoding="utf-8"))["KEY_ENCRYPTION_SECRET"]

    def run_verifier(self, export, secret=None, tamper=None):
        with tempfile.TemporaryDirectory() as directory:
            if tamper:
                tamper(export)
            target = Path(directory) / "audit.json"
            target.write_text(json.dumps(export), encoding="utf-8")
            command = [sys.executable, str(VERIFIER), str(target)]
            if secret:
                command += ["--secret", secret]
            return subprocess.run(command, capture_output=True, text=True, timeout=120)

    def export_json(self, query=""):
        response = self.get("/security/audit-export" + query)
        self.assertEqual(response.status_code, 200, response.data)
        return json.loads(response.data)

    def test_default_export_chains_and_verifies_without_macs(self):
        self.activate_issuer()
        self.issue_leaf()
        export = self.export_json()
        self.assertTrue(export["events"])
        self.assertFalse(export["includes_macs"])
        self.assertNotIn("event_mac", export["events"][0])
        verified = self.run_verifier(export)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("OK:", verified.stdout)
        with_secret = self.run_verifier(export, secret=self.secret())
        self.assertNotEqual(with_secret.returncode, 0)  # No event_mac present: authenticity cannot be checked.

    def test_forensic_export_carries_macs_and_verifies_with_secret(self):
        self.activate_issuer()
        self.issue_leaf()
        export = self.export_json("?forensic=1")
        self.assertTrue(export["includes_macs"])
        self.assertTrue(all("event_mac" in event and len(event["event_mac"]) == 64 for event in export["events"]))
        self.assertEqual(self.run_verifier(export, secret=self.secret()).returncode, 0)

    def test_tampering_is_detected_by_the_independent_verifier(self):
        self.activate_issuer()
        export = self.export_json("?forensic=1")
        for label, mutate in (
            ("detail", lambda data: data["events"][0].update(detail="fabricated evidence")),
            ("removal", lambda data: data["events"].pop(0)),
            ("reordering", lambda data: data["events"].reverse()),
        ):
            with self.subTest(tamper=label):
                tampered = json.loads(json.dumps(export))
                mutate(tampered)
                result = self.run_verifier(tampered, secret=self.secret())
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("VERIFICATION FAILED", result.stderr)

    def test_incremental_export_anchors_on_the_first_previous_hash(self):
        self.activate_issuer()
        export = self.export_json("?forensic=1")
        last_id = export["checkpoint"]["last_id"]
        self.assertEqual(self.run_verifier(export, secret=self.secret()).returncode, 0)
        increment = self.export_json(f"?forensic=1&since={last_id}")
        self.assertEqual(increment["since_id"], last_id)
        self.assertEqual(increment["events"], [])
        # A fresh event extends the chain and the next incremental export carries it.
        self.issue_leaf()
        followup = self.export_json(f"?forensic=1&since={last_id}")
        self.assertTrue(followup["events"])
        self.assertEqual(self.run_verifier(followup, secret=self.secret()).returncode, 0)

    def test_auditors_are_denied_forensic_mac_material(self):
        self.activate_issuer()
        self.assertEqual(self.post("/users", {"action": "create", "username": "reader",
                                              "role": "auditor", "password": "reader-passphrase-123"}).status_code, 200)
        from mfa_helpers import complete_mfa
        reader = self.app.test_client()
        token = self.form_token(reader.get("/", base_url=self.base_url, follow_redirects=True))
        self.assertEqual(reader.post("/login", base_url=self.base_url, follow_redirects=True,
                                     data={"csrf_token": token, "username": "reader",
                                           "password": "reader-passphrase-123"}).status_code, 200)
        complete_mfa(reader, self.app, "reader", base_url=self.base_url)
        self.assertEqual(reader.get("/security/audit-export", base_url=self.base_url).status_code, 200)
        self.assertEqual(reader.get("/security/audit-export?forensic=1",
                                    base_url=self.base_url).status_code, 403)
        self.assertEqual(reader.get(f"/security/audit-export?forensic=1&since=1",
                                    base_url=self.base_url).status_code, 403)


if __name__ == "__main__":
    unittest.main()
