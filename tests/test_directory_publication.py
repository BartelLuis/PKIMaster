"""Directory publication: settings, secrecy and LDAP write behaviour."""

import json
import unittest
from unittest.mock import MagicMock, patch

import test_app


class FakeDirectory:
    def __init__(self, accounts, failures=()):
        self.accounts = accounts
        self.failures = set(failures)
        self.modifications = []

    def __call__(self, config):
        self.config = config
        connection = MagicMock()
        connection.unbind.return_value = None

        def search(base, query, search_scope=None, attributes=None, size_limit=None, time_limit=None):
            common_name = query.split("=", 1)[1].rstrip(")")
            connection.entries = self.accounts.get(common_name, [])
            return True

        def modify(dn, changes):
            if dn in self.failures:
                return False
            self.modifications.append((dn, changes))
            return True

        connection.search.side_effect = search
        connection.modify.side_effect = modify
        return connection


class DirectoryPublicationTests(unittest.TestCase):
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

    def settings_data(self, action="save", **updates):
        values = {"action": action, "enabled": "on", "ldap_url": "ldap://dc01.corp.example",
                  "bind_dn": "CN=pkimaster-service,DC=corp,DC=example", "bind_password": "directory-secret",
                  "base_dn": "DC=corp,DC=example", "user_attribute": "sAMAccountName",
                  "attribute_name": "userCertificate"}
        values.update(updates)
        return values

    def test_settings_round_trip_encrypts_the_bind_secret_and_redacts_it(self):
        self.activate_issuer()
        response = self.post("/settings/directory", self.settings_data())
        self.assertEqual(response.status_code, 200, response.data)
        with self.app.app_context():
            from app import get_db, private_key_cipher
            stored = get_db().execute(
                "SELECT value FROM settings WHERE key='directory_publication_config'").fetchone()[0]
            decrypted = json.loads(private_key_cipher().decrypt(stored.encode()))
            self.assertEqual(decrypted["bind_password"], "directory-secret")
            self.assertEqual(decrypted["ldap_url"], "ldap://dc01.corp.example")
        page = self.get("/settings/directory")
        self.assertNotIn(b"directory-secret", page.data)
        audit = self.get("/audit")
        self.assertNotIn(b"directory-secret", audit.data)
        self.assertIn(b"directory.settings_updated", audit.data)

    def test_invalid_settings_are_rejected_without_touching_the_stored_configuration(self):
        self.activate_issuer()
        self.post("/settings/directory", self.settings_data())
        response = self.post("/settings/directory", self.settings_data(ldap_url="http://plain.example"))
        self.assertIn(b"scheme", response.data)
        with self.app.app_context():
            from app import get_db
            self.assertEqual(get_db().execute(
                "SELECT COUNT(*) FROM settings WHERE key='directory_publication_config'").fetchone()[0], 1)

    def test_publish_pending_writes_der_and_is_idempotent(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        self.activate_issuer()
        self.issue_leaf()
        pem = self.get("/certificates/1/cert").data
        self.post("/settings/directory", self.settings_data())
        account = MagicMock()
        account.entry_dn = "CN=service.example,DC=corp,DC=example"
        directory = FakeDirectory({"service.example": [account]})
        with patch("directory_publication._connect", directory):
            publish = self.post("/settings/directory", self.settings_data(action="publish"))
            self.assertEqual(publish.status_code, 200, publish.data)
        self.assertEqual(len(directory.modifications), 1)
        dn, changes = directory.modifications[0]
        self.assertEqual(dn, "CN=service.example,DC=corp,DC=example")
        der = changes["userCertificate"][0][1][0]
        self.assertEqual(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM), pem)
        with self.app.app_context():
            from app import get_db
            row = get_db().execute("SELECT * FROM directory_publications").fetchone()
            self.assertEqual(row["status"], "published")
            self.assertEqual(row["account_dn"], dn)
        with patch("directory_publication._connect", directory):
            repeat = self.post("/settings/directory", self.settings_data(action="publish"))
            self.assertIn(b"Published 0", repeat.data)
        self.assertEqual(len(directory.modifications), 1)

    def test_missing_account_stays_pending_and_reports_the_error(self):
        self.activate_issuer()
        self.issue_leaf()
        self.post("/settings/directory", self.settings_data())
        directory = FakeDirectory({})
        with patch("directory_publication._connect", directory):
            publish = self.post("/settings/directory", self.settings_data(action="publish"))
            self.assertIn(b"failed 1", publish.data)
        with self.app.app_context():
            from app import get_db
            row = get_db().execute("SELECT * FROM directory_publications").fetchone()
            self.assertEqual(row["status"], "failed")
            self.assertIn("No directory account", row["error"])


if __name__ == "__main__":
    unittest.main()
