"""Renewal queue: expiring certificates surface as an operational worklist."""

import unittest

import test_app


class RenewalQueueTests(unittest.TestCase):
    # Reuse fixture helpers without inheriting the full application test suite.
    base_url = test_app.PKIMasterTestCase.base_url
    setUpClass = classmethod(test_app.PKIMasterTestCase.setUpClass.__func__)
    setUp = test_app.PKIMasterTestCase.setUp
    get = test_app.PKIMasterTestCase.get
    post = test_app.PKIMasterTestCase.post
    form_token = test_app.PKIMasterTestCase.form_token
    local_ca = test_app.PKIMasterTestCase.local_ca
    count = test_app.PKIMasterTestCase.count
    create_ca = test_app.PKIMasterTestCase.create_ca
    activate_issuer = test_app.PKIMasterTestCase.activate_issuer
    issue_leaf = test_app.PKIMasterTestCase.issue_leaf
    import_root_crl = test_app.PKIMasterTestCase.import_root_crl

    def set_not_after(self, certificate_id, offset):
        from datetime import UTC, datetime
        with self.app.app_context():
            from app import get_db
            get_db().execute("UPDATE certificates SET not_after=? WHERE id=?",
                             ((datetime.now(UTC) + offset).isoformat(), certificate_id))
            get_db().commit()

    def test_queue_lists_due_certificates_most_urgent_first(self):
        from datetime import timedelta
        self.activate_issuer()
        self.issue_leaf()
        self.issue_leaf()
        self.issue_leaf()
        self.set_not_after(1, timedelta(days=3))
        self.set_not_after(2, timedelta(days=20))
        self.set_not_after(3, timedelta(days=200))
        response = self.get("/renewals")
        self.assertEqual(response.status_code, 200, response.data)
        body = response.data.decode()
        self.assertIn('href="/certificates/1"', body)
        self.assertIn('href="/certificates/2"', body)
        self.assertNotIn('href="/certificates/3"', body)
        self.assertLess(body.index('href="/certificates/1"'), body.index('href="/certificates/2"'))
        self.assertIn('href="/certificates/1/renew"', body)

    def test_renewed_and_revoked_certificates_leave_the_queue(self):
        self.activate_issuer()
        self.issue_leaf()
        self.issue_leaf()
        self.assertEqual(self.post("/certificates/1/renew", {
            "authority_id": "1", "common_name": "service.example", "subject_alt_names": "service.example",
            "profile": "server", "validity_days": "30", "key_source": "generated", "csr_pem": "",
            "template_id": "1",
        }).status_code, 200)
        self.assertEqual(self.post("/certificates/2/revoke", {"reason": "key_compromise"}).status_code, 200)
        with self.app.app_context():
            from app import get_db
            successor_id = get_db().execute(
                "SELECT id FROM certificates WHERE renewed_from_id=1").fetchone()["id"]
        response = self.get("/renewals?days=7")
        self.assertEqual(response.status_code, 200, response.data)
        body = response.data.decode()
        # The renewed predecessor and the revoked certificate are gone; the young
        # successor is not due inside a 7-day horizon.
        self.assertNotIn('href="/certificates/1"', body)
        self.assertNotIn('href="/certificates/2"', body)
        self.assertNotIn(f'href="/certificates/{successor_id}/renew"', body)
        self.assertIn("Nothing due", body)

    def test_expired_certificates_stay_urgent_in_every_horizon(self):
        from datetime import timedelta
        self.activate_issuer()
        self.issue_leaf()
        self.set_not_after(1, timedelta(days=-2))
        for days in ("7", "365"):
            with self.subTest(days=days):
                response = self.get(f"/renewals?days={days}")
                self.assertEqual(response.status_code, 200, response.data)
                self.assertIn('href="/certificates/1"', response.data.decode())
        fallback = self.get("/renewals?days=13")
        self.assertEqual(fallback.status_code, 200)
        self.assertIn("90-day horizon", fallback.data.decode())

    def test_auditors_see_the_queue_without_renew_actions(self):
        from mfa_helpers import complete_mfa
        self.activate_issuer()
        self.issue_leaf()
        self.assertEqual(self.post("/users", {"action": "create", "username": "reader",
                                              "role": "auditor", "password": "reader-passphrase-123"}).status_code, 200)
        reader = self.app.test_client()
        token = self.form_token(reader.get("/", base_url=self.base_url, follow_redirects=True))
        login = reader.post("/login", base_url=self.base_url, follow_redirects=True,
                            data={"csrf_token": token, "username": "reader", "password": "reader-passphrase-123"})
        self.assertEqual(login.status_code, 200, login.data)
        complete_mfa(reader, self.app, "reader", base_url=self.base_url)
        response = reader.get("/renewals", base_url=self.base_url)
        self.assertEqual(response.status_code, 200, response.data)
        body = response.data.decode()
        self.assertIn('href="/certificates/1"', body)
        self.assertNotIn("/renew", body.replace("/renewals", ""))


if __name__ == "__main__":
    unittest.main()
