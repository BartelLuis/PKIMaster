"""RFC 6960 OCSP responder: signed good, revoked and unknown responses."""

import base64
import unittest
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

import test_app


def throwaway_certificate(serial_number, common_name="throwaway.example", issuer_name=None):
    """A minimal certificate; only its serial and its issuer field matter to CertIDs."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name)
        .public_key(key.public_key()).serial_number(serial_number)
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


class OCSPResponderTests(unittest.TestCase):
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

    def certificates(self):
        leaf = x509.load_pem_x509_certificate(self.get("/certificates/1/cert").data)
        issuer = x509.load_pem_x509_certificate(self.get("/authorities/1/cert").data)
        return leaf, issuer

    def ask(self, leaf, issuer, algorithm=hashes.SHA256(), nonce=None):
        builder = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, algorithm)
        if nonce:
            builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
        return builder.build().public_bytes(serialization.Encoding.DER)

    def parse(self, response):
        self.assertEqual(response.status_code, 200, response.data)
        self.assertTrue(response.headers["Content-Type"].startswith("application/ocsp-response"))
        return ocsp.load_der_ocsp_response(response.data)

    def signature_is_valid(self, response, issuer):
        # The OCSP builder signs RSA-PS KCS#1 v1.5 responses (the library dropped
        # PSS support); EC issuers sign ECDSA.
        if isinstance(issuer.public_key(), ec.EllipticCurvePublicKey):
            issuer.public_key().verify(response.signature, response.tbs_response_bytes,
                                        ec.ECDSA(response.signature_hash_algorithm))
        else:
            issuer.public_key().verify(response.signature, response.tbs_response_bytes,
                                        padding.PKCS1v15(), response.signature_hash_algorithm)

    def test_issued_certificate_answers_good_with_a_signed_response(self):
        self.activate_issuer()
        self.issue_leaf()
        leaf, issuer = self.certificates()
        for algorithm in (hashes.SHA1(), hashes.SHA256()):
            with self.subTest(algorithm=algorithm.name):
                parsed = self.parse(self.client.post(
                    "/ocsp", base_url=self.base_url,
                    data=self.ask(leaf, issuer, algorithm, nonce=b"nonce-123"),
                    content_type="application/ocsp-request"))
                self.assertEqual(parsed.response_status, ocsp.OCSPResponseStatus.SUCCESSFUL)
                self.assertEqual(parsed.certificate_status, ocsp.OCSPCertStatus.GOOD)
                self.assertEqual(parsed.serial_number, leaf.serial_number)
                nonce_value = parsed.extensions.get_extension_for_class(x509.OCSPNonce).value
                nonce = getattr(nonce_value, "nonce", None)
                if not isinstance(nonce, bytes):
                    nonce = bytes(nonce_value)
                self.assertEqual(nonce, b"nonce-123")
                self.signature_is_valid(parsed, issuer)
        encoded = base64.urlsafe_b64encode(self.ask(leaf, issuer)).decode().rstrip("=")
        parsed = self.parse(self.client.get(f"/ocsp/{encoded}", base_url=self.base_url))
        self.assertEqual(parsed.certificate_status, ocsp.OCSPCertStatus.GOOD)

    def test_revoked_certificate_answers_revoked_with_time_and_reason(self):
        self.activate_issuer()
        self.issue_leaf()
        leaf, issuer = self.certificates()
        self.assertEqual(self.post("/certificates/1/revoke", {"reason": "key_compromise"}).status_code, 200)
        parsed = self.parse(self.client.post("/ocsp", base_url=self.base_url,
                                             data=self.ask(leaf, issuer),
                                             content_type="application/ocsp-request"))
        self.assertEqual(parsed.response_status, ocsp.OCSPResponseStatus.SUCCESSFUL)
        self.assertEqual(parsed.certificate_status, ocsp.OCSPCertStatus.REVOKED)
        self.assertIsNotNone(parsed.revocation_time_utc)
        self.assertEqual(parsed.revocation_reason, x509.ReasonFlags.key_compromise)
        self.signature_is_valid(parsed, issuer)

    def test_unknown_serial_answers_unknown_and_foreign_issuers_are_refused(self):
        self.activate_issuer()
        self.issue_leaf()
        leaf, issuer = self.certificates()
        stranger = throwaway_certificate(leaf.serial_number + 999, "never-issued.example", issuer_name=issuer.subject)
        parsed = self.parse(self.client.post("/ocsp", base_url=self.base_url,
                                             data=self.ask(stranger, issuer, hashes.SHA256()),
                                             content_type="application/ocsp-request"))
        self.assertEqual(parsed.response_status, ocsp.OCSPResponseStatus.SUCCESSFUL)
        self.assertEqual(parsed.certificate_status, ocsp.OCSPCertStatus.UNKNOWN)
        foreign_issuer = throwaway_certificate(2, "Some Other CA")
        parsed = self.parse(self.client.post("/ocsp", base_url=self.base_url,
                                             data=self.ask(leaf, foreign_issuer, hashes.SHA256()),
                                             content_type="application/ocsp-request"))
        self.assertEqual(parsed.response_status, ocsp.OCSPResponseStatus.UNAUTHORIZED)

    def test_malformed_input_and_wrong_content_type(self):
        self.activate_issuer()
        malformed = self.parse(self.client.post("/ocsp", base_url=self.base_url,
                                                data=b"not an ocsp request",
                                                content_type="application/ocsp-request"))
        self.assertEqual(malformed.response_status, ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
        wrong_type = self.client.post("/ocsp", base_url=self.base_url,
                                      data=b"irrelevant", content_type="text/plain")
        self.assertEqual(wrong_type.status_code, 400)
        garbage_get = self.parse(self.client.get("/ocsp/%%%zz", base_url=self.base_url))
        self.assertEqual(garbage_get.response_status, ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

    def test_matching_authority_handles_ec_issuers(self):
        import ocsp_service
        issuer_key = ec.generate_private_key(ec.SECP256R1())
        issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "EC CA")])
        now = datetime.now(UTC)
        issuer = (
            x509.CertificateBuilder().subject_name(issuer_name).issuer_name(issuer_name)
            .public_key(issuer_key.public_key()).serial_number(9).not_valid_before(now)
            .not_valid_after(now + timedelta(days=30)).sign(issuer_key, hashes.SHA256())
        )
        leaf = throwaway_certificate(10, "ec-leaf.example", issuer_name=issuer.subject)
        asked = ocsp.load_der_ocsp_request(self.ask(leaf, issuer, hashes.SHA256()))
        rows = [{"id": 1, "certificate_pem": issuer.public_bytes(serialization.Encoding.PEM).decode()}]
        matched, certificate = ocsp_service._matching_authority(rows, asked)
        self.assertIsNotNone(matched)
        self.assertEqual(certificate.serial_number, issuer.serial_number)


if __name__ == "__main__":
    unittest.main()
