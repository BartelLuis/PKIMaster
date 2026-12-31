"""Crypto-agility for the CA hierarchy profiles (ECC/P-521, Ed25519, ML-DSA)."""

import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

import pki

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    HAVE_MLDSA = hasattr(mldsa, "MLDSA87PrivateKey")
except ImportError:
    HAVE_MLDSA = False


class CryptoAgilityTests(unittest.TestCase):
    def profile_chain(self, key_algorithm, child_key, leaf_profile="server"):
        """Root -> intermediate (CSR) -> issuing (CSR) -> leaf certificate."""
        root_days = 30 * 365
        root_pem, root_key, _, _, _ = pki.create_ca_certificate(
            "Tier0 Root", root_days, "root", key_algorithm=key_algorithm)
        root = x509.load_pem_x509_certificate(root_pem.encode())
        intermediate_csr, intermediate_key = pki.create_ca_request(
            "Tier1 Policy", "intermediate", key_algorithm="ec_p384")
        signed = pki.sign_ca_request(
            intermediate_csr, "intermediate", 15 * 365, "root", root_pem, root_key,
            issuer_chain_pem="")
        intermediate_pem = signed[0]
        issuing_csr, issuing_key = pki.create_ca_request(
            "Tier2 Issuing", "issuing", key_algorithm=key_algorithm)
        signed_issuing = pki.sign_ca_request(
            issuing_csr, "issuing", 5 * 365, "intermediate", intermediate_pem, intermediate_key,
            issuer_chain_pem=root_pem)
        issuing_pem, chain_pem = signed_issuing[0], root_pem
        issued, key, serial, start, end = pki.issue_end_entity_certificate(
            "service.example", issuing_pem, issuing_key, 90, ["service.example"],
            profile=leaf_profile, csr_pem=self.csr_for(child_key))
        leaf = x509.load_pem_x509_certificate(issued.encode())
        leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(issuing_pem.encode()))
        crl_der = pki.build_crl(issuing_pem, issuing_key, [], 1, 7)
        crl = x509.load_der_x509_crl(crl_der)
        issuing_certificate = x509.load_pem_x509_certificate(issuing_pem.encode())
        self.assertTrue(pki.crl_signature_is_valid(crl, issuing_certificate.public_key()))
        self.assertFalse(pki.crl_signature_is_valid(crl, root.public_key()))
        # Intermediate CA CRLs verify against their own issuer key as well,
        # which backing T2 instances import through the strict parent-CRL checks.
        intermediate_certificate = x509.load_pem_x509_certificate(intermediate_pem.encode())
        parent_crl = x509.load_der_x509_crl(
            pki.build_crl(intermediate_pem, intermediate_key, [], 2, 7))
        self.assertTrue(pki.crl_signature_is_valid(parent_crl, intermediate_certificate.public_key()))
        # 30-year root validity survived.
        self.assertGreater((root.not_valid_after_utc - root.not_valid_before_utc).days, 29 * 365)

    def csr_for(self, key):
        from cryptography.x509.oid import NameOID
        builder = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "holder")]))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("holder.example")]), critical=False)
        )
        if pki._is_hashless_public_key(key.public_key()):
            return builder.sign(key, None).public_bytes(serialization.Encoding.PEM).decode()
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    def test_p521_root_p384_policy_ec_p256_leaf(self):
        self.profile_chain("ec_p521", ec.generate_private_key(ec.SECP256R1()))

    def test_rsa_4096_root_rsa_3072_leaf(self):
        self.profile_chain("rsa_4096", rsa.generate_private_key(public_exponent=65537, key_size=3072))

    def test_ed25519_issuing_with_ed25519_leaf(self):
        self.profile_chain("ed25519", ed25519.Ed25519PrivateKey.generate())

    @unittest.skipUnless(HAVE_MLDSA, "ML-DSA requires cryptography >= 4x with mldsa")
    def test_mldsa_87_root_pqc_chain(self):
        self.profile_chain("ml_dsa_87", mldsa.MLDSA65PrivateKey.generate())

    def test_invalid_algorithm_and_non_approved_keys_rejected(self):
        with self.assertRaises(ValueError):
            pki.generate_private_key("xor_otp")
        with self.assertRaises(ValueError):
            pki.create_ca_certificate("Bad", 30, "root", key_algorithm="dontexist")

    def test_available_algorithm_registry_covers_the_baselines(self):
        available = pki.available_ca_key_algorithms()
        for expected in ("rsa_4096", "ec_p256", "ec_p384", "ec_p521", "ed25519"):
            self.assertIn(expected, available)
        self.assertEqual(available["ec_p384"], "ECC P-384")


if __name__ == "__main__":
    unittest.main()
