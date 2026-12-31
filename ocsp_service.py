"""RFC 6960 OCSP responder for end-entity certificates issued by this server."""
from __future__ import annotations

import base64
import binascii
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp
from flask import Blueprint, Response, current_app, request

ocsp_responder = Blueprint("ocsp", __name__)
MAX_BODY = 16 * 1024


def _error_response(status) -> Response:
    body = ocsp.OCSPResponseBuilder.build_unsuccessful(status).public_bytes(serialization.Encoding.DER)
    response = Response(body, mimetype="application/ocsp-response")
    response.headers["Cache-Control"] = "no-store"
    return response


def _digest(data: bytes, algorithm) -> bytes:
    hasher = hashes.Hash(algorithm)
    hasher.update(data)
    return hasher.finalize()


def _subject_public_key_bytes(certificate) -> bytes:
    """Return the raw subjectPublicKey octets that RFC 6960 CertIDs hash.

    SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING };
    the CertID issuerKeyHash covers the BIT STRING contents after the
    unused-bits octet, independent of the key algorithm.
    """
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def header(data, offset):
        first = data[offset + 1]
        if first < 0x80:
            return offset + 2, first
        size = first & 0x7F
        return offset + 2 + size, int.from_bytes(data[offset + 2:offset + 2 + size], "big")

    assert spki[0] == 0x30, "SPKI must start with a SEQUENCE"
    outer, _ = header(spki, 0)
    algorithm, algorithm_length = header(spki, outer)
    bit, bit_length = header(spki, algorithm + algorithm_length)
    return spki[bit + 1:bit + bit_length]


def _matching_authority(rows, asked):
    """Match the request's CertID issuer hashes against local active CA certificates."""
    for row in rows:
        certificate = x509.load_pem_x509_certificate(row["certificate_pem"].encode())
        subject = certificate.subject.public_bytes(serialization.Encoding.DER)
        if (_digest(subject, asked.hash_algorithm) == asked.issuer_name_hash
                and _digest(_subject_public_key_bytes(certificate), asked.hash_algorithm) == asked.issuer_key_hash):
            return row, certificate
    return None, None


def _signing_key(authority):
    from key_storage import authority_signing_key
    key = authority_signing_key(authority)
    if isinstance(key, str):
        key = serialization.load_pem_private_key(key.encode(), password=None)
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        # Remote/distributed CA signing policies do not cover OCSP yet.
        return None
    return key


def build_response(body: bytes, db, get_setting) -> Response:
    """Answer one OCSP request with a status signed by the matching local CA."""
    try:
        asked = ocsp.load_der_ocsp_request(body)
    except (ValueError, TypeError):
        return _error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    authorities = db.execute(
        "SELECT * FROM authorities WHERE state='active' AND revoked_at IS NULL").fetchall()
    authority, certificate = _matching_authority(authorities, asked)
    if authority is None:
        return _error_response(ocsp.OCSPResponseStatus.UNAUTHORIZED)
    key = _signing_key(authority)
    if key is None or key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        current_app.logger.warning("OCSP responder key for authority %s is unusable", authority["id"])
        return _error_response(ocsp.OCSPResponseStatus.INTERNAL_ERROR)
    now = datetime.now(UTC)
    cert_status, revoked_at, reason = ocsp.OCSPCertStatus.UNKNOWN, None, None
    row = db.execute("SELECT revoked_at,revocation_reason FROM certificates WHERE authority_id=? AND serial_number=?",
                     (authority["id"], hex(asked.serial_number))).fetchone()
    if row is not None:
        if row["revoked_at"]:
            from pki import REVOCATION_REASONS
            revoked_at = datetime.fromisoformat(row["revoked_at"])
            if revoked_at.tzinfo is None:
                revoked_at = revoked_at.replace(tzinfo=UTC)
            reason = REVOCATION_REASONS.get(row["revocation_reason"])
            cert_status = ocsp.OCSPCertStatus.REVOKED
        else:
            cert_status = ocsp.OCSPCertStatus.GOOD
    try:
        crl_days = int(get_setting("crl_days", 7))
    except (TypeError, ValueError):
        crl_days = 7
    if hasattr(ocsp.OCSPResponseBuilder, "add_response_by_hash"):
        builder = ocsp.OCSPResponseBuilder().responder_id(ocsp.OCSPResponderEncoding.HASH, certificate).add_response_by_hash(
            issuer_name_hash=asked.issuer_name_hash, issuer_key_hash=asked.issuer_key_hash,
            serial_number=asked.serial_number, algorithm=asked.hash_algorithm,
            cert_status=cert_status, this_update=now - timedelta(minutes=5),
            next_update=now + timedelta(days=max(1, min(crl_days, 7))),
            revocation_time=revoked_at if cert_status == ocsp.OCSPCertStatus.REVOKED else None,
            revocation_reason=reason if cert_status == ocsp.OCSPCertStatus.REVOKED else None)
    else:
        # cryptography 43 builds the CertID from a certificate object; use the
        # stored certificate, or a synthetic same-serial one for UNKNOWN serials.
        if row is not None:
            status_certificate = x509.load_pem_x509_certificate(db.execute(
                "SELECT certificate_pem FROM certificates WHERE authority_id=? AND serial_number=?",
                (authority["id"], hex(asked.serial_number))).fetchone()[0].encode())
        else:
            from cryptography.hazmat.primitives.asymmetric import ec as _ec
            from cryptography.hazmat.primitives import hashes as _hashes
            status_certificate = (
                x509.CertificateBuilder().subject_name(certificate.subject).issuer_name(certificate.subject)
                .public_key(_ec.generate_private_key(_ec.SECP256R1()).public_key())
                .serial_number(asked.serial_number)
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                .sign(_ec.generate_private_key(_ec.SECP256R1()), _hashes.SHA256()))
        builder = ocsp.OCSPResponseBuilder().responder_id(ocsp.OCSPResponderEncoding.HASH, certificate).add_response(
            cert=status_certificate, issuer=certificate, algorithm=asked.hash_algorithm,
            cert_status=cert_status, this_update=now - timedelta(minutes=5),
            next_update=now + timedelta(days=max(1, min(crl_days, 7))),
            revocation_time=revoked_at if cert_status == ocsp.OCSPCertStatus.REVOKED else None,
            revocation_reason=reason if cert_status == ocsp.OCSPCertStatus.REVOKED else None)
    try:
        nonce_value = asked.extensions.get_extension_for_class(x509.OCSPNonce).value
        nonce = getattr(nonce_value, "nonce", None)
        if not isinstance(nonce, bytes):
            nonce = bytes(nonce_value)
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
    except x509.ExtensionNotFound:
        pass
    from pki import _is_hashless_public_key
    if _is_hashless_public_key(key.public_key()):
        der = builder.sign(key, None).public_bytes(serialization.Encoding.DER)
    else:
        der = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    response = Response(der, mimetype="application/ocsp-response")
    response.headers["Cache-Control"] = "public, max-age=300"
    return response


@ocsp_responder.post("/ocsp")
def respond_post():
    if request.mimetype != "application/ocsp-request":
        return Response("Use application/ocsp-request.", status=400)
    body = request.get_data(cache=False)
    if len(body) > MAX_BODY:
        return _error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    from app import get_db
    from enterprise import get_setting
    return build_response(body, get_db(), get_setting)


@ocsp_responder.get("/ocsp/<path:payload>")
def respond_get(payload):
    try:
        padded = payload.translate(str.maketrans("-_", "+/")) + "=" * (-len(payload) % 4)
        body = base64.b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return _error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    if len(body) > MAX_BODY:
        return _error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    from app import get_db
    from enterprise import get_setting
    return build_response(body, get_db(), get_setting)


def init_ocsp(app):
    app.register_blueprint(ocsp_responder)
