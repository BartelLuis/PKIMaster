"""Append-only issuance transparency log with signed Merkle checkpoints.

Every issued end-entity certificate appends a public, hash-chained leaf; the
Merkle root is signed with a dedicated log key after each append. Third parties
verify inclusion proofs over the published entries and checkpoints without
access to the server, so silent misissuance leaves durable evidence.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes as crypto_hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Blueprint, Response, jsonify, render_template, request

transparency = Blueprint("transparency", __name__)
ZERO = "0" * 64
CHECKPOINT_DOMAIN = b"PKIMaster-Transparency-v1"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def leaf_hash(payload: str) -> str:
    return _digest(b"pkimaster-transparency-leaf-v1\x00" + payload.encode())


def merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return ZERO
    level = [bytes.fromhex(value) for value in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + left + right).digest()
                 for left, right in zip(level[::2], level[1::2])]
    return level[0].hex()


def inclusion_path(hashes: list[str], index: int) -> list[str]:
    path, level, position = [], list(hashes), index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        if position % 2:
            path.append(level[position - 1])
            position = (position - 1) // 2
        else:
            path.append(level[position + 1])
            position //= 2
        level = [hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()
                 for left, right in zip(level[::2], level[1::2])]
    return path


def _key(db, cipher):
    row = db.execute("SELECT public_key_der,private_key_pem FROM transparency_key WHERE id=1").fetchone()
    if row and row["private_key_pem"]:
        return bytes(row["public_key_der"]), serialization.load_pem_private_key(cipher().decrypt(row["private_key_pem"].encode()), password=None)
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    db.execute("INSERT OR REPLACE INTO transparency_key (id,public_key_der,private_key_pem) VALUES (1,?,?)",
               (public, cipher().encrypt(private.private_bytes(
                   serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                   serialization.NoEncryption())).decode()))
    return public, private


def record_issuance(db, *, certificate_pem, authority_certificate_pem, common_name,
                    authority_id, serial_number, not_before, not_after, subject_alt_names) -> None:
    """Append the certificate as a public leaf and re-sign the checkpoint."""
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode())
    authority = x509.load_pem_x509_certificate(authority_certificate_pem.encode())
    payload = json.dumps({
        "v": 1, "authority_id": authority_id, "serial_number": serial_number,
        "common_name": common_name, "subject_alt_names": subject_alt_names,
        "not_before": not_before, "not_after": not_after,
        "issuer_sha256": _digest(authority.public_bytes(serialization.Encoding.DER)),
        "public_key_sha256": _digest(certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
    }, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    previous = db.execute("SELECT leaf_hash FROM transparency_leaves ORDER BY seq DESC LIMIT 1").fetchone()
    chain_previous = previous["leaf_hash"] if previous else ZERO
    db.execute("""INSERT INTO transparency_leaves
        (created_at,authority_id,serial_number,common_name,subject_alt_names,not_before,not_after,
         issuer_sha256,public_key_sha256,previous_hash,leaf_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (datetime.now(UTC).isoformat(), authority_id, serial_number, common_name, subject_alt_names,
         not_before, not_after,
         _digest(authority.public_bytes(serialization.Encoding.DER)),
         _digest(certificate.public_key().public_bytes(
             serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
         chain_previous, leaf_hash(payload)))
    hashes = [row[0] for row in db.execute("SELECT leaf_hash FROM transparency_leaves ORDER BY seq")]
    from app import private_key_cipher
    public, private = _key(db, private_key_cipher)
    tree_size, signed_at = len(hashes), datetime.now(UTC).isoformat()
    signature = private.sign(CHECKPOINT_DOMAIN + b"|" + str(tree_size).encode() + b"|" +
                             merkle_root(hashes).encode() + b"|" + signed_at.encode(),
                             ec.ECDSA(crypto_hashes.SHA256()))
    db.execute("""INSERT INTO transparency_head (id,tree_size,root_hash,signed_at,signature,public_key_der)
        VALUES (1,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET tree_size=excluded.tree_size,
        root_hash=excluded.root_hash,signed_at=excluded.signed_at,signature=excluded.signature,
        public_key_der=excluded.public_key_der""",
        (tree_size, merkle_root(hashes), signed_at, base64.b64encode(signature).decode(),
         base64.b64encode(public).decode()))


def head_json(db):
    row = db.execute("SELECT * FROM transparency_head WHERE id=1").fetchone()
    if not row:
        return None
    return {"format": "pkimaster-transparency-v1", "tree_size": row["tree_size"],
            "root_hash": row["root_hash"], "signed_at": row["signed_at"],
            "signature": row["signature"], "public_key_der": row["public_key_der"]}


@transparency.get("/transparency")
def overview():
    from app import get_db
    head = head_json(get_db())
    total = 0 if head is None else head["tree_size"]
    return render_template("transparency.html", title="Issuance transparency", head=head, tree_size=total)


@transparency.get("/transparency/head.json")
def head():
    from app import get_db
    head = head_json(get_db())
    if head is None:
        return Response("No certificate has been issued yet.", status=404)
    return jsonify(head)


@transparency.get("/transparency/entries.json")
def entries():
    from app import get_db
    since_argument = request.args.get("since", "0")
    limit_argument = request.args.get("limit", "1000")
    try:
        since = max(0, int(since_argument)) if since_argument.isascii() and since_argument.isdigit() else 0
        limit = max(1, min(1000, int(limit_argument))) if limit_argument.isascii() and limit_argument.isdigit() else 1000
    except ValueError:
        since, limit = 0, 1000
    rows = get_db().execute("""SELECT * FROM transparency_leaves WHERE seq>? ORDER BY seq LIMIT ?""",
                             (since, limit)).fetchall()
    leaves = [{key: row[key] for key in row.keys()} for row in rows]
    return jsonify({"from_seq": since, "leaves": leaves})


@transparency.get("/transparency/proof.json")
def proof():
    from app import get_db
    serial = request.args.get("serial", "").strip().lower()
    if not serial or len(serial) > 64:
        return Response("Provide the certificate serial.", status=400)
    db = get_db()
    row = db.execute("SELECT * FROM transparency_leaves WHERE serial_number=? ORDER BY seq LIMIT 1",
                     (serial,)).fetchone()
    head_value = head_json(db)
    if row is None or head_value is None:
        return Response("This serial is not in the transparency log.", status=404)
    hashes = [item[0] for item in db.execute("SELECT leaf_hash FROM transparency_leaves ORDER BY seq")]
    index = next(position for position, item in enumerate(hashes) if item == row["leaf_hash"])
    return jsonify({"leaf": {key: row[key] for key in row.keys()},
                    "index": index, "audit_path": inclusion_path(hashes, index),
                    "head": head_value})


def init_transparency(app):
    from app import private_key_cipher
    with app.app_context():
        with closing(sqlite3.connect(app.config["DATABASE"])) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS transparency_leaves (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
                authority_id INTEGER NOT NULL, serial_number TEXT NOT NULL, common_name TEXT NOT NULL,
                subject_alt_names TEXT NOT NULL, not_before TEXT NOT NULL, not_after TEXT NOT NULL,
                issuer_sha256 TEXT NOT NULL, public_key_sha256 TEXT NOT NULL,
                previous_hash TEXT NOT NULL, leaf_hash TEXT NOT NULL UNIQUE)""")
            db.execute("""CREATE TABLE IF NOT EXISTS transparency_key (
                id INTEGER PRIMARY KEY CHECK(id=1), public_key_der BLOB NOT NULL, private_key_pem TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS transparency_head (
                id INTEGER PRIMARY KEY CHECK(id=1), tree_size INTEGER NOT NULL, root_hash TEXT NOT NULL,
                signed_at TEXT NOT NULL, signature TEXT NOT NULL, public_key_der TEXT NOT NULL)""")
            for statement in (
                "CREATE TRIGGER IF NOT EXISTS transparency_no_update BEFORE UPDATE ON transparency_leaves BEGIN SELECT RAISE(ABORT,'Transparency leaves are append-only'); END",
                "CREATE TRIGGER IF NOT EXISTS transparency_no_delete BEFORE DELETE ON transparency_leaves BEGIN SELECT RAISE(ABORT,'Transparency leaves are append-only'); END",
            ):
                db.execute(statement)
            db.execute("SELECT 1 FROM transparency_key WHERE id=1").fetchone() or _key(db, private_key_cipher)
    app.register_blueprint(transparency)
