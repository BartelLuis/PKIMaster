"""AD-style publication of issued certificates into an LDAP directory."""
from __future__ import annotations

import json
import re
import ssl
from contextlib import closing
from datetime import UTC, datetime
from urllib.parse import urlsplit

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask import current_app

from enterprise import audit_event, require_roles

directory = Blueprint("directory_publication", __name__)
DEFAULTS = {"enabled": False, "ldap_url": "", "ldap_ca_pem": "", "bind_dn": "", "bind_password": "",
            "base_dn": "", "user_attribute": "uid", "attribute_name": "userCertificate"}
SECRET_FIELDS = {"bind_password"}
MAX_PENDING = 500


def configuration():
    from app import get_db, private_key_cipher
    row = get_db().execute("SELECT value FROM settings WHERE key='directory_publication_config'").fetchone()
    if row:
        try:
            return {**DEFAULTS, **json.loads(private_key_cipher().decrypt(row[0].encode()))}
        except (ValueError, TypeError):
            raise RuntimeError("Stored directory publication configuration is unreadable.")
    return dict(DEFAULTS)


def public_configuration(value):
    return {key: "" if key in SECRET_FIELDS else value[key] for key in DEFAULTS}


def _validate(values):
    if not values["ldap_url"] and not values["enabled"]:
        return values
    if not values["ldap_url"]:
        raise ValueError("Provide the LDAP or Active Directory URL.")
    parsed = urlsplit(values["ldap_url"] if "://" in values["ldap_url"] else "ldap://" + values["ldap_url"])
    if parsed.scheme not in {"ldap", "ldaps"} or not parsed.hostname:
        raise ValueError("Use an ldap:// or ldaps:// directory URL.")
    if parsed.path or parsed.query or parsed.username:
        raise ValueError("The directory URL must consist of a scheme, host and optional port only.")
    if not all(values[key] for key in ("bind_dn", "bind_password", "base_dn")):
        raise ValueError("Provide the service bind account and the search base.")
    for name in ("user_attribute", "attribute_name"):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", values[name]):
            raise ValueError("Use plain directory attribute names such as uid and userCertificate.")
    if len(values["bind_password"]) > 256 or any(len(values[key]) > 4096 for key in ("bind_dn", "base_dn", "ldap_ca_pem")):
        raise ValueError("A directory setting is too long.")
    if values["ldap_ca_pem"]:
        ssl.create_default_context(cadata=values["ldap_ca_pem"])
    return values


def _connect(config):
    """Open a bound, StartTLS-secured service connection to the directory."""
    parsed = urlsplit(config["ldap_url"] if "://" in config["ldap_url"] else "ldap://" + config["ldap_url"])
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=config["ldap_ca_pem"] or None, sni=parsed.hostname)
    server = ldap3.Server(parsed.hostname, port=parsed.port or (636 if parsed.scheme == "ldaps" else 389),
                          use_ssl=parsed.scheme == "ldaps", tls=tls, connect_timeout=5, get_info=ldap3.NONE)
    connection = ldap3.Connection(server, user=config["bind_dn"], password=config["bind_password"],
                                  authentication=ldap3.SIMPLE, auto_referrals=False, receive_timeout=5,
                                  raise_exceptions=True)
    try:
        connection.open()
        if parsed.scheme == "ldap" and not connection.start_tls():
            raise ValueError("LDAP StartTLS failed.")
        if not connection.bind():
            raise ValueError("Directory bind failed.")
    except Exception:
        connection.unbind()
        raise
    return connection


def _entries(connection, config, common_name):
    query = f"({config['user_attribute']}={escape_filter_chars(common_name)})"
    if not connection.search(config["base_dn"], query, search_scope=ldap3.SUBTREE,
                             attributes=[config["user_attribute"]], size_limit=2, time_limit=10):
        return []
    return list(connection.entries)


def test_connection(config):
    connection = _connect(config)
    try:
        _entries(connection, config, "example-nonexistent-account")
    finally:
        connection.unbind()
    return True


def publish_pending(db, config):
    """Write unexpired certificates whose common name matches one account."""
    now = datetime.now(UTC).isoformat()
    pending = db.execute("""SELECT c.id, c.common_name, c.certificate_pem FROM certificates c
        LEFT JOIN directory_publications p ON p.certificate_id = c.id
        WHERE c.revoked_at IS NULL AND c.not_after > ?
          AND (p.certificate_id IS NULL OR p.status != 'published')
        ORDER BY c.id LIMIT ?""", (now, MAX_PENDING)).fetchall()
    if not pending:
        return {"published": 0, "failed": 0, "remaining": 0}
    published, failed = 0, 0
    connection = _connect(config)
    try:
        for row in pending:
            try:
                entries = _entries(connection, config, row["common_name"])
                if len(entries) != 1:
                    raise ValueError(f"{len(entries)} directory account(s) match the common name; expected exactly one."
                                     if entries else "No directory account matches the common name.")
                from cryptography import x509 as crypto_x509
                from cryptography.hazmat.primitives import serialization
                der = crypto_x509.load_pem_x509_certificate(row["certificate_pem"].encode()).public_bytes(
                    serialization.Encoding.DER)
                changes = {config["attribute_name"]: [(ldap3.MODIFY_REPLACE, [der])]}
                if not connection.modify(entries[0].entry_dn, changes):
                    raise ValueError("The directory refused the certificate update.")
                db.execute("""INSERT INTO directory_publications (certificate_id,account_dn,status,published_at,error)
                    VALUES (?,?,?,?,?) ON CONFLICT(certificate_id) DO UPDATE SET
                    account_dn=excluded.account_dn,status=excluded.status,published_at=excluded.published_at,error=excluded.error""",
                    (row["id"], entries[0].entry_dn, "published", now, ""))
                published += 1
            except (ValueError, TypeError, LDAPException) as error:
                db.execute("""INSERT INTO directory_publications (certificate_id,account_dn,status,published_at,error)
                    VALUES (?,?,?,?,?) ON CONFLICT(certificate_id) DO UPDATE SET
                    status=excluded.status,published_at=excluded.published_at,error=excluded.error""",
                    (row["id"], "", "failed", now, str(error)[:500]))
                failed += 1
        # Failures stay pending so the next run retries them once the account exists.
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        connection.unbind()
    remaining = db.execute("SELECT COUNT(*) FROM certificates c LEFT JOIN directory_publications p"
                           " ON p.certificate_id=c.id WHERE c.revoked_at IS NULL AND c.not_after > ?"
                           " AND (p.certificate_id IS NULL OR p.status!='published')", (now,)).fetchone()[0]
    return {"published": published, "failed": failed, "remaining": remaining}


@directory.route("/settings/directory", methods=["GET", "POST"])
@require_roles("admin")
def settings():
    from app import get_db, private_key_cipher
    db = get_db()
    stored = configuration()
    result = None
    if request.method == "POST":
        from approvals import approval_gate
        approval_response = approval_gate()
        if approval_response is not None:
            return approval_response
        action = request.form.get("action", "save")
        try:
            candidate = {key: (request.form.get(key, "") if key == "ldap_ca_pem" else request.form.get(key, "").strip())
                         for key in DEFAULTS if key not in SECRET_FIELDS}
            candidate["enabled"] = request.form.get("enabled") == "on"
            candidate["bind_password"] = request.form.get("bind_password", "")
            merged = {**stored, **{key: value for key, value in candidate.items() if key != "bind_password"}}
            merged["bind_password"] = candidate["bind_password"] or stored["bind_password"]
            if action == "save":
                _validate(merged)
                db.execute("INSERT INTO settings VALUES ('directory_publication_config',?)"
                           " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (private_key_cipher().encrypt(json.dumps(merged, sort_keys=True).encode()).decode(),))
                audit_event("directory.settings_updated", "settings", "directory",
                            "enabled=" + str(merged["enabled"]).lower())
                db.commit()
                flash("Directory publication settings saved.", "success")
                return redirect(url_for("directory_publication.settings"))
            if action == "test":
                test_connection(_validate(merged))
                flash("The directory connection, TLS and bind succeeded.", "success")
            elif action == "publish":
                result = publish_pending(get_db(), _validate(merged))
                audit_event("directory.published", "settings", "directory",
                            f"published={result['published']}; failed={result['failed']}; remaining={result['remaining']}")
                db.commit()
                flash(f"Published {result['published']} certificate(s); {result['failed']} failed; "
                      f"{result['remaining']} still pending.", "success")
            else:
                raise ValueError("Unknown directory action.")
        except (ValueError, TypeError, ssl.SSLError, RuntimeError) as error:
            db.rollback()
            current_app.logger.warning("Directory publication action failed: %s", error)
            flash(str(error), "error")
    recent = db.execute("""SELECT p.*, c.common_name FROM directory_publications p
        JOIN certificates c ON c.id=p.certificate_id ORDER BY p.published_at DESC LIMIT 50""").fetchall()
    return render_template("directory_publication.html", title="Directory publication",
                           config=public_configuration(stored), result=result, recent=recent)


def init_directory_publication(app):
    from app import get_db
    with app.app_context():
        with closing(get_db()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS directory_publications (
                certificate_id INTEGER PRIMARY KEY REFERENCES certificates(id) ON DELETE CASCADE,
                account_dn TEXT NOT NULL, status TEXT NOT NULL, published_at TEXT NOT NULL, error TEXT NOT NULL DEFAULT '')""")
    app.register_blueprint(directory)
