"""Read-only security posture and portable audit evidence for authenticated staff."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from flask import Blueprint, Response, current_app, g, render_template, request
from audit_integrity import AuditIntegrityError, verify_chain, _rows
from enterprise import require_roles

security = Blueprint("security", __name__)


@security.get("/security")
@require_roles("admin", "operator", "auditor")
def overview():
    from app import get_db, authority_block_reason, current_authority
    from enterprise import get_setting
    db = get_db()
    # Read head and entries in one snapshot while other workers append.
    db.execute("BEGIN")
    error = ""
    try:
        checkpoint = verify_chain(db, current_app.config["KEY_ENCRYPTION_SECRET"])
    except AuditIntegrityError as exc:
        checkpoint, error = {}, str(exc)
    authority = current_authority(db)
    authorities = db.execute(
        "SELECT id,name,role,state,revoked_at FROM authorities WHERE revoked_at IS NULL ORDER BY id"
    ).fetchall()
    multi_ca_enabled = get_setting("multi_ca_enabled", False)
    legacy = db.execute("SELECT legacy_count FROM audit_state WHERE id=1").fetchone()[0]
    admins = db.execute("SELECT COUNT(*) FROM users WHERE active=1 AND role='admin' AND mfa_secret IS NOT NULL").fetchone()[0]
    block_reason = (authority_block_reason(authority) if authority else
                    "MultiCA is enabled; select a default CA in Settings." if multi_ca_enabled and authorities else
                    "No CA initialized.")
    return render_template("security.html", title="Security posture", checkpoint=checkpoint, integrity_error=error,
                           authority=authority, block_reason=block_reason,
                           authorities=authorities, multi_ca_enabled=multi_ca_enabled,
                           legacy_events=legacy, enrolled_admins=admins)


@security.get("/security/audit-export")
@require_roles("admin", "auditor")
def export():
    from app import get_db
    db = get_db()
    forensic = request.args.get("forensic") == "1"
    if forensic and g.user["role"] != "admin":
        return Response("Only administrators may export forensic audit material.", status=403)
    since_argument = request.args.get("since", "")
    since = int(since_argument) if since_argument.isascii() and since_argument.isdigit() and len(since_argument) <= 12 else 0
    db.execute("BEGIN")
    try:
        checkpoint = verify_chain(db, current_app.config["KEY_ENCRYPTION_SECRET"])
    except AuditIntegrityError:
        return Response("Audit integrity verification failed; export refused.", status=409)
    records = list(_rows(db, "SELECT * FROM audit_events WHERE id>? ORDER BY id" if since else
                         "SELECT * FROM audit_events ORDER BY id", (since,) if since else ()))
    if not forensic:
        for record in records:
            record.pop("event_mac")  # HMACs remain server verification data, not exported credentials.
    data = {"format": "pkimaster-audit-v1", "exported_at": datetime.now(UTC).isoformat(),
            "checkpoint": checkpoint, "since_id": since, "includes_macs": forensic,
            "legacy_events": db.execute("SELECT legacy_count FROM audit_state WHERE id=1").fetchone()[0], "events": records}
    return Response(json.dumps(data, ensure_ascii=True, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": 'attachment; filename="pkimaster-audit.json"'})
