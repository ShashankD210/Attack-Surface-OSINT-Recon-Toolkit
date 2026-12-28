"""PostgreSQL-backed Flask request/session adapter with mandatory tenant context.

Set AST_WEB_BACKEND=postgres and AST_DATABASE_URL to use this adapter. Every
protected route resolves an active user/session epoch and a verified organization
membership before tenant data is read or changed. The SQLite implementation is
left intact for rollback and is never mixed into a PostgreSQL request.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, Response, abort, flash, g, redirect, render_template_string, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from . import postgres_auth as auth
    from .email_delivery import send_password_reset_email
    from .postgres_store import authenticated_tenant_connection, connect, migrate
    from .postgres_services import list_work_items, list_scans, update_work_item
    from .postgres_inventory import _canonical_inventory
    from .postgres_repository import PostgresRepository
    from .runtime_secrets import get_secret
except ImportError:
    import postgres_auth as auth
    from email_delivery import send_password_reset_email
    from postgres_store import authenticated_tenant_connection, connect, migrate
    from postgres_services import list_work_items, list_scans, update_work_item
    from postgres_inventory import _canonical_inventory
    from postgres_repository import PostgresRepository
    from runtime_secrets import get_secret

ROOT = Path(__file__).resolve().parents[1]


def _csv_cell(value):
    """Neutralize spreadsheet formula prefixes in untrusted exported values."""
    value = "" if value is None else str(value)
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def _identity_hash(kind, value):
    return hashlib.sha256((kind + ":" + str(value).casefold()).encode()).hexdigest()


def _mfa_valid(user, code, dsn):
    code = str(code or "").strip()
    if user.get("mfa_enabled") and user.get("mfa_secret"):
        key = get_secret("AST_MFA_FERNET_KEY", required=False) or ""
        if not key:
            raise RuntimeError("AST_MFA_FERNET_KEY is required for MFA verification")
        try:
            secret = Fernet(key.encode()).decrypt(user["mfa_secret"].encode()).decode()
        except (InvalidToken, ValueError):
            return False
        try:
            if code and pyotp.TOTP(secret).verify(code, valid_window=1):
                return True
        except (TypeError, ValueError):
            # Recovery codes are not numeric TOTP values; try the one-time
            # recovery-code verifier after a non-matching or malformed TOTP.
            pass
        return auth.consume_recovery_code(user["id"], code, dsn)
    if user.get("role") == "admin" or os.environ.get("AST_MFA_REQUIRED", "0") == "1":
        return False
    return not code


def _reset_throttled(identity, dsn):
    return auth.login_is_locked("reset:" + identity, dsn=dsn)


def _record_reset(identity, dsn):
    auth.record_login_failure("reset:" + identity, dsn=dsn)


def _audit_auth(user_id, action, details=None, dsn=None):
    orgs = auth.list_user_organizations(user_id, dsn=dsn)
    if not orgs:
        return
    with authenticated_tenant_connection(user_id, auth.get_user_by_id(user_id, dsn)["session_epoch"],
                                         orgs[0]["id"], dsn) as (db, user, membership):
        db.execute(
            """INSERT INTO audit_events
               (organization_id,actor,action,object_type,object_id,details)
               VALUES(%s,%s,%s,'user',%s,%s::jsonb)""",
            (orgs[0]["id"], user["username"], action, str(user_id),
             json.dumps(details or {}, ensure_ascii=False)),
        )


def create_app(config_path=None):
    dsn = (get_secret("AST_DATABASE_URL", required=False) or "").strip()
    if not dsn.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("AST_DATABASE_URL must be a PostgreSQL URL when AST_WEB_BACKEND=postgres")
    secret = get_secret("AST_WEB_SECRET_KEY", required=False) or ""
    if len(secret) < 32:
        raise RuntimeError("Set AST_WEB_SECRET_KEY to a random value of at least 32 characters")
    secure_value = os.environ.get("AST_COOKIE_SECURE", "0").strip()
    if secure_value not in {"0", "1"}:
        raise RuntimeError("AST_COOKIE_SECURE must be exactly 0 or 1")
    host = os.environ.get("AST_WEB_HOST", "127.0.0.1").strip().lower()
    if host not in {"127.0.0.1", "localhost", "::1"} and secure_value != "1":
        raise RuntimeError("AST_COOKIE_SECURE=1 is required when AST_WEB_HOST is not loopback")
    # Migration is an explicit deployment step. Never run schema DDL with the web
    # application's restricted RLS role.
    if os.environ.get("AST_POSTGRES_AUTO_MIGRATE", "0") == "1":
        migrator_dsn = get_secret("AST_DATABASE_MIGRATOR_URL", required=False)
        if not migrator_dsn:
            raise RuntimeError("AST_DATABASE_MIGRATOR_URL is required for auto-migration")
        migrate(migrator_dsn)

    try:
        from .web_platform import PAGE, LOGIN, RESET_REQUEST, RESET_FORM
    except ImportError:
        from web_platform import PAGE, LOGIN, RESET_REQUEST, RESET_FORM

    app = Flask(__name__)
    app.secret_key = secret
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure_value == "1",
        PERMANENT_SESSION_LIFETIME=28800, MAX_CONTENT_LENGTH=1024 * 1024,
    )
    CSRFProtect(app)

    def current_user():
        uid, epoch = session.get("user_id"), session.get("session_epoch")
        if uid is None or epoch is None:
            return None
        user = auth.get_user_by_id(uid, dsn)
        if not user or not user["active"] or int(user["session_epoch"]) != int(epoch):
            session.clear()
            return None
        orgs = auth.list_user_organizations(uid, dsn)
        selected = session.get("organization_id")
        if selected is None and len(orgs) == 1:
            selected = str(orgs[0]["id"])
            session["organization_id"] = selected
        match = next((o for o in orgs if str(o["id"]) == str(selected)), None)
        if selected and not match:
            session.pop("organization_id", None)
            selected = None
        user["organizations"] = orgs
        user["organization_id"] = str(match["id"]) if match else None
        if match:
            user["role"] = match["role"]
            user["organization_name"] = match["display_name"]
        return user

    def login_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login", next=request.path))
            g.asm_user = user
            return fn(*args, **kwargs)
        return wrapped

    def tenant_required(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if not g.asm_user["organization_id"]:
                return redirect(url_for("workspace"))
            # Establish and validate tenant context before route logic. Service
            # methods repeat this check in their own transaction to close races.
            with authenticated_tenant_connection(
                g.asm_user["id"], g.asm_user["session_epoch"],
                g.asm_user["organization_id"], dsn
            ):
                pass
            return fn(*args, **kwargs)
        return wrapped

    @app.after_request
    def secure_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        if request.path.startswith("/password-reset"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/healthz")
    def health():
        try:
            with connect(dsn) as db:
                db.execute("SELECT 1").fetchone()
            return {"status": "ok", "checks": {"platform_database": "ok"}}
        except Exception:
            app.logger.exception("PostgreSQL health check failed")
            return {"status": "degraded", "checks": {"platform_database": "error"}}, 503

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            source = request.remote_addr or "unknown"
            identities = [
                _identity_hash("account", username),
                _identity_hash("source", source),
                _identity_hash("pair", username + "|" + source),
            ]
            if any(auth.login_is_locked(identity, dsn=dsn) for identity in identities):
                flash("Sign-in temporarily unavailable. Try again later.")
                return render_template_string(LOGIN), 429
            user = auth.get_user(username, dsn)
            valid = bool(user and user["active"] and check_password_hash(
                user["password_hash"], request.form.get("password", "")
            ))
            if valid:
                try:
                    valid = _mfa_valid(user, request.form.get("otp"), dsn)
                except RuntimeError:
                    app.logger.exception("MFA configuration error")
                    valid = False
            if valid:
                for identity in identities:
                    auth.clear_login_failures(identity, dsn)
                auth.record_successful_login(user["id"], dsn)
                user = auth.get_user(username, dsn)
                session.clear()
                session["user_id"] = user["id"]
                session["session_epoch"] = user["session_epoch"]
                session.permanent = True
                orgs = auth.list_user_organizations(user["id"], dsn)
                if len(orgs) == 1:
                    session["organization_id"] = str(orgs[0]["id"])
                _audit_auth(user["id"], "login", dsn=dsn)
                return redirect(url_for("dashboard") if len(orgs) == 1 else url_for("workspace"))
            for identity in identities:
                auth.record_login_failure(identity, dsn=dsn)
            flash("Invalid username, password or authenticator code.")
        return render_template_string(LOGIN)

    @app.route("/workspace", methods=["GET", "POST"])
    @login_required
    def workspace():
        orgs = g.asm_user["organizations"] if hasattr(g, "asm_user") else current_user()["organizations"]
        if request.method == "POST":
            selected = request.form.get("organization_id", "")
            match = next((o for o in orgs if str(o["id"]) == selected), None)
            if not match:
                abort(403)
            session["organization_id"] = str(match["id"])
            return redirect(url_for("dashboard"))
        return render_template_string(
            '<!doctype html><title>Select workspace</title><h1>Select workspace</h1>'
            '<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">'
            '<select name="organization_id" required>{% for org in orgs %}'
            '<option value="{{ org.id }}">{{ org.display_name }}</option>{% endfor %}'
            '</select><button>Continue</button></form>', orgs=orgs
        )

    @app.route("/password-reset/request", methods=["GET", "POST"])
    def password_reset_request():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            source = request.remote_addr or "unknown"
            identities = [_identity_hash("reset-account", username),
                          _identity_hash("reset-source", source)]
            if not any(_reset_throttled(i, dsn) for i in identities):
                for identity in identities:
                    _record_reset(identity, dsn)
                user = auth.get_user(username, dsn)
                if user and user["active"] and user.get("email"):
                    try:
                        token = auth.issue_password_reset(user["id"], dsn=dsn)
                        send_password_reset_email(user["email"], token)
                        _audit_auth(user["id"], "password_reset_requested", dsn=dsn)
                    except Exception:
                        app.logger.warning("PostgreSQL password reset delivery failed")
            flash("If the account is eligible, a password reset link will be sent.")
            return redirect(url_for("login"))
        return render_template_string(RESET_REQUEST)

    @app.route("/password-reset/<token>", methods=["GET", "POST"])
    def password_reset(token):
        if request.method == "POST":
            password = request.form.get("password", "")
            if password != request.form.get("confirm_password", ""):
                flash("Passwords do not match.")
                return render_template_string(RESET_FORM), 400
            try:
                auth.consume_password_reset(token, password, generate_password_hash, dsn)
                session.clear()
                flash("Password reset successful. Sign in with your new password.")
                return redirect(url_for("login"))
            except ValueError:
                flash("This reset link is invalid or has expired.")
                return render_template_string(RESET_FORM), 400
        return render_template_string(RESET_FORM)

    @app.post("/logout")
    @login_required
    def logout():
        _audit_auth(g.asm_user["id"], "logout", dsn=dsn)
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @tenant_required
    def dashboard():
        user = g.asm_user
        scans = list_scans(user["id"], user["organization_id"],
                           session_epoch=user["session_epoch"], limit=20, dsn=dsn)
        items = list_work_items(user["id"], user["organization_id"],
                                session_epoch=user["session_epoch"], limit=200, dsn=dsn)
        with authenticated_tenant_connection(user["id"], user["session_epoch"],
                                             user["organization_id"], dsn) as (db, _, _):
            snapshot = db.execute(
                """SELECT inventory,asset_count,content_sha256 FROM inventory_snapshots
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        assets = []
        if snapshot:
            inventory = snapshot["inventory"]
            encoded, count = _canonical_inventory(inventory)
            digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if count != snapshot["asset_count"] or digest != snapshot["content_sha256"].strip():
                raise RuntimeError("tenant inventory snapshot integrity check failed")
            assets = inventory.get("assets", [])
        return render_template_string(
            PAGE, user=user, scans=scans, items=items, assets=assets,
            open_items=sum(x["status"] not in ("resolved", "dismissed") for x in items),
            high_items=sum(x["risk_score"] >= 70 and x["status"] not in ("resolved", "dismissed") for x in items),
            statuses=["new", "triaged", "in_progress", "accepted_risk", "resolved", "dismissed"],
        )

    @app.post("/work-items/<int:item_id>")
    @tenant_required
    def update_item(item_id):
        user = g.asm_user
        if user["role"] not in ("admin", "analyst"):
            abort(403)
        try:
            update_work_item(
                user["id"], user["organization_id"], item_id,
                session_epoch=user["session_epoch"],
                status=request.form.get("status"),
                assigned_to=request.form.get("assigned_to"),
                due_date=request.form.get("due_date"), dsn=dsn,
            )
        except (ValueError, LookupError) as exc:
            abort(400, str(exc))
        flash("Work item updated.")
        return redirect(url_for("dashboard"))


    @app.get("/reports/inventory.pdf")
    @tenant_required
    def download_inventory_pdf():
        """Render only the authenticated tenant's integrity-checked snapshot."""
        user = g.asm_user
        with authenticated_tenant_connection(
            user["id"], user["session_epoch"], user["organization_id"], dsn
        ) as (db, _, _):
            snapshot = db.execute(
                """SELECT inventory,asset_count,content_sha256 FROM inventory_snapshots
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        if snapshot is None:
            abort(404)
        encoded, count = _canonical_inventory(snapshot["inventory"])
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        if count != snapshot["asset_count"] or digest != snapshot["content_sha256"].strip():
            raise RuntimeError("tenant inventory snapshot integrity check failed")
        try:
            from weasyprint import HTML
        except ImportError:
            abort(503, "PDF report generation is unavailable on this server")
        inventory = snapshot["inventory"]
        target = str(inventory.get("target") or "Not specified")
        generated = str(inventory.get("generated_at") or "Not recorded")
        rows = []
        for asset in inventory.get("assets", []):
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    __import__("html").escape(str(asset.get("type") or "")),
                    __import__("html").escape(str(asset.get("value") or "")),
                    __import__("html").escape(str(asset.get("risk_score") or "")),
                    __import__("html").escape(str(asset.get("confidence") or "")),
                    __import__("html").escape(str(asset.get("assessment") or "")),
                )
            )
        import io
        from html import escape
        document = """<!doctype html><html lang="en"><head><meta charset="utf-8">
        <title>Tenant inventory report</title>
        <style>
        @page { size: A4 landscape; margin: 16mm; }
        body { font: 10pt sans-serif; color: #202938; }
        h1 { font-size: 20pt; } .meta { color: #526071; margin-bottom: 18px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { border: 1px solid #cbd3dd; padding: 6px; text-align: left;
                 vertical-align: top; overflow-wrap: anywhere; }
        th { background: #edf1f6; }
        </style></head><body><h1>Attack Surface Inventory</h1>
        <p class="meta">Target: """ + escape(target) + """<br>Generated: """ + escape(generated) + """
        <br>Assets: """ + str(count) + """</p><table><thead><tr>
        <th>Type</th><th>Asset</th><th>Risk</th><th>Confidence</th><th>Assessment</th>
        </tr></thead><tbody>""" + "".join(rows) + """</tbody></table></body></html>"""
        output = io.BytesIO()
        HTML(string=document, base_url=None).write_pdf(output)
        return Response(
            output.getvalue(), mimetype="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="inventory.pdf"',
                     "Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    @app.get("/reports/inventory.json")
    @tenant_required
    def download_inventory_json():
        user = g.asm_user
        with authenticated_tenant_connection(user["id"], user["session_epoch"],
                                             user["organization_id"], dsn) as (db, _, _):
            snapshot = db.execute(
                """SELECT inventory,asset_count,content_sha256 FROM inventory_snapshots
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        if snapshot is None:
            abort(404)
        encoded, count = _canonical_inventory(snapshot["inventory"])
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        if count != snapshot["asset_count"] or digest != snapshot["content_sha256"].strip():
            raise RuntimeError("tenant inventory snapshot integrity check failed")
        return Response(encoded, mimetype="application/json",
                        headers={"Content-Disposition": 'attachment; filename="inventory.json"',
                                 "Cache-Control": "no-store"})

    @app.get("/reports/inventory.csv")
    @tenant_required
    def download_inventory_csv():
        user = g.asm_user
        with authenticated_tenant_connection(user["id"], user["session_epoch"],
                                             user["organization_id"], dsn) as (db, _, _):
            snapshot = db.execute(
                """SELECT inventory,asset_count,content_sha256 FROM inventory_snapshots
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        if snapshot is None:
            abort(404)
        encoded, count = _canonical_inventory(snapshot["inventory"])
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        if count != snapshot["asset_count"] or digest != snapshot["content_sha256"].strip():
            raise RuntimeError("tenant inventory snapshot integrity check failed")
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(["type", "value", "target", "risk_score", "confidence", "assessment"])
        for asset in snapshot["inventory"].get("assets", []):
            writer.writerow([_csv_cell(asset.get("type")), _csv_cell(asset.get("value")),
                             _csv_cell(snapshot["inventory"].get("target")),
                             _csv_cell(asset.get("risk_score")), _csv_cell(asset.get("confidence")),
                             _csv_cell(asset.get("assessment"))])
        return Response(stream.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="inventory.csv"',
                                 "Cache-Control": "no-store"})

    @app.get("/reports/scans.csv")
    @tenant_required
    def download_scans_csv():
        user = g.asm_user
        with authenticated_tenant_connection(user["id"], user["session_epoch"],
                                             user["organization_id"], dsn) as (db, _, _):
            rows = db.execute(
                """SELECT scan_id,target,mode,status,started_at,finished_at,asset_count,
                          risk_summary,error FROM scans ORDER BY started_at DESC LIMIT 5000"""
            ).fetchall()
        stream = io.StringIO()
        writer = csv.writer(stream)
        writer.writerow(["scan_id", "target", "mode", "status", "started_at",
                         "finished_at", "asset_count", "risk_summary", "error"])
        for row in rows:
            writer.writerow([_csv_cell(row["scan_id"]), _csv_cell(row["target"]),
                             _csv_cell(row["mode"]), _csv_cell(row["status"]),
                             _csv_cell(row["started_at"]), _csv_cell(row["finished_at"]),
                             _csv_cell(row["asset_count"]),
                             _csv_cell(json.dumps(row["risk_summary"], sort_keys=True)),
                             _csv_cell(row["error"])])
        return Response(stream.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="scans.csv"',
                                 "Cache-Control": "no-store"})

    @app.route("/admin/users", methods=["GET", "POST"])
    @tenant_required
    def admin_users():
        user = g.asm_user
        if user["role"] != "admin":
            abort(403)
        repository = PostgresRepository(dsn)
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "viewer")
            email = request.form.get("email", "").strip() or None
            if len(password) < 14:
                abort(400, "password must contain at least 14 characters")
            try:
                repository.create_user(user["id"], user["session_epoch"],
                    user["organization_id"], username=username,
                    password_hash=generate_password_hash(password), role=role, email=email)
            except (ValueError, PermissionError) as exc:
                abort(400, str(exc))
            flash("User created.")
            return redirect(url_for("admin_users"))
        users = repository.list_users(user["id"], user["session_epoch"],
                                      user["organization_id"])
        return render_template_string(
            """<!doctype html><title>Workspace users</title><h1>Workspace users</h1>
            <form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input name="username" maxlength="80" required placeholder="Username">
            <input name="email" type="email" placeholder="Email">
            <input name="password" type="password" minlength="14" required placeholder="Temporary password">
            <select name="role"><option>viewer</option><option>analyst</option><option>admin</option></select>
            <button>Create user</button></form>
            <table><tr><th>Username</th><th>Email</th><th>Role</th><th>Membership active</th><th>Update</th></tr>
            {% for item in users %}<tr><td>{{ item.username }}</td><td>{{ item.email or '' }}</td>
            <td>{{ item.organization_role }}</td><td>{{ item.membership_active }}</td><td><form method="post" action="{{ url_for('update_admin_user', target_user_id=item.id) }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><select name="role">
            <option value="viewer" {% if item.organization_role=='viewer' %}selected{% endif %}>viewer</option>
            <option value="analyst" {% if item.organization_role=='analyst' %}selected{% endif %}>analyst</option>
            <option value="admin" {% if item.organization_role=='admin' %}selected{% endif %}>admin</option></select>
            <select name="active"><option value="1" {% if item.membership_active %}selected{% endif %}>active</option>
            <option value="0" {% if not item.membership_active %}selected{% endif %}>inactive</option></select><button>Save</button></form></td></tr>{% endfor %}</table>""",
            users=users)

    @app.post("/admin/users/<int:target_user_id>")
    @tenant_required
    def update_admin_user(target_user_id):
        user = g.asm_user
        if user["role"] != "admin":
            abort(403)
        active_value = request.form.get("active")
        if active_value is not None and active_value not in {"0", "1"}:
            abort(400, "active must be 0 or 1")
        active = None if active_value is None else active_value == "1"
        role = request.form.get("role") or None
        email = request.form.get("email") if "email" in request.form else None
        password = request.form.get("password", "")
        password_hash = generate_password_hash(password) if password else None
        try:
            PostgresRepository(dsn).update_user(
                user["id"], user["session_epoch"], user["organization_id"],
                target_user_id, role=role, active=active, email=email,
                password_hash=password_hash)
        except (ValueError, PermissionError, LookupError) as exc:
            abort(400, str(exc))
        flash("User updated.")
        return redirect(url_for("admin_users"))

    return app
