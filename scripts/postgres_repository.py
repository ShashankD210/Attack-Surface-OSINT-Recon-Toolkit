"""Unified PostgreSQL repository facade for the Flask runtime migration.

The facade centralizes auth, tenant-scoped domain services and integration outbox
operations behind one dependency-injectable object. It does not switch the Flask
application automatically: the legacy Flask routes still contain SQLite and
filesystem-backed scan-history calls and must remain fail-closed until those
routes are migrated and staging is validated.
"""
from __future__ import annotations

import psycopg
from . import postgres_auth, postgres_outbox, postgres_services
from .postgres_store import authenticated_tenant_connection, connect, add_member


class PostgresRepository:
    """Single entry point for PostgreSQL-backed runtime persistence."""

    def __init__(self, dsn=None):
        if dsn is not None and not str(dsn).startswith(("postgresql://", "postgres://")):
            raise ValueError("dsn must be a PostgreSQL connection URL")
        self.dsn = dsn

    # Authentication and session lifecycle (pre-tenant identity operations).
    def get_user(self, username):
        return postgres_auth.get_user(username, self.dsn)

    def get_user_by_id(self, user_id):
        return postgres_auth.get_user_by_id(user_id, self.dsn)

    def session_is_valid(self, user_id, session_epoch):
        return postgres_auth.session_is_valid(user_id, session_epoch, self.dsn)

    def record_successful_login(self, user_id):
        return postgres_auth.record_successful_login(user_id, self.dsn)

    def login_is_locked(self, identity, **limits):
        return postgres_auth.login_is_locked(identity, dsn=self.dsn, **limits)

    def record_login_failure(self, identity, **limits):
        return postgres_auth.record_login_failure(identity, dsn=self.dsn, **limits)

    def clear_login_failures(self, identity):
        return postgres_auth.clear_login_failures(identity, self.dsn)

    def issue_password_reset(self, user_id, *, ttl_minutes=30):
        return postgres_auth.issue_password_reset(
            user_id, ttl_minutes=ttl_minutes, dsn=self.dsn
        )

    def consume_password_reset(self, token, password, hash_password):
        return postgres_auth.consume_password_reset(
            token, password, hash_password, self.dsn
        )

    def set_mfa_secret(self, user_id, encrypted_secret, *, enabled=True):
        return postgres_auth.set_mfa_secret(
            user_id, encrypted_secret, enabled=enabled, dsn=self.dsn
        )

    def get_mfa_secret(self, user_id):
        return postgres_auth.get_mfa_secret(user_id, self.dsn)

    def replace_recovery_codes(self, user_id, codes):
        return postgres_auth.replace_recovery_codes(user_id, codes, self.dsn)

    def consume_recovery_code(self, user_id, code):
        return postgres_auth.consume_recovery_code(user_id, code, self.dsn)

    def list_user_organizations(self, user_id):
        return postgres_auth.list_user_organizations(user_id, self.dsn)

    # Every tenant operation below binds the live session epoch and membership.
    def authenticated_transaction(self, user_id, session_epoch, organization_id):
        return authenticated_tenant_connection(
            user_id, session_epoch, organization_id, self.dsn
        )

    def list_work_items(self, user_id, session_epoch, organization_id, **filters):
        return postgres_services.list_work_items(
            user_id, organization_id, session_epoch=session_epoch, dsn=self.dsn, **filters
        )

    def update_work_item(self, user_id, session_epoch, organization_id, item_id, **changes):
        return postgres_services.update_work_item(
            user_id, organization_id, item_id, session_epoch=session_epoch, dsn=self.dsn, **changes
        )

    def list_scans(self, user_id, session_epoch, organization_id, **filters):
        return postgres_services.list_scans(
            user_id, organization_id, session_epoch=session_epoch, dsn=self.dsn, **filters
        )

    def start_scan(self, user_id, session_epoch, organization_id, target, mode, output_dir=None):
        return postgres_services.start_scan(
            user_id, organization_id, target, mode, output_dir, self.dsn, session_epoch=session_epoch
        )

    def finish_scan(self, user_id, session_epoch, organization_id, scan_id, **result):
        return postgres_services.finish_scan(
            user_id, organization_id, scan_id, session_epoch=session_epoch, dsn=self.dsn, **result
        )

    def enqueue_integration(self, user_id, session_epoch, organization_id, provider,
                            aggregate_id, dedupe_key, payload, **options):
        return postgres_outbox.enqueue(
            user_id, organization_id, provider, aggregate_id, dedupe_key,
            payload, session_epoch=session_epoch, dsn=self.dsn, **options
        )

    def claim_integration_events(self, user_id, session_epoch, organization_id, **options):
        return postgres_outbox.claim(
            user_id, organization_id, session_epoch=session_epoch, dsn=self.dsn, **options
        )

    def mark_integration_delivered(self, user_id, session_epoch, organization_id, outbox_id,
                                   lease_token, **result):
        return postgres_outbox.mark_delivered(
            user_id, organization_id, outbox_id, lease_token,
            session_epoch=session_epoch, dsn=self.dsn, **result
        )

    def reschedule_integration(self, user_id, session_epoch, organization_id, outbox_id,
                               lease_token, error, **options):
        return postgres_outbox.reschedule(
            user_id, organization_id, outbox_id, lease_token, error,
            session_epoch=session_epoch, dsn=self.dsn, **options
        )

    # Tenant-aware user administration. User creation and membership assignment
    # are atomic; only organization admins can manage membership in that tenant.
    def list_users(self, user_id, session_epoch, organization_id, *, limit=500):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self.authenticated_transaction(user_id, session_epoch, organization_id) as (db, _, membership):
            if membership["role"] != "admin":
                raise PermissionError("organization admin role required")
            rows = db.execute(
                """SELECT u.id,u.username,u.email,u.role,u.active,u.mfa_enabled,
                          u.session_epoch,m.role AS organization_role,m.active AS membership_active
                   FROM users u JOIN organization_memberships m ON m.user_id=u.id
                   WHERE m.organization_id=%s
                   ORDER BY u.username LIMIT %s""",
                (membership["organization_id"], limit),
            ).fetchall()
            return [dict(row) for row in rows]

    def create_user(self, actor_id, session_epoch, organization_id, *,
                    username, password_hash, role="viewer", email=None):
        username = str(username or "").strip()
        if not username or len(username) > 80:
            raise ValueError("username must contain 1 to 80 characters")
        if role not in {"admin", "analyst", "viewer"}:
            raise ValueError("invalid role")
        if not isinstance(password_hash, str) or not password_hash:
            raise ValueError("password_hash is required")
        with self.authenticated_transaction(actor_id, session_epoch, organization_id) as (db, _, membership):
            if membership["role"] != "admin":
                raise PermissionError("organization admin role required")
            try:
                row = db.execute(
                    """INSERT INTO users(username,email,password_hash,role)
                       VALUES(%s,%s,%s,'viewer') RETURNING id,username,email,role,active,session_epoch""",
                    (username, email, password_hash),
                ).fetchone()
            except psycopg.IntegrityError as exc:
                raise ValueError("username already exists") from exc
            add_member(db, organization_id, row["id"], role)
            db.execute(
                """INSERT INTO audit_events
                   (organization_id,actor,action,object_type,object_id,details)
                   VALUES(%s,%s,'user_created','user',%s,'{}'::jsonb)""",
                (membership["organization_id"], str(actor_id), str(row["id"])),
            )
            return dict(row)

    def update_user(self, actor_id, session_epoch, organization_id, target_user_id,
                    *, role=None, active=None, email=None, password_hash=None):
        if role is not None and role not in {"admin", "analyst", "viewer"}:
            raise ValueError("invalid role")
        if active is not None and not isinstance(active, bool):
            raise ValueError("active must be boolean")
        with self.authenticated_transaction(actor_id, session_epoch, organization_id) as (db, _, membership):
            if membership["role"] != "admin":
                raise PermissionError("organization admin role required")
            member = db.execute(
                """SELECT role,active FROM organization_memberships
                   WHERE organization_id=%s AND user_id=%s FOR UPDATE""",
                (membership["organization_id"], int(target_user_id)),
            ).fetchone()
            if member is None:
                raise LookupError("active organization member not found")
            fields, values = [], []
            for column, value in (("email", email),
                                  ("password_hash", password_hash)):
                if value is not None:
                    fields.append(column + "=%s")
                    values.append(value)
            if fields:
                if "password_hash=%s" in fields:
                    fields.append("session_epoch=session_epoch+1")
                values.append(int(target_user_id))
                row = db.execute(
                    "UPDATE users SET " + ",".join(fields) + " WHERE id=%s RETURNING id,username,email,role,active,session_epoch",
                    values,
                ).fetchone()
            else:
                row = db.execute(
                    """SELECT u.id,u.username,u.email,u.role,u.active,u.session_epoch
                       FROM users u JOIN organization_memberships m ON m.user_id=u.id
                       WHERE u.id=%s AND m.organization_id=%s""",
                    (int(target_user_id), membership["organization_id"]),
                ).fetchone()
            if row is None:
                raise LookupError("active organization member not found")
            next_role = role if role is not None else member["role"]
            next_active = active if active is not None else member["active"]
            if member["role"] == "admin" and member["active"] and (
                    next_role != "admin" or not next_active):
                remaining = db.execute(
                    """SELECT count(*) AS n FROM organization_memberships
                       WHERE organization_id=%s AND active=TRUE AND role='admin'
                         AND user_id<>%s""",
                    (membership["organization_id"], int(target_user_id)),
                ).fetchone()["n"]
                if int(remaining) < 1:
                    raise ValueError("cannot remove or deactivate the last organization admin")
            if role is not None or active is not None:
                db.execute(
                    """UPDATE organization_memberships SET role=%s,active=%s
                       WHERE organization_id=%s AND user_id=%s""",
                    (next_role, next_active,
                     membership["organization_id"], int(target_user_id)),
                )
            db.execute(
                """INSERT INTO audit_events
                   (organization_id,actor,action,object_type,object_id,details)
                   VALUES(%s,%s,'user_updated','user',%s,'{}'::jsonb)""",
                (membership["organization_id"], str(actor_id), str(target_user_id)),
            )
            return dict(row)
