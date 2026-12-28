"""Provision and authenticate tenant-bound non-human PostgreSQL service identities."""
from __future__ import annotations

import argparse
import hashlib
import secrets
import uuid

from werkzeug.security import generate_password_hash
from .postgres_store import connect
from .runtime_secrets import get_secret


def _token_digest(token: str) -> str:
    if not isinstance(token, str) or len(token) < 40 or len(token) > 512:
        raise ValueError("service token must be a high-entropy string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def authenticate_service_principal(token: str, dsn=None):
    digest = _token_digest(token)
    with connect(dsn) as db:
        row = db.execute(
            """SELECT sp.id,sp.name,sp.organization_id,sp.user_id,u.session_epoch
               FROM service_principals sp
               JOIN users u ON u.id=sp.user_id
               WHERE sp.token_hash=%s AND sp.active=TRUE AND u.active=TRUE""",
            (digest,),
        ).fetchone()
        if not row:
            return None
        db.execute("SELECT set_config('app.current_user_id',%s,true)",
                   (str(row["user_id"]),))
        membership = db.execute(
            """SELECT m.role FROM organization_memberships m
               JOIN organizations o ON o.id=m.organization_id
               WHERE m.organization_id=%s AND m.user_id=%s
                 AND m.active=TRUE AND o.active=TRUE""",
            (str(row["organization_id"]), int(row["user_id"])),
        ).fetchone()
        if not membership or membership["role"] not in {"admin", "analyst"}:
            return None
        return dict(row)


def create_service_principal(name: str, organization_id: str, dsn=None):
    name = str(name or "").strip()
    if not name or len(name) > 100:
        raise ValueError("service principal name must contain 1 to 100 characters")
    principal_id = str(uuid.uuid4())
    token = secrets.token_urlsafe(48)
    username = "svc_" + principal_id.replace("-", "")
    password_hash = generate_password_hash(secrets.token_urlsafe(64))
    with connect(dsn) as db:
        org = db.execute(
            "SELECT id FROM organizations WHERE id=%s AND active=TRUE",
            (str(organization_id),),
        ).fetchone()
        if not org:
            raise LookupError("active organization not found")
        user = db.execute(
            """INSERT INTO users(username,password_hash,role)
               VALUES(%s,%s,'analyst') RETURNING id""",
            (username, password_hash),
        ).fetchone()
        db.execute(
            """INSERT INTO organization_memberships(organization_id,user_id,role)
               VALUES(%s,%s,'analyst')""",
            (str(organization_id), user["id"]),
        )
        db.execute(
            """INSERT INTO service_principals(id,name,organization_id,user_id,token_hash)
               VALUES(%s,%s,%s,%s,%s)""",
            (principal_id, name, str(organization_id), user["id"],
             hashlib.sha256(token.encode("utf-8")).hexdigest()),
        )
    return {"id": principal_id, "name": name, "organization_id": str(organization_id),
            "user_id": int(user["id"]), "token": token}


def revoke_service_principal(principal_id: str, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """UPDATE service_principals SET active=FALSE
               WHERE id=%s AND active=TRUE RETURNING user_id""",
            (str(principal_id),),
        ).fetchone()
        if not row:
            raise LookupError("active service principal not found")
        db.execute(
            "UPDATE users SET session_epoch=session_epoch+1,active=FALSE WHERE id=%s",
            (row["user_id"],),
        )
        return str(principal_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("--name", required=True)
    create.add_argument("--organization-id", required=True)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("--id", required=True)
    args = parser.parse_args()
    dsn = get_secret("AST_DATABASE_MIGRATOR_URL", required=False) or ""
    if not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_DATABASE_MIGRATOR_URL must be set to a privileged PostgreSQL DSN")
    if args.command == "create":
        result = create_service_principal(args.name, args.organization_id, dsn)
        print("Service principal created. Store this token in the deployment secret manager; it is shown only once.")
        print(result)
    else:
        revoke_service_principal(args.id, dsn)
        print("Service principal revoked.")


if __name__ == "__main__":
    main()
