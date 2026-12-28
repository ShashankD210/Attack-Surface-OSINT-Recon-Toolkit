"""Tenant isolation and integrity tests for PostgreSQL inventory snapshots."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_store import connect, migrate, add_member
from scripts.postgres_inventory import (
    save_inventory_snapshot, get_inventory_snapshot, list_inventory_snapshots,
)

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            self.user = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','analyst') RETURNING id",
                ("inventory-" + suffix,),
            ).fetchone()["id"]
            self.other_user = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','analyst') RETURNING id",
                ("inventory-other-" + suffix,),
            ).fetchone()["id"]
            self.org_a = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Inventory A') RETURNING id",
                ("inventory-a-" + suffix,),
            ).fetchone()["id"]
            self.org_b = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Inventory B') RETURNING id",
                ("inventory-b-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org_a, self.user, "analyst")
            add_member(db, self.org_b, self.other_user, "analyst")
            db.execute(
                """INSERT INTO authorized_targets(organization_id,target,normalized_target,approved_by)
                   VALUES(%s,'assets.example','assets.example',%s)""",
                (self.org_a, self.user),
            )
        self.inventory = {"target": "assets.example", "assets": [
            {"type": "hostname", "value": "www.assets.example", "risk_score": 25}
        ]}

    def test_snapshot_roundtrip_and_checksum(self):
        saved = save_inventory_snapshot(
            self.user, self.org_a, "ASSETS.EXAMPLE.", self.inventory, dsn=APP_DSN
        )
        loaded = get_inventory_snapshot(self.user, self.org_a, saved["id"], dsn=APP_DSN)
        self.assertEqual(loaded["inventory"], self.inventory)
        self.assertEqual(loaded["asset_count"], 1)
        self.assertEqual(loaded["content_sha256"], saved["content_sha256"])
        self.assertEqual(len(list_inventory_snapshots(
            self.user, self.org_a, target="assets.example", dsn=APP_DSN
        )), 1)

    def test_other_tenant_cannot_read_snapshot(self):
        saved = save_inventory_snapshot(
            self.user, self.org_a, "assets.example", self.inventory, dsn=APP_DSN
        )
        with self.assertRaises(PermissionError):
            get_inventory_snapshot(self.other_user, self.org_a, saved["id"], dsn=APP_DSN)
        with self.assertRaises(PermissionError):
            list_inventory_snapshots(self.other_user, self.org_a, dsn=APP_DSN)

    def test_snapshot_requires_authorized_target_and_valid_json(self):
        with self.assertRaises(PermissionError):
            save_inventory_snapshot(
                self.user, self.org_a, "not-approved.example", self.inventory, dsn=APP_DSN
            )
        with self.assertRaises(ValueError):
            save_inventory_snapshot(
                self.user, self.org_a, "assets.example", {"assets": float("nan")}, dsn=APP_DSN
            )


    def test_snapshot_write_rejects_stale_session_epoch(self):
        with self.assertRaises(PermissionError):
            save_inventory_snapshot(
                self.user, self.org_a, "assets.example", self.inventory,
                dsn=APP_DSN, session_epoch=999,
            )

if __name__ == "__main__":
    unittest.main()
