"""Opt-in Jira Cloud and ServiceNow ticket creation for remediation work items."""
import argparse
import json
import os
import time
from pathlib import Path

import requests

try:
    from .platform_core import load_config
    from .platform_services import audit, connect, init_db, list_work_items, now
except ImportError:
    from platform_core import load_config
    from platform_services import audit, connect, init_db, list_work_items, now

ROOT = Path(__file__).resolve().parents[1]


def _ensure_links(path=None):
    init_db(path)
    with connect(path) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS integration_links(
          provider TEXT NOT NULL, work_item_id INTEGER NOT NULL, external_id TEXT NOT NULL,
          external_url TEXT, created_at TEXT NOT NULL,
          PRIMARY KEY(provider,work_item_id)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS integration_attempts(
          provider TEXT NOT NULL, work_item_id INTEGER NOT NULL, status TEXT NOT NULL,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          PRIMARY KEY(provider,work_item_id)
        )""")


def _existing(provider, item_id, path=None):
    _ensure_links(path)
    with connect(path) as db:
        row = db.execute("SELECT external_id,external_url FROM integration_links WHERE provider=? AND work_item_id=?",
                         (provider, int(item_id))).fetchone()
        return dict(row) if row else None


def _save(provider, item_id, external_id, external_url, path=None):
    with connect(path) as db:
        db.execute("INSERT INTO integration_links(provider,work_item_id,external_id,external_url,created_at) VALUES(?,?,?,?,?)",
                   (provider, int(item_id), str(external_id), external_url, now()))
        db.execute("UPDATE integration_attempts SET status='created',updated_at=? WHERE provider=? AND work_item_id=?",
                   (now(), provider, int(item_id)))
    audit("integration:" + provider, "ticket_created", "work_item", item_id,
          {"provider": provider, "external_id": str(external_id), "external_url": external_url}, path)


def _reserve(provider, item_id, path=None):
    """Atomically claim one create attempt; ambiguous attempts are never auto-replayed."""
    _ensure_links(path)
    stamp = now()
    with connect(path) as db:
        cur = db.execute("""INSERT OR IGNORE INTO integration_attempts
            (provider,work_item_id,status,created_at,updated_at) VALUES(?,?,'pending',?,?)""",
            (provider, int(item_id), stamp, stamp))
        row = db.execute("SELECT status FROM integration_attempts WHERE provider=? AND work_item_id=?",
                         (provider, int(item_id))).fetchone()
        return "reserved" if cur.rowcount else row["status"]


def _mark_attempt(provider, item_id, status, path=None):
    with connect(path) as db:
        db.execute("UPDATE integration_attempts SET status=?,updated_at=? WHERE provider=? AND work_item_id=?",
                   (status, now(), provider, int(item_id)))


class AmbiguousTicketCreation(RuntimeError):
    """Provider may have accepted the POST; automatic replay could create a duplicate."""


def _post_with_retry(session, url, **kwargs):
    """Retry only explicit HTTP 429 responses; never replay an ambiguous POST."""
    for attempt in range(3):
        try:
            response = session.post(url, **kwargs)
        except requests.RequestException as exc:
            raise AmbiguousTicketCreation("provider response was not received; reconcile before retrying") from exc
        code = getattr(response, "status_code", 200)
        if not isinstance(code, int):
            code = 200
        if code == 429 and attempt < 2:
            retry_after = getattr(response, "headers", {}).get("Retry-After", "")
            try:
                delay = min(10.0, max(0.5, float(retry_after)))
            except (TypeError, ValueError):
                delay = 0.5 * (2 ** attempt)
            time.sleep(delay)
            continue
        if code >= 500:
            raise AmbiguousTicketCreation("provider returned a server error; reconcile before retrying")
        response.raise_for_status()
        return response
    raise RuntimeError("ticket provider rate limit persisted after bounded retries")


def create_jira_ticket(item, settings, apply=False, path=None, session=requests):
    if not apply:
        return {"status": "preview", "provider": "jira", "work_item_id": item["id"],
                "summary": f'ASM review: {item["asset_type"]} {item["asset_value"]}'}
    existing = _existing("jira", item["id"], path)
    if existing:
        return {"status": "exists", "provider": "jira", **existing}
    base = settings["base_url"].rstrip("/")
    email = os.environ[settings["email_env"]]
    token = os.environ[settings["api_token_env"]]
    project = settings["project_key"]
    reservation = _reserve("jira", item["id"], path)
    if reservation != "reserved":
        return {"status": "reconciliation_required", "provider": "jira",
                "work_item_id": item["id"], "attempt_state": reservation}
    payload = {"fields": {
        "project": {"key": project}, "issuetype": {"name": settings.get("issue_type", "Task")},
        "summary": f'ASM review: {item["asset_type"]} {item["asset_value"]}'[:250],
        "description": {"type": "doc", "version": 1, "content": [{"type": "paragraph",
            "content": [{"type": "text", "text": f'Target: {item["target"]}; risk score: {item["risk_score"]}; confidence: {item["confidence"]}; assessment: {item["assessment"]}'}]}]},
        "labels": [f"asm-work-item-{item['id']}"]
    }}
    try:
        response = _post_with_retry(session, base + "/rest/api/3/issue", json=payload, auth=(email, token),
                                    headers={"Accept": "application/json"}, timeout=15)
        data = response.json()
        external_id = data["key"]
        external_url = f"{base}/browse/{external_id}"
        _save("jira", item["id"], external_id, external_url, path)
        return {"status": "created", "provider": "jira", "external_id": external_id, "external_url": external_url}
    except AmbiguousTicketCreation:
        _mark_attempt("jira", item["id"], "unknown", path)
        return {"status": "reconciliation_required", "provider": "jira", "work_item_id": item["id"]}
    except requests.HTTPError:
        _mark_attempt("jira", item["id"], "failed", path)
        raise
    except Exception:
        _mark_attempt("jira", item["id"], "unknown", path)
        raise


def create_servicenow_ticket(item, settings, apply=False, path=None, session=requests):
    if not apply:
        return {"status": "preview", "provider": "servicenow", "work_item_id": item["id"],
                "short_description": f'ASM review: {item["asset_type"]} {item["asset_value"]}'[:160]}
    existing = _existing("servicenow", item["id"], path)
    if existing:
        return {"status": "exists", "provider": "servicenow", **existing}
    base = settings["base_url"].rstrip("/")
    username = os.environ[settings["username_env"]]
    password = os.environ[settings["password_env"]]
    reservation = _reserve("servicenow", item["id"], path)
    if reservation != "reserved":
        return {"status": "reconciliation_required", "provider": "servicenow",
                "work_item_id": item["id"], "attempt_state": reservation}
    payload = {"short_description": f'ASM review: {item["asset_type"]} {item["asset_value"]}'[:160],
               "description": f'Target: {item["target"]}\nRisk score: {item["risk_score"]}\nConfidence: {item["confidence"]}\nAssessment: {item["assessment"]}\nWork item ID: {item["id"]}',
               "correlation_id": f"attack-surface-toolkit:{item['id']}"}
    try:
        response = _post_with_retry(session, base + "/api/now/table/incident", json=payload,
                                    auth=(username, password), headers={"Accept": "application/json"},
                                    params={"sysparm_fields": "sys_id,number"}, timeout=15)
        result = response.json()["result"]
        external_id = result["number"]
        external_url = f"{base}/nav_to.do?uri=incident.do?sys_id={result['sys_id']}"
        _save("servicenow", item["id"], external_id, external_url, path)
        return {"status": "created", "provider": "servicenow", "external_id": external_id, "external_url": external_url}
    except AmbiguousTicketCreation:
        _mark_attempt("servicenow", item["id"], "unknown", path)
        return {"status": "reconciliation_required", "provider": "servicenow", "work_item_id": item["id"]}
    except requests.HTTPError:
        _mark_attempt("servicenow", item["id"], "failed", path)
        raise
    except Exception:
        _mark_attempt("servicenow", item["id"], "unknown", path)
        raise


def run(provider, config, apply=False, path=None, item_id=None, session=requests):
    integrations = config.get("integrations", {})
    settings = integrations.get(provider, {})
    if not settings.get("enabled", False):
        raise RuntimeError(f"{provider} integration is disabled in configuration")
    if provider not in ("jira", "servicenow"):
        raise ValueError("provider must be jira or servicenow")
    items = list_work_items(path, limit=1000)
    if item_id is not None:
        items = [item for item in items if int(item["id"]) == int(item_id)]
    create = create_jira_ticket if provider == "jira" else create_servicenow_ticket
    results = []
    for item in items:
        if item["status"] in ("resolved", "dismissed"):
            continue
        results.append(create(item, settings, apply=apply, path=path, session=session))
    return results


def main():
    parser = argparse.ArgumentParser(description="Preview or explicitly create remediation tickets.")
    parser.add_argument("provider", choices=("jira", "servicenow"))
    parser.add_argument("--config")
    parser.add_argument("--item-id", type=int)
    parser.add_argument("--apply", action="store_true", help="create tickets; default is preview only")
    args = parser.parse_args()
    if os.environ.get("AST_WEB_BACKEND", "sqlite").strip().lower() == "postgres":
        parser.error("this standalone ticket CLI is SQLite-only; use the PostgreSQL outbox daemon for tenant-scoped ticket delivery")
    config = load_config(args.config)
    db = os.environ.get("AST_PLATFORM_DB", config.get("platform", {}).get("database", "reports/platform.sqlite3"))
    results = run(args.provider, config, apply=args.apply, path=db, item_id=args.item_id)
    print(json.dumps({"mode": "apply" if args.apply else "preview", "results": results}, indent=2))


if __name__ == "__main__":
    main()
