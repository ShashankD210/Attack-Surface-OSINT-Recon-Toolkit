"""Opt-in Jira Cloud and ServiceNow ticket creation for remediation work items."""
import argparse
import json
import os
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
    audit("integration:" + provider, "ticket_created", "work_item", item_id,
          {"provider": provider, "external_id": str(external_id), "external_url": external_url}, path)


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
    payload = {"fields": {
        "project": {"key": project}, "issuetype": {"name": settings.get("issue_type", "Task")},
        "summary": f'ASM review: {item["asset_type"]} {item["asset_value"]}'[:250],
        "description": {"type": "doc", "version": 1, "content": [{"type": "paragraph",
            "content": [{"type": "text", "text": f'Target: {item["target"]}; risk score: {item["risk_score"]}; confidence: {item["confidence"]}; assessment: {item["assessment"]}'}]}]},
        "labels": [f"asm-work-item-{item['id']}"]
    }}
    response = session.post(base + "/rest/api/3/issue", json=payload, auth=(email, token),
                            headers={"Accept": "application/json"}, timeout=15)
    response.raise_for_status()
    data = response.json()
    external_id = data["key"]
    external_url = f"{base}/browse/{external_id}"
    _save("jira", item["id"], external_id, external_url, path)
    return {"status": "created", "provider": "jira", "external_id": external_id, "external_url": external_url}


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
    payload = {"short_description": f'ASM review: {item["asset_type"]} {item["asset_value"]}'[:160],
               "description": f'Target: {item["target"]}\nRisk score: {item["risk_score"]}\nConfidence: {item["confidence"]}\nAssessment: {item["assessment"]}\nWork item ID: {item["id"]}',
               "correlation_id": f"attack-surface-toolkit:{item['id']}"}
    response = session.post(base + "/api/now/table/incident", json=payload,
                            auth=(username, password), headers={"Accept": "application/json"},
                            params={"sysparm_fields": "sys_id,number"}, timeout=15)
    response.raise_for_status()
    result = response.json()["result"]
    external_id = result["number"]
    external_url = f"{base}/nav_to.do?uri=incident.do?sys_id={result['sys_id']}"
    _save("servicenow", item["id"], external_id, external_url, path)
    return {"status": "created", "provider": "servicenow", "external_id": external_id, "external_url": external_url}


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
    config = load_config(args.config)
    db = os.environ.get("AST_PLATFORM_DB", config.get("platform", {}).get("database", "reports/platform.sqlite3"))
    results = run(args.provider, config, apply=args.apply, path=db, item_id=args.item_id)
    print(json.dumps({"mode": "apply" if args.apply else "preview", "results": results}, indent=2))


if __name__ == "__main__":
    main()
