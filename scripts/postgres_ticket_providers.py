"""Concrete Jira Cloud and ServiceNow handlers for PostgreSQL outbox events."""
from __future__ import annotations
import time
import re
import hashlib
from typing import Any, Mapping
from urllib.parse import quote
import requests
from .runtime_secrets import get_secret
from .postgres_outbox_worker import AmbiguousProviderResult


def _marker(row):
    key = str(row.get("dedupe_key") or "")
    if not key or len(key) > 200 or not re.fullmatch(r"[A-Za-z0-9_.:-]+", key):
        raise ValueError("outbox event has an invalid dedupe key")
    return "ast-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:48]


def _request(session, method, url, *, retry_rate_limit=False, **kwargs):
    for attempt in range(3):
        try:
            response = session.request(method, url, timeout=20, **kwargs)
        except requests.RequestException as exc:
            if method.upper() == "POST":
                raise AmbiguousProviderResult("provider POST response was lost") from exc
            raise
        code = getattr(response, "status_code", 200)
        if code == 429 and retry_rate_limit and attempt < 2:
            try:
                delay = min(10.0, max(0.5, float(response.headers.get("Retry-After", "1"))))
            except (TypeError, ValueError):
                delay = 1.0
            time.sleep(delay)
            continue
        if method.upper() == "POST" and code >= 500:
            raise AmbiguousProviderResult("provider returned an ambiguous server error")
        response.raise_for_status()
        return response
    raise RuntimeError("provider rate limit persisted after bounded retries")


def _payload(row):
    value = row.get("payload")
    if not isinstance(value, Mapping):
        raise ValueError("outbox payload must be an object")
    return value


def jira_handler(row: Mapping[str, Any], *, session=requests):
    item, marker = _payload(row), _marker(row)
    base = get_secret("AST_JIRA_BASE_URL").rstrip("/")
    auth = (get_secret("AST_JIRA_EMAIL"), get_secret("AST_JIRA_API_TOKEN"))
    project = get_secret("AST_JIRA_PROJECT_KEY")
    summary = f"ASM review: {item.get('asset_type', 'asset')} {item.get('asset_value', row.get('aggregate_id'))}"[:250]
    body = {"fields": {"project": {"key": project}, "issuetype": {"name": "Task"},
        "summary": summary, "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text":
                f"Target: {item.get('target', 'unknown')}; risk: {item.get('risk_score', 'unknown')}; "
                f"assessment: {item.get('assessment', 'not supplied')}; correlation: {marker}"}]}]},
        "labels": [marker]}}
    try:
        data = _request(session, "POST", base + "/rest/api/3/issue", retry_rate_limit=True,
            json=body, auth=auth, headers={"Accept": "application/json"}).json()
        key = data["key"]
    except AmbiguousProviderResult:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise AmbiguousProviderResult("Jira create response could not be verified") from exc
    return {"external_id": key, "external_url": f"{base}/browse/{key}"}


def jira_reconcile(row: Mapping[str, Any], *, session=requests):
    base = get_secret("AST_JIRA_BASE_URL").rstrip("/")
    response = _request(session, "GET", base + "/rest/api/3/search/jql",
        params={"jql": f'labels = "{_marker(row)}"', "fields": "key", "maxResults": 2},
        auth=(get_secret("AST_JIRA_EMAIL"), get_secret("AST_JIRA_API_TOKEN")),
        headers={"Accept": "application/json"})
    issues = response.json().get("issues", [])
    if len(issues) > 1:
        raise RuntimeError("Jira correlation marker matched multiple issues")
    if not issues:
        return None
    key = issues[0]["key"]
    return {"external_id": key, "external_url": f"{base}/browse/{key}"}


def servicenow_handler(row: Mapping[str, Any], *, session=requests):
    item, marker = _payload(row), _marker(row)
    base = get_secret("AST_SERVICENOW_BASE_URL").rstrip("/")
    auth = (get_secret("AST_SERVICENOW_USERNAME"), get_secret("AST_SERVICENOW_PASSWORD"))
    body = {"short_description": f"ASM review: {item.get('asset_type', 'asset')} {item.get('asset_value', row.get('aggregate_id'))}"[:160],
        "description": f"Target: {item.get('target', 'unknown')}\\nRisk: {item.get('risk_score', 'unknown')}\\nAssessment: {item.get('assessment', 'not supplied')}\\nCorrelation: {marker}",
        "correlation_id": marker}
    try:
        result = _request(session, "POST", base + "/api/now/table/incident",
            retry_rate_limit=True, json=body, auth=auth, headers={"Accept": "application/json"},
            params={"sysparm_fields": "sys_id,number"}).json()["result"]
        number, sys_id = result["number"], result["sys_id"]
    except AmbiguousProviderResult:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise AmbiguousProviderResult("ServiceNow create response could not be verified") from exc
    return {"external_id": str(number),
        "external_url": f"{base}/nav_to.do?uri=incident.do?sys_id={quote(str(sys_id))}"}


def servicenow_reconcile(row: Mapping[str, Any], *, session=requests):
    base = get_secret("AST_SERVICENOW_BASE_URL").rstrip("/")
    response = _request(session, "GET", base + "/api/now/table/incident",
        params={"sysparm_query": "correlation_id=" + _marker(row),
                "sysparm_fields": "sys_id,number", "sysparm_limit": "2"},
        auth=(get_secret("AST_SERVICENOW_USERNAME"), get_secret("AST_SERVICENOW_PASSWORD")),
        headers={"Accept": "application/json"})
    results = response.json().get("result", [])
    if len(results) > 1:
        raise RuntimeError("ServiceNow correlation marker matched multiple incidents")
    if not results:
        return None
    record = results[0]
    return {"external_id": str(record["number"]),
        "external_url": f"{base}/nav_to.do?uri=incident.do?sys_id={quote(str(record['sys_id']))}"}


HANDLERS = {"jira": jira_handler, "servicenow": servicenow_handler}
RECONCILERS = {"jira": jira_reconcile, "servicenow": servicenow_reconcile}
