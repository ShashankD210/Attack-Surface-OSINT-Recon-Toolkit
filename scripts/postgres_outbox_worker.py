"""Tenant-authenticated PostgreSQL outbox worker orchestration."""
from __future__ import annotations
from collections.abc import Callable, Mapping
from typing import Any
from .postgres_outbox import claim, mark_delivered, reschedule

class AmbiguousProviderResult(RuntimeError):
    """Provider may have accepted a write; blind retry could duplicate it."""

def _delivery_result(value: Any) -> tuple[str, str | None]:
    if not isinstance(value, Mapping):
        raise ValueError("provider handler must return a mapping")
    external_id, external_url = value.get("external_id"), value.get("external_url")
    if not isinstance(external_id, (str, int)) or not str(external_id).strip():
        raise ValueError("provider handler did not return an external_id")
    if external_url is not None and not isinstance(external_url, str):
        raise ValueError("provider external_url must be a string or null")
    return str(external_id).strip(), external_url

def run_once(user_id: int, organization_id: str, *, session_epoch: int,
             handlers: Mapping[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]],
             reconcilers: Mapping[str, Callable[[Mapping[str, Any]], Mapping[str, Any] | None]] | None = None,
             limit: int = 10, lease_seconds: int = 60,
             retry_delay_seconds: int = 60, max_attempts: int = 8,
             dsn: str | None = None) -> dict[str, int]:
    """Process one tenant batch. Ambiguous writes are reconciled or dead-lettered."""
    if not isinstance(handlers, Mapping):
        raise ValueError("handlers must map provider names to callables")
    reconcilers = reconcilers or {}
    rows = claim(user_id, organization_id, session_epoch=session_epoch,
                 limit=limit, lease_seconds=lease_seconds, dsn=dsn)
    counts = {"claimed": len(rows), "delivered": 0, "rescheduled": 0,
              "dead_lettered": 0, "lease_lost": 0}
    for row in rows:
        provider, handler = row.get("provider"), handlers.get(row.get("provider"))
        if not callable(handler):
            outcome = reschedule(user_id, organization_id, row["id"], row["lease_token"],
                "no provider handler configured", session_epoch=session_epoch,
                delay_seconds=retry_delay_seconds, max_attempts=row["attempts"], dsn=dsn)
            counts["dead_lettered" if outcome["status"] == "dead" else "rescheduled"] += 1
            continue
        try:
            try:
                result = handler(row)
            except AmbiguousProviderResult:
                reconcile = reconcilers.get(provider)
                try:
                    result = reconcile(row) if callable(reconcile) else None
                except Exception:
                    # A failed reconciliation is still an ambiguous POST outcome.
                    # Never fall through to the generic retry path, which could
                    # issue a duplicate ticket on the next worker attempt.
                    result = None
                if result is None:
                    outcome = reschedule(user_id, organization_id, row["id"], row["lease_token"],
                        "ambiguous provider result; reconciliation unavailable or inconclusive",
                        session_epoch=session_epoch, delay_seconds=retry_delay_seconds,
                        max_attempts=row["attempts"], dsn=dsn)
                    counts["dead_lettered" if outcome["status"] == "dead" else "rescheduled"] += 1
                    continue
            external_id, external_url = _delivery_result(result)
            mark_delivered(user_id, organization_id, row["id"], row["lease_token"],
                external_id, external_url, session_epoch=session_epoch, dsn=dsn)
            counts["delivered"] += 1
        except LookupError:
            counts["lease_lost"] += 1
        except Exception as exc:
            try:
                outcome = reschedule(user_id, organization_id, row["id"], row["lease_token"], exc,
                    session_epoch=session_epoch, delay_seconds=retry_delay_seconds,
                    max_attempts=max_attempts, dsn=dsn)
            except LookupError:
                counts["lease_lost"] += 1
            else:
                counts["dead_lettered" if outcome["status"] == "dead" else "rescheduled"] += 1
    return counts
