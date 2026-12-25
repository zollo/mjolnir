"""The tamper-evident audit log: one hash chain per tenant.

Each event's hash covers its content and the previous event's hash, so changing, removing
or reordering events breaks the chain. Someone with full control of the database could still
rebuild the whole chain; keep the head from `verify` somewhere else to catch that.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mjolnir.models import AuditEvent

GENESIS = "0" * 64


def _hash(event: AuditEvent) -> str:
    content = {
        "tenant_id": str(event.tenant_id),
        "seq": event.seq,
        "at": event.at.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor": event.actor,
        "action": event.action,
        "target": event.target,
        "details": event.details,
        "previous_hash": event.previous_hash,
    }
    data = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode()).hexdigest()


async def record(
    db: AsyncSession, tenant_id: uuid.UUID, actor: str, action: str, target: Any, **details: Any
) -> None:
    """Append an event in the caller's transaction. Call it last: it holds the tenant's
    chain lock until the commit."""
    await db.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(f"audit:{tenant_id}", 0)))
    )
    last = await db.scalar(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    )
    event = AuditEvent(
        tenant_id=tenant_id,
        seq=last.seq + 1 if last else 1,
        at=datetime.now(UTC),
        actor=actor,
        action=action,
        target=str(target),
        details=details,
        previous_hash=last.hash if last else GENESIS,
    )
    event.hash = _hash(event)
    db.add(event)
    await db.flush()


async def verify(db: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Walk the chain. `broken_at` is the first event that doesn't fit, or null."""
    previous, seq = GENESIS, 0
    events = await db.stream_scalars(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.seq)
        .execution_options(yield_per=500)
    )
    async for event in events:
        seq += 1
        if event.seq != seq or event.previous_hash != previous or event.hash != _hash(event):
            return {"intact": False, "events": seq - 1, "head": previous, "broken_at": seq}
        previous = event.hash
    return {"intact": True, "events": seq, "head": previous, "broken_at": None}
