"""Database sessions, and the tenant scope that PostgreSQL enforces.

`enter_tenant` puts a session inside one tenant. From then on every transaction runs as the
`mjolnir_app` role with `mjolnir.tenant_id` set, and the row-level security policies (see
the first migration) hide every other tenant's rows, even from a query that forgets to
filter. Outside a tenant the session keeps the login role, which only authentication and
operator actions use.
"""
from __future__ import annotations

import uuid

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Session
from zollo_platform.db import Database

from mjolnir.config import settings

APP_ROLE = "mjolnir_app"

database = Database(settings.database_url, null_pool=settings.db_null_pool)
engine = database.engine
get_db = database.get_db


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


async def enter_tenant(db: AsyncSession, tenant_id: uuid.UUID) -> None:
    """Scope the session to a tenant, for good. Commits what came before."""
    current = db.info.get("tenant_id")
    if current is not None and current != tenant_id:
        raise RuntimeError("This session already belongs to another tenant")
    await db.commit()
    db.info["tenant_id"] = tenant_id


@event.listens_for(Session, "after_begin")
def _apply_scope(session: Session, _transaction, connection) -> None:
    tenant_id = session.info.get("tenant_id")
    if tenant_id is not None:
        # Local to the transaction, so a pooled connection never carries it over.
        connection.execute(
            text(
                "SELECT set_config('mjolnir.tenant_id', :tenant, true),"
                " set_config('role', :role, true)"
            ),
            {"tenant": str(tenant_id), "role": APP_ROLE},
        )
