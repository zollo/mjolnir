"""Tenants, API keys and who is calling."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from zollo_platform.security import ApiKeys

from mjolnir.db import enter_tenant
from mjolnir.errors import Conflict, Forbidden, NotFound
from mjolnir.models import ApiKey, Role, Tenant
from mjolnir.services import audit

api_keys = ApiKeys("mjolnir_")


@dataclass(frozen=True)
class Caller:
    key_id: uuid.UUID
    name: str
    roles: frozenset[str]
    tenant_id: uuid.UUID | None  # None: the operator
    kind: str = "key"  # or "acme", for an ACME account

    @property
    def actor(self) -> str:
        kind = self.kind if self.tenant_id else "operator"
        return f"{kind}:{self.name}:{self.key_id}"

    def require(self, role: Role) -> None:
        if role.value not in self.roles:
            raise Forbidden(f"This needs the {role.value} role")


async def authenticate(db: AsyncSession, token: str) -> Caller | None:
    """Who the token belongs to. A tenant's session is scoped to it from here on."""
    if not api_keys.is_key(token):
        return None
    key = await db.scalar(
        select(ApiKey).where(
            ApiKey.key_hash == api_keys.hash(token), ApiKey.revoked_at.is_(None)
        )
    )
    if key is None:
        return None
    caller = Caller(key.id, key.name, frozenset(key.roles), key.tenant_id)
    if key.tenant_id is not None:
        await enter_tenant(db, key.tenant_id)
    return caller


async def create_operator_key(db: AsyncSession, name: str) -> str:
    """Command line only: whoever can reach the database and settings is the operator."""
    token = api_keys.generate()
    db.add(ApiKey(tenant_id=None, name=name, key_hash=api_keys.hash(token), roles=[]))
    await db.commit()
    return token


async def create_tenant(db: AsyncSession, caller: Caller, slug: str, name: str) -> Tenant:
    tenant = Tenant(slug=slug, name=name)
    db.add(tenant)
    try:
        await db.flush()
    except IntegrityError:
        raise Conflict(f"A tenant called {slug} already exists") from None
    await audit.record(db, tenant.id, caller.actor, "tenant.created", tenant.id, slug=slug)
    await db.commit()
    return tenant


async def list_tenants(db: AsyncSession) -> list[Tenant]:
    return list(await db.scalars(select(Tenant).order_by(Tenant.slug)))


async def tenant_by_slug(db: AsyncSession, slug: str) -> Tenant:
    tenant = await db.scalar(select(Tenant).where(Tenant.slug == slug))
    if tenant is None:
        raise NotFound("No such tenant")
    return tenant


async def create_key(
    db: AsyncSession, caller: Caller, tenant_id: uuid.UUID, name: str, roles: set[Role]
) -> tuple[ApiKey, str]:
    """A tenant's API key; the token is only ever available here."""
    await enter_tenant(db, tenant_id)
    token = api_keys.generate()
    key = ApiKey(
        tenant_id=tenant_id,
        name=name,
        key_hash=api_keys.hash(token),
        roles=sorted(r.value for r in roles),
    )
    db.add(key)
    await db.flush()
    await audit.record(
        db, tenant_id, caller.actor, "key.created", key.id, name=name, roles=key.roles
    )
    await db.commit()
    return key, token


async def list_keys(db: AsyncSession) -> list[ApiKey]:
    return list(await db.scalars(select(ApiKey).order_by(ApiKey.created_at)))


async def revoke_key(db: AsyncSession, caller: Caller, key_id: uuid.UUID) -> None:
    key = await db.scalar(select(ApiKey).where(ApiKey.id == key_id).with_for_update())
    if key is None:
        raise NotFound("No such key")
    if key.revoked_at is None:
        key.revoked_at = datetime.now(UTC)
        await audit.record(
            db, caller.tenant_id, caller.actor, "key.revoked", key.id, name=key.name
        )
    await db.commit()
