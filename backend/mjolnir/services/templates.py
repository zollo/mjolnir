"""Certificate templates of a tenant."""
from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mjolnir.config import settings
from mjolnir.errors import Conflict, Invalid, NotFound
from mjolnir.models import Template
from mjolnir.pki.algorithms import ALGORITHMS
from mjolnir.pki.templates import TemplateSpec
from mjolnir.services import audit
from mjolnir.services.access import Caller


def check_algorithms(names: list[str]) -> None:
    if settings.fips_algorithms_only:
        blocked = [n for n in names if not ALGORITHMS[n].fips]
        if blocked:
            raise Invalid(f"Not allowed with FIPS algorithms only: {', '.join(blocked)}")


async def get(db: AsyncSession, template_id: uuid.UUID) -> Template:
    template = await db.scalar(select(Template).where(Template.id == template_id))
    if template is None:
        raise NotFound("No such template")
    return template


async def list_all(db: AsyncSession) -> list[Template]:
    return list(await db.scalars(select(Template).order_by(Template.name)))


async def create(db: AsyncSession, caller: Caller, name: str, spec: TemplateSpec) -> Template:
    check_algorithms(spec.key_algorithms)
    template = Template(
        tenant_id=caller.tenant_id, name=name, version=1, spec=spec.model_dump(mode="json")
    )
    db.add(template)
    try:
        await db.flush()
    except IntegrityError:
        raise Conflict(f"A template called {name} already exists") from None
    await audit.record(
        db, caller.tenant_id, caller.actor, "template.created", template.id,
        name=name, version=1, spec=template.spec,
    )
    await db.commit()
    return template


async def update(
    db: AsyncSession, caller: Caller, template_id: uuid.UUID, spec: TemplateSpec
) -> Template:
    """Replace the rules. Certificates keep the version they were issued under, and the
    audit log keeps every version's rules."""
    check_algorithms(spec.key_algorithms)
    template = await db.scalar(
        select(Template).where(Template.id == template_id).with_for_update()
    )
    if template is None:
        raise NotFound("No such template")
    template.spec = spec.model_dump(mode="json")
    template.version += 1
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "template.updated", template.id,
        name=template.name, version=template.version, spec=template.spec,
    )
    await db.commit()
    return template
