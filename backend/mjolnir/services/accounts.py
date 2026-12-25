"""Local accounts: people who sign in to Mjolnir with an email address and a password.

Nobody ever sets a password for someone else. An administrator creates the account and hands
over a one-time link, with which the person chooses their own; a forgotten password works the
same way.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mjolnir.config import settings
from mjolnir.db import enter_tenant
from mjolnir.errors import Conflict, Forbidden, Invalid, NotFound
from mjolnir.models import BrowserSession, Role, Tenant, User
from mjolnir.services import access, audit
from mjolnir.services.access import Caller

# Marks local accounts; a single sign-on provider's issuer is always an https address.
LOCAL = "local"
LINK_LIFETIME = timedelta(hours=72)
MIN_LENGTH, MAX_LENGTH = 12, 256
# After this many wrong passwords in a row an account pauses, longer each time up to a limit,
# so guessing is hopeless but nobody can lock someone else out for long.
FREE_TRIES = 5
MAX_PAUSE = timedelta(minutes=15)

# PBKDF2 rather than bcrypt: it is approved for FIPS 140-3.
ITERATIONS = 600_000
# Few threads of their own: a flood of sign-ins can't take the whole machine.
_pool = ThreadPoolExecutor(4, thread_name_prefix="password")
# Sign-ins wait here before they take a database connection, for the same reason.
_gate = asyncio.Semaphore(4)


class WrongPassword(Exception):
    """The organization, email or password is wrong, or the account can't be used now. The
    person isn't told which, as that would tell others who has an account."""


# ── Passwords ───────────────────────────────────────────────────────────


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)


def _hash(password: str) -> str:
    salt = os.urandom(16)
    digest = _derive(password, salt, ITERATIONS)
    parts = (base64.b64encode(b).decode() for b in (salt, digest))
    return "$".join(("pbkdf2-sha256", str(ITERATIONS), *parts))


def _matches(password: str, stored: str) -> bool:
    _, iterations, salt, digest = stored.split("$")
    derived = _derive(password, base64.b64decode(salt), int(iterations))
    return hmac.compare_digest(derived, base64.b64decode(digest))


# Checked when there is no such account, so the answer takes just as long.
_NOBODY = "$".join(("pbkdf2-sha256", str(ITERATIONS), "AAAA", "AAAA"))


async def _in_pool(function, *args):
    return await asyncio.get_running_loop().run_in_executor(_pool, function, *args)


def check_strength(password: str, email: str) -> None:
    if len(password) < MIN_LENGTH:
        raise Invalid(f"Use at least {MIN_LENGTH} characters. A few random words work well")
    if len(password) > MAX_LENGTH:
        raise Invalid(f"Use at most {MAX_LENGTH} characters")
    if len(set(password)) < 5:
        raise Invalid("That password repeats itself too much")
    local_part = email.partition("@")[0]
    if password.lower() == email or (
        len(local_part) >= 4 and local_part in password.lower()
    ):
        raise Invalid("Don't use your email address in your password")


# ── Accounts (administrators) ───────────────────────────────────────────


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _new_link(user: User) -> str:
    token = secrets.token_urlsafe(32)
    user.setup_hash, user.setup_expires_at = _token_hash(token), datetime.now(UTC) + LINK_LIFETIME
    # After the "#" browsers keep it to themselves, so it reaches no log or other site.
    return f"{settings.browser_url}/set-password#{token}"


async def create(
    db: AsyncSession, caller: Caller, tenant_id: uuid.UUID, email: str, name: str, roles: set[Role]
) -> tuple[User, str]:
    """A new account and the link to choose its password with."""
    email = email.strip().lower()
    before, _, after = email.partition("@")
    odd = set(email) & set(' :<>"') or email.count("@") != 1 or not email.isprintable()
    if not before or not after or odd:
        raise Invalid("That is not an email address")
    await enter_tenant(db, tenant_id)
    user = User(
        tenant_id=tenant_id,
        issuer=LOCAL,
        subject=email,
        email=email,
        name=name,
        roles=sorted(r.value for r in roles),
        failed_logins=0,
    )
    link = _new_link(user)
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        raise Conflict(f"{email} already has an account") from None
    await audit.record(
        db, tenant_id, caller.actor, "user.created", user.id, email=email, roles=user.roles
    )
    await db.commit()
    return user, link


async def _locked(db: AsyncSession, user_id: uuid.UUID) -> User:
    user = await db.scalar(select(User).where(User.id == user_id).with_for_update())
    if user is None:
        raise NotFound("No such person")
    return user


async def new_link(db: AsyncSession, caller: Caller, user_id: uuid.UUID) -> tuple[User, str]:
    """For a forgotten password. The old one keeps working until the link is used."""
    user = await _locked(db, user_id)
    if user.issuer != LOCAL:
        raise Invalid("This person signs in with single sign-on and has no password here")
    link = _new_link(user)
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "user.password_link", user.id, email=user.email
    )
    await db.commit()
    return user, link


async def update(
    db: AsyncSession,
    caller: Caller,
    user_id: uuid.UUID,
    *,
    disabled: bool | None,
    roles: set[Role] | None,
) -> User:
    user = await _locked(db, user_id)
    if user.id == caller.key_id:
        raise Invalid("Ask another administrator to change your own access")
    if roles is not None and sorted(r.value for r in roles) != user.roles:
        if user.issuer != LOCAL:
            raise Invalid("This person's roles come from the single sign-on provider")
        user.roles = sorted(r.value for r in roles)
        await db.flush()
        await audit.record(
            db, caller.tenant_id, caller.actor, "user.roles_changed", user.id,
            email=user.email, roles=user.roles,
        )
    if disabled is not None and disabled != (user.disabled_at is not None):
        user.disabled_at = datetime.now(UTC) if disabled else None
        if disabled:
            user.setup_hash = user.setup_expires_at = None
            await _end_sessions(db, user)
        await db.flush()
        await audit.record(
            db, caller.tenant_id, caller.actor,
            "user.disabled" if disabled else "user.enabled", user.id, email=user.email,
        )
    await db.commit()
    return user


async def _end_sessions(db: AsyncSession, user: User) -> None:
    await db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))


# ── Signing in ──────────────────────────────────────────────────────────


def _caller(user: User) -> Caller:
    return Caller(user.id, user.email, frozenset(user.roles), user.tenant_id, kind="user")


def _paused(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.now(UTC)


def _count_failure(user: User) -> None:
    user.failed_logins += 1
    extra = user.failed_logins - FREE_TRIES
    if extra >= 0:
        pause = min(timedelta(minutes=1) * 2 ** min(extra, 10), MAX_PAUSE)
        user.locked_until = datetime.now(UTC) + pause


async def sign_in(db: AsyncSession, slug: str, email: str, password: str) -> str:
    """Returns a session token, or raises `WrongPassword`."""
    async with _gate:
        return await _sign_in(db, slug, email, password)


async def _sign_in(db: AsyncSession, slug: str, email: str, password: str) -> str:
    password = password[: MAX_LENGTH + 1]
    tenant = await db.scalar(select(Tenant).where(Tenant.slug == slug.strip().lower()))
    user = None
    if tenant is not None:
        await enter_tenant(db, tenant.id)
        # Locked while the password is checked, so parallel guesses count one by one.
        user = await db.scalar(
            select(User)
            .where(User.issuer == LOCAL, User.subject == email.strip().lower())
            .with_for_update()
        )
    if user is None or user.password_hash is None or user.disabled_at or _paused(user):
        await db.rollback()  # let go of the row before the slow part
        await _in_pool(_matches, password, _NOBODY)
        raise WrongPassword
    if not await _in_pool(_matches, password, user.password_hash):
        _count_failure(user)
        await db.flush()
        await audit.record(
            db, user.tenant_id, _caller(user).actor, "login.failed", user.id,
            failures=user.failed_logins, paused=_paused(user),
        )
        await db.commit()
        raise WrongPassword
    return await _start(db, user, "login.password")


async def _start(db: AsyncSession, user: User, action: str) -> str:
    user.failed_logins, user.locked_until = 0, None
    user.last_login_at = datetime.now(UTC)
    await db.flush()
    token = await access.start_session(db, user.tenant_id, user_id=user.id)
    await audit.record(db, user.tenant_id, _caller(user).actor, action, user.id)
    await db.commit()
    return token


async def use_link(db: AsyncSession, token: str, password: str) -> str:
    """Choose a password with a one-time link, which also signs the person in."""
    gone = Invalid("This link has been used or has expired. Ask an administrator for a new one")
    # Found by its hash alone, before the tenant is known.
    condition = (
        User.setup_hash == _token_hash(token),
        User.setup_expires_at > datetime.now(UTC),
        User.disabled_at.is_(None),
    )
    user = await db.scalar(select(User).where(*condition))
    if user is None:
        raise gone
    check_strength(password, user.email)
    hashed = await _in_pool(_hash, password)
    await enter_tenant(db, user.tenant_id)
    user = await db.scalar(
        select(User).where(*condition).with_for_update().execution_options(populate_existing=True)
    )
    if user is None:  # used by someone else in the meantime
        raise gone
    user.password_hash, user.setup_hash, user.setup_expires_at = hashed, None, None
    await _end_sessions(db, user)
    return await _start(db, user, "user.password_set")


async def change_password(db: AsyncSession, caller: Caller, current: str, new: str) -> str:
    """Returns a new session token; every other session of the person ends."""
    user = await _locked(db, caller.key_id) if caller.kind == "user" else None
    if user is None or user.issuer != LOCAL or user.password_hash is None:
        raise Forbidden("You don't sign in with a password")
    if _paused(user):
        raise Invalid("Too many wrong passwords. Try again in a few minutes")
    if not await _in_pool(_matches, current[: MAX_LENGTH + 1], user.password_hash):
        _count_failure(user)
        await db.commit()
        raise Invalid("Your current password is wrong")
    check_strength(new, user.email)
    user.password_hash = await _in_pool(_hash, new)
    user.setup_hash = user.setup_expires_at = None
    await _end_sessions(db, user)
    return await _start(db, user, "user.password_changed")
