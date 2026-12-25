"""Single sign-on with OpenID Connect: authorization code flow with PKCE, one provider per
tenant. The provider says who someone is and which groups they are in; the tenant's role map
turns those into roles, again at every sign-in.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import secrets
import socket
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx2
import jwt
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from zollo_platform.secretbox import SecretBox

from mjolnir.config import settings
from mjolnir.db import enter_tenant
from mjolnir.errors import Invalid, NotFound
from mjolnir.models import BrowserSession, IdentityProvider, Role, Tenant, User
from mjolnir.services import access, audit
from mjolnir.services.access import Caller
from mjolnir.services.validation import is_blocked

log = logging.getLogger(__name__)

LOGIN_SECONDS = 600
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"]
MAX_ANSWER = 1_000_000
# Tests put a fake provider here.
transport: httpx2.AsyncBaseTransport | None = None

_box = SecretBox(settings.key_passphrase, context="mjolnir-sso-client-secret")
# Anyone can get a sealed login cookie, so deriving its key is slow on purpose: otherwise a
# cookie would let them guess a weak passphrase at full speed.
_login_key = hashlib.pbkdf2_hmac(
    "sha256", settings.key_passphrase.encode(), b"mjolnir-login", 600_000
)
_login_box = Fernet(base64.urlsafe_b64encode(_login_key))


class LoginFailed(Exception):
    """Signing in didn't work. `code` is shown to the person; the rest is only logged."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


def redirect_uri() -> str:
    return f"{settings.browser_url}/api/auth/callback"


# ── Talking to the provider ─────────────────────────────────────────────


def _check_url(url: Any) -> str:
    parts = urlsplit(url) if isinstance(url, str) else None
    local = settings.env != "production" and parts is not None and parts.scheme == "http"
    if parts is None or not parts.hostname or not (parts.scheme == "https" or local):
        raise LoginFailed("provider", "The provider's addresses must use https")
    return url


async def _fetch(method: str, url: str, **kwargs: Any) -> dict[str, Any]:
    """Call the provider. The address comes from a tenant's admin, so it may not lead to this
    machine or to link-local addresses, and what it answers is never passed on."""
    parts = urlsplit(_check_url(url))
    if settings.env == "production":
        try:
            found = await asyncio.get_running_loop().getaddrinfo(
                parts.hostname, parts.port or 443, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise LoginFailed("provider", f"Could not resolve {parts.hostname}") from exc
        if any(is_blocked(a[4][0]) for a in found):
            raise LoginFailed("provider", f"{parts.hostname} is not an allowed address")
    try:
        async with httpx2.AsyncClient(timeout=10, transport=transport) as http:
            response = await http.request(method, url, **kwargs)
        if response.status_code != 200 or len(response.content) > MAX_ANSWER:
            raise LoginFailed("provider", f"{url} answered with HTTP {response.status_code}")
        data = response.json()
    except (httpx2.HTTPError, ValueError) as exc:
        raise LoginFailed("provider", f"Could not reach {url}") from exc
    if not isinstance(data, dict):
        raise LoginFailed("provider", f"{url} did not answer with a JSON object")
    return data


async def discover(issuer: str) -> dict[str, Any]:
    data = await _fetch("GET", f"{issuer.rstrip('/')}/.well-known/openid-configuration")
    if data.get("issuer") != issuer:
        raise LoginFailed("provider", f"The provider calls itself {data.get('issuer')!r}")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        _check_url(data.get(key))
    return data


# ── Configuration (tenant admins) ───────────────────────────────────────


@dataclass(frozen=True)
class ProviderSettings:
    issuer: str
    client_id: str
    client_secret: str | None  # None keeps the current one
    role_claim: str
    role_map: dict[str, list[Role]]
    default_roles: list[Role]
    enabled: bool


async def get_provider(db: AsyncSession) -> IdentityProvider | None:
    return await db.scalar(select(IdentityProvider))


async def save_provider(
    db: AsyncSession, caller: Caller, new: ProviderSettings
) -> IdentityProvider:
    try:
        await discover(new.issuer)
    except LoginFailed as exc:
        raise Invalid(f"This provider can't be used: {exc}") from exc
    provider = await db.scalar(select(IdentityProvider).with_for_update())
    if provider is None:
        provider = IdentityProvider(tenant_id=caller.tenant_id, client_secret="")
        db.add(provider)
    if new.client_secret:
        provider.client_secret = _box.encrypt(new.client_secret)
    elif not provider.client_secret:
        raise Invalid("A client secret is needed")
    elif provider.issuer != new.issuer:
        # Otherwise the stored secret could be sent to an address of the admin's choosing.
        raise Invalid("Enter the client secret again when changing the provider")
    provider.issuer, provider.client_id = new.issuer, new.client_id
    provider.role_claim = new.role_claim
    provider.role_map = {k: sorted(r.value for r in v) for k, v in new.role_map.items()}
    provider.default_roles = sorted(r.value for r in new.default_roles)
    provider.enabled = new.enabled
    # Everyone signs in again under the new rules, except whoever is changing them.
    await db.execute(
        delete(BrowserSession).where(
            BrowserSession.user_id.is_not(None), BrowserSession.user_id != caller.key_id
        )
    )
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "sso.updated", provider.id,
        issuer=new.issuer, client_id=new.client_id, role_claim=new.role_claim,
        role_map=provider.role_map, default_roles=provider.default_roles, enabled=new.enabled,
        secret_changed=bool(new.client_secret),
    )
    await db.commit()
    return provider


# ── Signing in ──────────────────────────────────────────────────────────


def _safe_path(path: str) -> str:
    """Only a path on this site: an attacker must not choose where people land."""
    ok = path.startswith("/") and not path.startswith("//") and "\\" not in path
    return path if ok and path.isprintable() else "/"


async def start(db: AsyncSession, slug: str, next_path: str) -> tuple[str, str]:
    """The provider's sign-in address, and a sealed cookie to recognise the answer by."""
    tenant = await db.scalar(select(Tenant).where(Tenant.slug == slug))
    provider = None
    if tenant is not None:
        await enter_tenant(db, tenant.id)
        provider = await get_provider(db)
    if provider is None or not provider.enabled:
        raise LoginFailed("unavailable", f"No single sign-on for {slug!r}")
    issuer, client_id = provider.issuer, provider.client_id
    await db.commit()
    metadata = await discover(issuer)
    verifier = secrets.token_urlsafe(48)
    login = {
        "tenant": str(tenant.id),
        "issuer": issuer,
        "state": secrets.token_urlsafe(24),
        "nonce": secrets.token_urlsafe(24),
        "verifier": verifier,
        "next": _safe_path(next_path),
    }
    challenge = hashlib.sha256(verifier.encode()).digest()
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri(),
            "scope": "openid profile email",
            "state": login["state"],
            "nonce": login["nonce"],
            "code_challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode(),
            "code_challenge_method": "S256",
        }
    )
    endpoint = metadata["authorization_endpoint"]
    url = f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"
    return url, _login_box.encrypt(json.dumps(login).encode()).decode()


async def finish(
    db: AsyncSession, sealed: str | None, state: str | None, code: str | None
) -> tuple[str, str]:
    """Check the provider's answer; returns the session token and where to go next."""
    try:
        login = json.loads(_login_box.decrypt((sealed or "").encode(), ttl=LOGIN_SECONDS))
    except (InvalidToken, ValueError):
        raise LoginFailed("expired", "The sign-in took too long or started elsewhere") from None
    if not state or not secrets.compare_digest(state.encode(), login["state"].encode()):
        raise LoginFailed("expired", "The answer belongs to another sign-in")
    if not code:
        raise LoginFailed("denied", "The provider did not sign the person in")
    await enter_tenant(db, uuid.UUID(login["tenant"]))
    provider = await get_provider(db)
    if provider is None or not provider.enabled or provider.issuer != login["issuer"]:
        raise LoginFailed("unavailable", "Single sign-on changed during the sign-in")
    secret = _box.decrypt(provider.client_secret)
    if secret is None:
        raise LoginFailed("provider", "The client secret can't be read; enter it again")
    await db.commit()  # don't hold a connection while waiting on the provider

    metadata = await discover(provider.issuer)
    tokens = await _fetch(
        "POST",
        metadata["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri(),
            "client_id": provider.client_id,
            "client_secret": secret,
            "code_verifier": login["verifier"],
        },
    )
    keys = await _fetch("GET", metadata["jwks_uri"])
    claims = check_token(
        tokens.get("id_token"), keys, provider.issuer, provider.client_id, login["nonce"]
    )
    return await _sign_in(db, provider, claims), login["next"]


def check_token(token: Any, keys: dict, issuer: str, client_id: str, nonce: str) -> dict:
    """The claims of an ID token, if every check in OpenID Connect Core 3.1.3.7 passes."""
    try:
        header = jwt.get_unverified_header(token)
        candidates = [
            k for k in jwt.PyJWKSet.from_dict(keys).keys
            if k.public_key_use in (None, "sig") and header.get("kid") in (None, k.key_id)
        ]
        if len(candidates) != 1:
            raise LoginFailed("provider", "The token was signed with an unknown key")
        claims = jwt.decode(
            token,
            candidates[0].key,
            algorithms=ALGORITHMS,
            audience=client_id,
            issuer=issuer,
            leeway=60,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except (jwt.PyJWTError, TypeError, ValueError) as exc:
        raise LoginFailed("provider", f"The token is not valid: {exc}") from exc
    if not secrets.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
        raise LoginFailed("provider", "The token belongs to another sign-in")
    audience = claims["aud"]
    if isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != client_id:
        raise LoginFailed("provider", "The token was issued to another application")
    if not claims["sub"] or len(claims["sub"]) > 255:
        raise LoginFailed("provider", "The token names nobody")
    return claims


def roles_for(provider: IdentityProvider, claims: dict[str, Any]) -> list[str]:
    values = claims.get(provider.role_claim)
    values = [values] if isinstance(values, str) else values
    roles = set(provider.default_roles)
    for value in values if isinstance(values, list) else []:
        roles.update(provider.role_map.get(str(value), []))
    return sorted(roles)


async def _sign_in(db: AsyncSession, provider: IdentityProvider, claims: dict[str, Any]) -> str:
    email = str(claims.get("email") or claims.get("preferred_username") or "")[:320]
    name = str(claims.get("name") or email or claims["sub"])[:200]
    roles = roles_for(provider, claims)
    user = await db.scalar(
        select(User)
        .where(User.issuer == provider.issuer, User.subject == claims["sub"])
        .with_for_update()
    )
    refusal = None
    if not roles:
        refusal = "no-role"
    elif user is not None and user.disabled_at is not None:
        refusal = "disabled"
    if refusal:
        # Takes effect for browsers that are still signed in, too.
        if user is not None:
            await db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))
        who = f"user:{(email or name)[:100]}:{user.id if user else '-'}"
        await audit.record(
            db, provider.tenant_id, who, "login.refused", claims["sub"][:200], reason=refusal
        )
        await db.commit()
        raise LoginFailed(refusal, f"Refused {email or name}: {refusal}")
    now = datetime.now(UTC)
    if user is None:
        user = User(tenant_id=provider.tenant_id, issuer=provider.issuer, subject=claims["sub"])
        db.add(user)
    user.email, user.name, user.roles, user.last_login_at = email, name, roles, now
    await db.flush()
    token = await access.start_session(db, provider.tenant_id, user_id=user.id)
    caller = Caller(
        user.id, email or name, frozenset(roles), provider.tenant_id, kind="user"
    )
    await audit.record(db, provider.tenant_id, caller.actor, "login.sso", user.id, roles=roles)
    await db.commit()
    return token


# ── People ──────────────────────────────────────────────────────────────


async def list_users(db: AsyncSession) -> list[User]:
    return list(await db.scalars(select(User).order_by(User.email, User.name)))


async def set_disabled(
    db: AsyncSession, caller: Caller, user_id: uuid.UUID, disabled: bool
) -> User:
    user = await db.scalar(select(User).where(User.id == user_id).with_for_update())
    if user is None:
        raise NotFound("No such person")
    if disabled and user.id == caller.key_id:
        raise Invalid("You can't disable yourself")
    if disabled != (user.disabled_at is not None):
        user.disabled_at = datetime.now(UTC) if disabled else None
        if disabled:
            await db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))
        await db.flush()
        await audit.record(
            db, caller.tenant_id, caller.actor,
            "user.disabled" if disabled else "user.enabled", user.id, email=user.email,
        )
    await db.commit()
    return user
