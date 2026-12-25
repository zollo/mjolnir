"""Signing in: cookies for browsers, and who is calling."""
from __future__ import annotations

import logging
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from zollo_platform.auth import credentials_error

from mjolnir.config import settings
from mjolnir.db import get_db
from mjolnir.errors import Forbidden
from mjolnir.services import access, accounts, sso
from mjolnir.services.access import Caller

log = logging.getLogger(__name__)

SESSION, LOGIN = "mjolnir_session", "mjolnir_login"
CSRF_HEADER = "X-Mjolnir-Request"
_SAFE = {"GET", "HEAD", "OPTIONS"}

bearer = HTTPBearer(auto_error=False, description="An API key (mjolnir_…).")
Db = Annotated[AsyncSession, Depends(get_db)]


async def get_caller(
    request: Request,
    db: Db,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Caller:
    caller, cookie = None, request.cookies.get(SESSION)
    if creds is not None:
        caller = await access.authenticate(db, creds.credentials)
    elif cookie:
        # Browsers attach cookies by themselves, but only our own pages can add this header.
        if request.method not in _SAFE and CSRF_HEADER.lower() not in request.headers:
            raise Forbidden(f"Changes from a browser need the {CSRF_HEADER} header")
        caller = await access.authenticate_session(db, cookie)
    if caller is None:
        raise credentials_error()
    return caller


def _set_cookie(response: Response, name: str, value: str, seconds: int, path: str = "/") -> None:
    response.set_cookie(
        name, value, max_age=seconds, path=path, httponly=True, samesite="lax",
        secure=settings.browser_url.startswith("https://"),
    )


def _signed_in(token: str) -> Response:
    response = Response(status_code=204)
    _set_cookie(response, SESSION, token, settings.session_hours * 3600)
    return response


router = APIRouter(prefix="/api/auth", tags=["sign-in"])


class KeyLoginIn(BaseModel):
    key: str = Field(max_length=200)


@router.post("/key", status_code=204, operation_id="sign_in_with_key")
async def sign_in_with_key(
    body: KeyLoginIn, db: Db, x_mjolnir_request: Annotated[str, Header()]
):
    """Trade an API key for a browser session."""
    token = await access.sign_in_with_key(db, body.key.strip())
    if token is None:
        raise HTTPException(401, "That key is not valid")
    return _signed_in(token)


class PasswordLoginIn(BaseModel):
    organization: str = Field(max_length=100)
    email: str = Field(max_length=320)
    password: str = Field(max_length=1000)


@router.post("/password", status_code=204, operation_id="sign_in_with_password")
async def sign_in_with_password(
    body: PasswordLoginIn, db: Db, x_mjolnir_request: Annotated[str, Header()]
):
    """Sign in with a local account."""
    try:
        token = await accounts.sign_in(db, body.organization, body.email, body.password)
    except accounts.WrongPassword:
        raise HTTPException(
            401,
            "That organization, email and password don't match. After several wrong tries an "
            "account pauses for a few minutes",
        ) from None
    return _signed_in(token)


class SetPasswordIn(BaseModel):
    token: str = Field(max_length=200)
    password: str = Field(max_length=1000)


@router.post("/set-password", status_code=204, operation_id="set_password")
async def set_password(
    body: SetPasswordIn, db: Db, x_mjolnir_request: Annotated[str, Header()]
):
    """Choose a password with a one-time link, and sign in."""
    return _signed_in(await accounts.use_link(db, body.token, body.password))


class ChangePasswordIn(BaseModel):
    current: str = Field(max_length=1000)
    new: str = Field(max_length=1000)


@router.post("/change-password", status_code=204, operation_id="change_password")
async def change_password(
    body: ChangePasswordIn, db: Db, caller: Annotated[Caller, Depends(get_caller)]
):
    """Change your own password. Your other browsers are signed out."""
    return _signed_in(await accounts.change_password(db, caller, body.current, body.new))


@router.post("/logout", status_code=204, operation_id="sign_out")
async def sign_out(
    db: Db,
    x_mjolnir_request: Annotated[str, Header()],
    mjolnir_session: Annotated[str | None, Cookie()] = None,
):
    if mjolnir_session:
        await access.end_session(db, mjolnir_session)
    response = Response(status_code=204)
    response.delete_cookie(SESSION, path="/")
    return response


def _failed(exc: sso.LoginFailed) -> Response:
    log.warning("Sign-in failed (%s): %s", exc.code, exc)
    return RedirectResponse(f"/login?{urlencode({'error': exc.code})}", status_code=303)


@router.get("/login/{slug}", operation_id="start_sso", include_in_schema=False)
async def start_sso(slug: str, db: Db, next: str = "/") -> Response:
    try:
        url, sealed = await sso.start(db, slug, next)
    except sso.LoginFailed as exc:
        return _failed(exc)
    response = RedirectResponse(url, status_code=303)
    _set_cookie(response, LOGIN, sealed, sso.LOGIN_SECONDS, "/api/auth/callback")
    return response


@router.get("/callback", operation_id="finish_sso", include_in_schema=False)
async def finish_sso(
    db: Db,
    state: str | None = None,
    code: str | None = None,
    mjolnir_login: Annotated[str | None, Cookie()] = None,
) -> Response:
    try:
        token, path = await sso.finish(db, mjolnir_login, state, code)
        response: Response = RedirectResponse(path, status_code=303)
        _set_cookie(response, SESSION, token, settings.session_hours * 3600)
    except sso.LoginFailed as exc:
        response = _failed(exc)
    response.delete_cookie(LOGIN, path="/api/auth/callback")
    return response
