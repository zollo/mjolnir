"""Mjolnir FastAPI application: REST API at /api, ACME at /acme,
public CRLs and CA certificates at /pki."""
from __future__ import annotations

from fastapi import FastAPI
from zollo_platform.errors import install_error_handler
from zollo_platform.observability import install_observability

from mjolnir.api.acme import router as acme
from mjolnir.api.auth import router as auth
from mjolnir.api.routes import api, public
from mjolnir.config import settings

app = FastAPI(
    title="Mjolnir",
    description="A multi-tenant private certificate authority.",
    version=settings.app_version,
)
install_observability(app, service="mjolnir")
install_error_handler(app)
app.include_router(auth)
app.include_router(api)
app.include_router(public)
app.include_router(acme)
