"""FastAPI dependency wiring.

The container lives on ``app.state``; these helpers pull services off it and
resolve the authenticated principal from either a bearer JWT or an API key.
Scope enforcement is expressed as a dependency factory so a route declares the
permission it needs in its signature -- the authorisation requirement is part
of the endpoint's visible contract, not buried in its body.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, Request

from chimera.application.container import Container
from chimera.core.errors import AuthenticationError
from chimera.domain.identity.models import Principal, Scope


def get_container(request: Request) -> Container:
    return request.app.state.container


ContainerDep = Annotated[Container, Depends(get_container)]


async def get_principal(
    request: Request,
    container: ContainerDep,
    authorization: Annotated[str | None, Header()] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> Principal:
    if x_api_key:
        principal = await container.auth_service.principal_from_api_key(x_api_key)
    elif authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        principal = await container.auth_service.principal_from_access_token(token)
    else:
        raise AuthenticationError("authentication required", details={"hint": "send a Bearer token or X-API-Key"})
    # Make the principal available to the context middleware for logging/audit.
    request.state.principal = principal
    return principal


PrincipalDep = Annotated[Principal, Depends(get_principal)]


def require_scopes(*scopes: Scope):
    async def _dependency(principal: PrincipalDep) -> Principal:
        principal.require(*scopes)
        return principal

    return _dependency
