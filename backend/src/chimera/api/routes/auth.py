"""Authentication and API-key routes."""

from __future__ import annotations

import dataclasses

from fastapi import APIRouter, status

from chimera.api.dependencies import ContainerDep, PrincipalDep
from chimera.api.schemas.dto import (
    ApiKeyResponse,
    ChangePasswordRequest,
    CreateApiKeyRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED, response_model=TokenResponse)
async def register(body: RegisterRequest, container: ContainerDep) -> TokenResponse:
    await container.auth_service.register_organisation(
        org_name=body.org_name, slug=body.slug, admin_email=body.email,
        password=body.password, display_name=body.display_name,
    )
    pair = await container.auth_service.login(email=body.email, password=body.password)
    return TokenResponse(**dataclasses.asdict(pair))


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, container: ContainerDep) -> TokenResponse:
    pair = await container.auth_service.login(email=body.email, password=body.password)
    return TokenResponse(**dataclasses.asdict(pair))


@router.post("/refresh", response_model=TokenResponse)
async def refresh(body: RefreshRequest, container: ContainerDep) -> TokenResponse:
    pair = await container.auth_service.refresh(body.refresh_token)
    return TokenResponse(**dataclasses.asdict(pair))


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(body: ChangePasswordRequest, principal: PrincipalDep, container: ContainerDep) -> None:
    await container.auth_service.change_password(
        principal, current=body.current_password, new_password=body.new_password
    )


@router.get("/me")
async def me(principal: PrincipalDep) -> dict:
    return {
        "id": principal.id,
        "org_id": principal.org_id,
        "kind": principal.kind,
        "role": principal.role.value,
        "email": principal.email,
        "scopes": sorted(s.value for s in principal.effective_scopes),
    }


@router.post("/api-keys", status_code=status.HTTP_201_CREATED, response_model=ApiKeyResponse)
async def create_api_key(body: CreateApiKeyRequest, principal: PrincipalDep, container: ContainerDep) -> ApiKeyResponse:
    minted = await container.auth_service.create_api_key(
        principal, name=body.name, role=body.role, scopes=tuple(body.scopes)
    )
    return ApiKeyResponse(id=minted.id, name=minted.name, prefix=minted.prefix, secret=minted.secret)


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(key_id: str, principal: PrincipalDep, container: ContainerDep) -> None:
    await container.auth_service.revoke_api_key(principal, key_id)
