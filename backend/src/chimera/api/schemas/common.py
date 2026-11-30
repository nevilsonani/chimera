"""Shared API schema primitives."""

from __future__ import annotations

from typing import Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ErrorEnvelope(BaseModel):
    code: str = Field(..., examples=["validation_error"])
    message: str
    details: dict = Field(default_factory=dict)
    correlation_id: str | None = None


class ErrorResponse(BaseModel):
    error: ErrorEnvelope


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int | None = None
    limit: int = 50
    offset: int = 0


class PaginationParams(BaseModel):
    limit: int = Field(50, ge=1, le=200)
    offset: int = Field(0, ge=0)
