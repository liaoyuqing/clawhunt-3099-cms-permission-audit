"""Request bodies."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class ContentCreate(BaseModel):
    slug: str = Field(min_length=3, max_length=160, pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$")
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=200000)


class ContentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    body: str | None = Field(default=None, min_length=1, max_length=200000)


class ReviewNote(BaseModel):
    note: str = Field(min_length=3, max_length=500)


class RollbackRequest(BaseModel):
    version_id: uuid.UUID


class VisitSlotUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    start_at: datetime
    end_at: datetime
    capacity: int = Field(ge=1, le=200)
    active: bool


class PrivacyPolicyPublish(BaseModel):
    body_md: str = Field(min_length=1, max_length=200000)
