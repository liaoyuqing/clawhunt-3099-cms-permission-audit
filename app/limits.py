"""Hard request body cap, enforced before parsing, validation or hashing.

FastAPI reads and parses a JSON or multipart body before any handler (and thus
any size check inside a handler) runs, so a 2 GiB upload would already be in
memory before it could be rejected. This middleware runs first: it checks the
declared Content-Length, then drains the receive channel while counting bytes,
and answers 413 as soon as the cap is crossed. Nothing downstream ever sees an
oversized body, and memory stays bounded by ``max_bytes``.
"""

from __future__ import annotations

import json

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodySizeLimitMiddleware:
    """Reject a request body larger than ``max_bytes`` with 413 (before routing)."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = int(max_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await _too_large(send, self.max_bytes)
            return
        body, oversized = await _read_bounded(receive, self.max_bytes)
        if oversized:
            await _too_large(send, self.max_bytes)
            return
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


def _declared_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers") or ():
        if name.lower() == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


async def _read_bounded(receive: Receive, limit: int) -> tuple[bytes, bool]:
    """Collect the body up to ``limit`` bytes; report whether it overflowed."""
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        total += len(chunk)
        if total > limit:
            return b"", True
        chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks), False


async def _too_large(send: Send, limit: int) -> None:
    payload = json.dumps({"detail": {"code": "request_body_too_large", "limit_bytes": limit}}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})
