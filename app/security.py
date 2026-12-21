"""Security headers, request size limit, safe error responses, client IP.

Both middlewares are plain ASGI so they also cover error responses.
"""

from __future__ import annotations

import ipaddress

from app.logs import log_event

# Stage 5 adds Cloudflare Turnstile: then allow https://challenges.cloudflare.com
# in script-src and frame-src. Until then no third-party origin is allowed.
CSP = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
    ]
)

_BASE_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]
_HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
_REPLACED = {name for name, _ in _BASE_HEADERS} | {b"server", b"strict-transport-security"}

_ERROR_PAGE = (
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>{title}</title><link rel=\"stylesheet\" href=\"/static/style.css\"></head>"
    "<body><main><h1>{title}</h1><p>{text}</p><p><a href=\"/\">Back to the checker</a></p>"
    "</main></body></html>"
)


async def _send_html(send, status: int, title: str, text: str) -> None:
    body = _ERROR_PAGE.format(title=title, text=text).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class SecurityMiddleware:
    """Adds security headers to every response and turns unhandled errors into
    a plain 500 page. Only the exception type is logged, never its message."""

    def __init__(self, app, *, production: bool):
        self.app = app
        self.headers = _BASE_HEADERS + ([_HSTS] if production else [])

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def send_with_headers(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                kept = [(k, v) for k, v in message.get("headers", []) if k.lower() not in _REPLACED]
                message = {**message, "headers": kept + self.headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception as exc:  # noqa: BLE001 - last-resort handler
            log_event("unhandled_error", level=40, error_type=type(exc).__name__,
                      route=scope.get("path", "")[:64])
            if not started:
                await _send_html(send_with_headers, 500, "Something went wrong",
                                 "We couldn't complete this request. Please try again later.")


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Rejects request bodies over max_bytes with 413, before the app reads them."""

    def __init__(self, app, *, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    too_big = int(value) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    return await self._reject(send)

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not started:
                await self._reject(send)

    @staticmethod
    async def _reject(send):
        log_event("request_rejected", reason="body_too_large", status_code=413)
        await _send_html(send, 413, "Message too long",
                         "That's more than we can check at once. Paste a shorter message.")


def client_ip(scope, trusted_hops: int) -> str:
    """The visitor's IP, as added by our trusted proxies.

    Each trusted proxy (e.g. the Cloud Run front end) appends the address it saw
    to X-Forwarded-For. With N trusted hops the visitor is the Nth entry from the
    right; anything further left was written by the client and can be faked.
    With 0 hops (local) the socket peer is used.
    """
    peer = (scope.get("client") or ("", 0))[0] or ""
    if trusted_hops <= 0:
        return peer
    values = [v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"x-forwarded-for"]
    parts = [p.strip() for p in ",".join(values).split(",") if p.strip()]
    if len(parts) < trusted_hops:
        return peer
    candidate = parts[-trusted_hops]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer
