"""FastAPI app. Start locally with:

    .venv\\Scripts\\python.exe -m uvicorn app.main:create_app --factory --no-access-log --no-server-header --no-proxy-headers
"""

from __future__ import annotations

import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import config, wording
from app.analyzer import Analyzer, PlaceholderAnalyzer
from app.config import Settings, load_settings
from app.extract import InputTooLarge, extract_links
from app.logs import log_event, setup_logging
from app.result import RiskLevel
from app.security import BodySizeLimitMiddleware, SecurityMiddleware

_HERE = Path(__file__).parent


def _templates(settings: Settings) -> Jinja2Templates:
    env = Environment(
        loader=FileSystemLoader(_HERE / "templates"),
        autoescape=True,  # every template, whatever its file name
        undefined=StrictUndefined,
    )
    env.filters["defang"] = lambda host: str(host).replace(".", "[.]")
    env.globals.update(
        w=wording,
        RiskLevel=RiskLevel,
        urlscan_enabled=settings.urlscan_enabled,
        abuse_controls_active=config.ABUSE_CONTROLS_ACTIVE,
        max_input_kb=settings.max_input_bytes // 1024,
        max_input_bytes=settings.max_input_bytes,
    )
    return Jinja2Templates(env=env)


def _default_analyzer(settings: Settings) -> Analyzer:
    """The Claude agent when an Anthropic key is set; otherwise (local only) the
    placeholder, which says plainly that no analysis ran."""
    if settings.anthropic_api_key.get_secret_value():
        from app.agent import ClaudeAnalyzer

        return ClaudeAnalyzer(settings)
    return PlaceholderAnalyzer(settings)


def create_app(settings: Settings | None = None, analyzer: Analyzer | None = None) -> FastAPI:
    settings = settings or load_settings()
    setup_logging()
    analyzer = analyzer or _default_analyzer(settings)
    templates = _templates(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        close = getattr(analyzer, "aclose", None)
        if close is not None:
            await close()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.mount("/static", StaticFiles(directory=_HERE / "static"), name="static")

    def error_page(request: Request, status: int, title: str, text: str) -> HTMLResponse:
        return templates.TemplateResponse(
            request, "error.html", {"title": title, "text": text}, status_code=status
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404:
            return error_page(request, 404, "Page not found", "That page doesn't exist.")
        if exc.status_code == 405:
            return error_page(request, 405, "Not allowed", "That request isn't supported.")
        return error_page(request, exc.status_code, "Request problem", "Please try again.")

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return templates.TemplateResponse(request, "index.html", {})

    @app.get("/privacy", response_class=HTMLResponse)
    async def privacy(request: Request):
        return templates.TemplateResponse(request, "privacy.html", {})

    @app.get("/healthz", response_class=PlainTextResponse)
    async def healthz():
        return "ok"

    @app.post("/check", response_class=HTMLResponse)
    async def check(request: Request):
        started = time.perf_counter()
        check_id = secrets.token_hex(8)

        try:
            form = await request.form(max_files=0, max_fields=5)
        except Exception:
            log_event("check_rejected", check_id=check_id, reason="bad_form", status_code=400)
            return error_page(request, 400, "Request problem", "Please try again.")

        message = form.get("message", "")
        if not isinstance(message, str) or not message.strip():
            log_event("check_rejected", check_id=check_id, reason="empty", status_code=400)
            return error_page(request, 400, "Nothing to check",
                              "Paste a link or a suspicious message first.")

        input_bytes = len(message.encode("utf-8"))
        if input_bytes > settings.max_input_bytes:
            log_event("check_rejected", check_id=check_id, reason="too_large",
                      status_code=413, input_bytes=input_bytes)
            return error_page(request, 413, "Message too long",
                              f"Paste up to {settings.max_input_bytes // 1024} KB at a time.")

        allow_live_scan = settings.urlscan_enabled and form.get("allow_live_scan") == "yes"

        try:
            extraction = await run_in_threadpool(
                extract_links, message,
                max_links=settings.max_links, max_bytes=settings.max_input_bytes,
            )
        except InputTooLarge:
            return error_page(request, 413, "Message too long",
                              f"Paste up to {settings.max_input_bytes // 1024} KB at a time.")

        result = await analyzer.analyze(extraction, allow_live_scan=allow_live_scan)

        log_event(
            "check_done",
            check_id=check_id,
            outcome="complete" if result.risk_level != RiskLevel.COULD_NOT_CHECK else "incomplete",
            risk_level=result.risk_level.value,
            link_count=len(extraction.links),
            links_ignored=extraction.extra_links_ignored,
            dropped=extraction.dropped,
            input_bytes=input_bytes,
            latency_ms=round((time.perf_counter() - started) * 1000),
            placeholder=result.placeholder,
        )
        return templates.TemplateResponse(
            request, "result.html", {"result": result, "extraction": extraction}
        )

    # Last added = outermost: headers and safe errors wrap everything.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(SecurityMiddleware, production=settings.app_env == "production")
    return app
