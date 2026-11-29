"""Минималистичный FastAPI-сервер.

Важно: сервер НИКОГДА не получает пароль пользователя.
Все вычисления выполняются в браузере (static/analyzer.js).
Сервер отдаёт только статические файлы и технический health-check.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

# Политика безопасности: запрещаем любые исходящие соединения страницы.
# connect-src 'none' означает: браузер не сможет отправить данные даже на этот же сервер.
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "object-src 'none'"
)

app = FastAPI(
    title="AI Password Reliability Analyzer",
    description="Пароль анализируется локально в браузере и никуда не отправляется.",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, object]:
    """Технический проверочный эндпоинт. Пароль в нём не участвует."""
    return {
        "status": "ok",
        "analysis": "client-side-only",
        "server_receives_password": False,
        "outgoing_connections_allowed_by_csp": False,
    }


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def run_server() -> None:
    import uvicorn

    host = os.getenv("APP_HOST", "0.0.0.0")
    port = int(os.getenv("APP_PORT", "8000"))
    uvicorn.run(app, host=host, port=port, log_level="info")
