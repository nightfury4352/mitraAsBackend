"""Application factory: wires storage, services, security and the background worker."""
from __future__ import annotations

import asyncio
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .admin import Forbidden, LoginRequired, router as admin_router
from .api import router as api_router
from .config import Config, load_config
from .crypto import Crypto, load_master_key
from .db import Database
from .security import AdminSessions, ApiAuth, RateLimiter, SecurityMiddleware
from .service import MitraService
from .settings_store import Settings
from .ta_portal import TaPortalClient
from .whatsapp import WhatsAppClient

log = logging.getLogger("mitra")


async def _worker(app: FastAPI) -> None:
    """Outbox delivery every 15 s; reminders/expiry every minute; retention purge every 6 h."""
    tick = 0
    while True:
        try:
            await asyncio.to_thread(app.state.ta.deliver_due)
            if tick % 4 == 0:
                await asyncio.to_thread(app.state.service.tick)
            if tick % (4 * 60 * 6) == 0:
                await asyncio.to_thread(app.state.service.purge)
        except Exception:
            log.exception("background worker iteration failed")
        tick += 1
        await asyncio.sleep(15)


def create_app(config: Config | None = None, start_worker: bool = True) -> FastAPI:
    config = config or load_config()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config.data_dir.mkdir(parents=True, exist_ok=True)

    crypto = Crypto(load_master_key(config.master_key, config.data_dir))
    db = Database(config.db_path)
    settings = Settings(db, crypto)
    settings.bootstrap()
    wa = WhatsAppClient(settings)
    service = MitraService(db, crypto, settings, wa, config.uploads_dir)
    limiter = RateLimiter()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(_worker(app)) if start_worker else None
        log.info("MITRA backend %s started (data: %s)", __version__, config.data_dir)
        yield
        if task:
            task.cancel()

    app = FastAPI(title="MITRA Backend API", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url="/api/v1/openapi.json",
                  description="Collects candidate data over WhatsApp and delivers it to the TA Portal. "
                              "All /api/v1 endpoints (except health) require HMAC-signed requests - see docs/API.md.")
    st = app.state
    st.config, st.crypto, st.db, st.settings, st.wa, st.service, st.limiter = (
        config, crypto, db, settings, wa, service, limiter)
    st.api_auth = ApiAuth(db, crypto, settings, limiter, config.trust_proxy)
    st.sessions = AdminSessions(db, settings, config.cookie_secure)
    st.ta = TaPortalClient(db, settings, service)

    # One-time setup code: whoever creates the first admin must be able to read this file on the server.
    st.setup_code_file = config.data_dir / "SETUP_CODE.txt"
    st.setup_code = None
    if db.one("SELECT COUNT(*) AS n FROM admin_users")["n"] == 0:
        st.setup_code = secrets.token_hex(4).upper() + "-" + secrets.token_hex(4).upper()
        st.setup_code_file.write_text(f"MITRA first-run setup code: {st.setup_code}\n"
                                      "Enter it at /admin/setup. This file is deleted after setup.\n")
        log.warning("First run: open /admin/setup and enter the setup code from %s", st.setup_code_file)
    elif st.setup_code_file.exists():
        st.setup_code_file.unlink()

    def consume_setup_code() -> None:
        st.setup_code = None
        try:
            st.setup_code_file.unlink(missing_ok=True)
        except OSError:
            pass
    st.consume_setup_code = consume_setup_code

    app.add_middleware(SecurityMiddleware, max_body_bytes=config.max_body_bytes, hsts=config.cookie_secure)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(api_router)
    app.include_router(admin_router)

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/admin", status_code=303)

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse("/admin/login", status_code=303)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden):
        return HTMLResponse("<h1>403 Forbidden</h1><p>Request blocked (IP not allowed or invalid form token). "
                            "<a href='/admin'>Back</a></p>", status_code=403)

    @app.exception_handler(HTTPException)
    async def _http(request: Request, exc: HTTPException):
        return JSONResponse({"success": False, "message": exc.detail, "data": None}, status_code=exc.status_code,
                            headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        errors = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"success": False, "message": "validation failed", "data": errors}, status_code=400)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        ref = secrets.token_hex(6)
        log.exception("unhandled error ref=%s on %s %s", ref, request.method, request.url.path)
        return JSONResponse({"success": False, "message": f"internal error (reference {ref})", "data": None},
                            status_code=500)

    return app


def run() -> None:
    import uvicorn

    config = load_config()
    ssl = {}
    cert, key = os.environ.get("MITRA_TLS_CERT"), os.environ.get("MITRA_TLS_KEY")
    if cert and key:
        ssl = {"ssl_certfile": cert, "ssl_keyfile": key}
    uvicorn.run(create_app(config), host=config.host, port=config.port, proxy_headers=config.trust_proxy,
                forwarded_allow_ips="*" if config.trust_proxy else None, server_header=False, **ssl)


if __name__ == "__main__":
    run()
