"""The HTTP application."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import APIRouter, FastAPI
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.responses import Response

from .. import __version__
from ..services.core import Core
from ..services.events import Hub
from . import errors
from .guard import Guard
from .routes import agent, ai, auth, events, findings, labs, llm, me, operations, purple, scans, skills, system, users
from .schemas import EventMessageOut, Problem, WsControlOut

ROUTERS = (auth.router, me.router, users.router, labs.router, scans.router, findings.router, operations.router,
           purple.router, agent.router, ai.router, llm.router, skills.router, events.router, system.router)
_WS_MODELS = (EventMessageOut, WsControlOut)


def _install_openapi(app: FastAPI) -> None:
    """Attach WebSocket frame schemas into OpenAPI components.schemas since WS routes are omitted."""
    def custom_openapi() -> dict:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
        components = schema.setdefault("components", {}).setdefault("schemas", {})
        for model in _WS_MODELS:
            raw = model.model_json_schema(ref_template="#/components/schemas/{model}")
            defs = raw.pop("$defs", {})
            for name, def_schema in defs.items():
                components.setdefault(name, def_schema)
            components[model.__name__] = raw
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]


def create_app(core: Core) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        app.state.hub.close()
        core.db.close()
    app = FastAPI(title="AutoPwn", version=__version__, lifespan=lifespan, openapi_url="/api/openapi.json", docs_url=None, redoc_url=None,
                  generate_unique_id_function=lambda route: route.name)
    app.state.core, app.state.hub = core, Hub(core)
    errors.install(app)
    app.add_middleware(Guard)
    api = APIRouter(prefix="/api", responses={
        **{code: {"model": Problem} for code in (400, 401, 403, 404, 409, 429)},
        # Python 3.12 and 3.13 use different HTTPStatus phrases for 422.
        422: {"model": Problem, "description": "Unprocessable Content"},
    })
    for router in ROUTERS:
        api.include_router(router)
    app.include_router(api)
    _install_openapi(app)
    _serve_dashboard(app, core.settings.web_dir)
    return app


def _serve_dashboard(app: FastAPI, web_dir: str) -> None:
    """Serve the built single-page dashboard from the same origin as /api, so the Secure refresh
    cookie and the WebSocket are same-origin. Unknown non-/api paths fall back to index.html (the
    SPA router); a missing /api route still returns the API's own 404, not the page."""
    root = Path(web_dir).resolve() if web_dir else None
    if not root or not (root / "index.html").is_file():
        return
    index = root / "index.html"
    if (root / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=root / "assets"), name="assets")

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def spa(path: str) -> Response:
        if path == "api" or path.startswith("api/"):
            return Response(status_code=404)         # a missing API route stays a 404, never the page
        candidate = (root / path).resolve()
        if path and root in candidate.parents and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(index)
