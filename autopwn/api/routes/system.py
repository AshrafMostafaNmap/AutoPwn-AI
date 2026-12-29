from __future__ import annotations

from fastapi import APIRouter, Response

from ... import __version__
from ...services import system
from ..deps import CoreDep, User
from ..schemas import Health, Stats

router = APIRouter(tags=["system"])


@router.get("/health")
def health(core: CoreDep, response: Response) -> Health:
    """Open to everyone: for the container's health check."""
    parts = system.health(core)
    ok = all(parts.values())
    response.status_code = 200 if ok else 503
    return Health(status="ok" if ok else "degraded", version=__version__, **parts)


@router.get("/stats")
def get_stats(core: CoreDep, user: User) -> Stats:
    return Stats.model_validate(system.stats(core, user))
