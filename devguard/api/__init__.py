"""API routes package."""

from devguard.api.dashboard import router as dashboard_router
from devguard.api.explain import router as explain_router
from devguard.api.integrations import router as integrations_router
from devguard.api.rag import router as rag_router
from devguard.api.security import router as security_router
from devguard.api.scan import router as scan_router
from devguard.api.webhooks import router as webhooks_router

__all__ = [
    "dashboard_router",
    "explain_router",
    "integrations_router",
    "rag_router",
    "scan_router",
    "security_router",
    "webhooks_router",
]
