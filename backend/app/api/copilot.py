"""
CIPHER AI - Copilot & Intelligence API
"""

from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.agents.copilot import CopilotUnavailable, ask_gemini
from app.config import get_settings
from app.intelligence.connectors import connector_status, investigate
from app.security.rate_limiter import SlidingWindowRateLimiter
from app.services.normalization import normalize_indicator

router = APIRouter(tags=["Copilot & Intelligence"])

copilot_rate_limiter = SlidingWindowRateLimiter(default_limit=20, default_window=60, action="copilot")
intel_rate_limiter = SlidingWindowRateLimiter(default_limit=30, default_window=60, action="investigation")


class ChatMessageIn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=20000)


class ChatRequest(BaseModel):
    messages: List[ChatMessageIn] = Field(..., min_length=1, max_length=60)
    context: Optional[Dict[str, Any]] = None
    model: Optional[str] = None


class InvestigateRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=2048)
    type: Optional[str] = None


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "anonymous"


@router.get("/copilot/status")
async def copilot_status() -> Dict[str, Any]:
    s = get_settings()
    return {"ai": s.gemini_configured, "model": s.GEMINI_MODEL, "connectors": connector_status()}


@router.post("/copilot/chat")
async def copilot_chat(body: ChatRequest, request: Request) -> Dict[str, Any]:
    copilot_rate_limiter.check_and_record(
        _client_key(request), limit=get_settings().COPILOT_RATE_LIMIT_PER_MINUTE
    )
    try:
        return await ask_gemini([m.model_dump() for m in body.messages], body.context, body.model)
    except CopilotUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))


@router.post("/intel/investigate")
async def intel_investigate(body: InvestigateRequest, request: Request) -> Dict[str, Any]:
    intel_rate_limiter.check_and_record(_client_key(request))
    result = normalize_indicator(body.target, body.type)
    if not result.is_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=result.error_message or "That doesn't look like an IP, domain, URL, hash or CVE.",
        )
    if result.detected_type == "cidr":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Investigate a single address, not a range. Pick one IP from the CIDR block.",
        )
    return await investigate(result.normalized_value, result.detected_type)
