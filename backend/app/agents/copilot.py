"""
CIPHER AI - Copilot agent

Talks to Google Gemini over its REST API when GEMINI_API_KEY is set. The
frontend falls back to its local analysis engine when this returns 503.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings

logger = logging.getLogger("cipher.copilot")

SYSTEM_PROMPT = """You are CIPHER, a senior security operations analyst working inside a SOC console.
Help defenders triage alerts, investigate indicators (IPs, domains, hashes, CVEs), map activity to
MITRE ATT&CK, write detection rules (Sigma, Suricata, YARA, KQL, SPL) and plan containment.

Rules:
- Be precise and practical. Prefer short sections, bullet lists and fenced code blocks.
- Never invent reputation data, scan results or log entries. If evidence is supplied in the
  context, cite it by source name; otherwise say what you would check and with which tool.
- Mark uncertainty plainly. Distinguish confirmed facts from hypotheses.
- Defensive purpose only: do not write working malware, exploits or instructions for attacking
  systems the analyst does not own.
- Use Markdown. Keep answers under ~350 words unless asked for depth."""

ALLOWED_MODELS = {"gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.5-flash-lite"}


class CopilotUnavailable(Exception):
    pass


def _build_contents(messages: List[Dict[str, str]], context: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    contents: List[Dict[str, Any]] = []
    for m in messages[-20:]:
        role = "model" if m.get("role") == "assistant" else "user"
        text = (m.get("content") or "").strip()
        if not text:
            continue
        contents.append({"role": role, "parts": [{"text": text[:12000]}]})
    if context and contents:
        ctx_lines = []
        if context.get("target"):
            ctx_lines.append(f"Active target in scope: {context['target']}")
        if context.get("evidence"):
            ctx_lines.append("Evidence collected by connectors:")
            for ev in context["evidence"][:10]:
                ctx_lines.append(f"- {ev.get('source')}: {ev.get('summary')}")
        if ctx_lines:
            last = contents[-1]
            last["parts"].insert(0, {"text": "[Console context]\n" + "\n".join(ctx_lines) + "\n\n[Analyst]\n"})
    return contents


async def ask_gemini(
    messages: List[Dict[str, str]],
    context: Optional[Dict[str, Any]] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    settings = get_settings()
    if not settings.gemini_configured:
        raise CopilotUnavailable("Gemini is not configured. Set GEMINI_API_KEY in backend/.env.")

    chosen = model if model in ALLOWED_MODELS else settings.GEMINI_MODEL
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{chosen}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": _build_contents(messages, context),
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 2048},
    }
    try:
        async with httpx.AsyncClient(timeout=45) as client:
            r = await client.post(url, json=payload, headers={"x-goog-api-key": settings.GEMINI_API_KEY})
    except httpx.HTTPError as exc:
        logger.warning("Gemini request failed: %s", exc)
        raise CopilotUnavailable("Gemini could not be reached.") from exc

    if r.status_code != 200:
        msg = ""
        try:
            msg = r.json().get("error", {}).get("message", "")
        except Exception:
            pass
        logger.warning("Gemini returned %s: %s", r.status_code, msg)
        raise CopilotUnavailable(f"Gemini returned an error ({r.status_code}). {msg}".strip())

    data = r.json()
    candidates = data.get("candidates") or []
    if not candidates:
        reason = data.get("promptFeedback", {}).get("blockReason", "no answer")
        return {"content": f"The model returned no answer ({reason}). Try rephrasing.", "model": chosen}
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "".join(p.get("text", "") for p in parts).strip()
    usage = data.get("usageMetadata", {})
    return {"content": text or "The model returned an empty answer.", "model": chosen, "usage": usage}
