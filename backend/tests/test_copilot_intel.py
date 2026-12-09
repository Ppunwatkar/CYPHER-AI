"""Tests for the copilot and intelligence endpoints (no network access required)."""

import pytest

from app.config import get_settings
from app.intelligence import connectors
from app.intelligence.connectors import Evidence, score_evidence


@pytest.mark.asyncio
async def test_status_lists_connectors(async_client):
    r = await async_client.get("/api/v1/copilot/status")
    assert r.status_code == 200
    names = {c["name"] for c in r.json()["connectors"]}
    assert {"Gemini", "AbuseIPDB", "VirusTotal", "Shodan InternetDB"} <= names


@pytest.mark.asyncio
async def test_chat_without_key_returns_503(async_client, monkeypatch):
    monkeypatch.setattr(get_settings(), "GEMINI_API_KEY", None)
    r = await async_client.post("/api/v1/copilot/chat", json={"messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 503
    assert "GEMINI_API_KEY" in r.json()["detail"]


@pytest.mark.asyncio
async def test_investigate_rejects_garbage(async_client):
    r = await async_client.post("/api/v1/intel/investigate", json={"target": "not a thing !!"})
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_investigate_offline(async_client, monkeypatch):
    monkeypatch.setattr(get_settings(), "OSINT_ENABLE_PUBLIC_SOURCES", False)
    monkeypatch.setattr(get_settings(), "ABUSEIPDB_API_KEY", None)
    monkeypatch.setattr(get_settings(), "VIRUSTOTAL_API_KEY", None)
    r = await async_client.post("/api/v1/intel/investigate", json={"target": "8.8.8[.]8"})
    assert r.status_code == 200
    body = r.json()
    assert body["target"] == "8.8.8.8"
    assert body["verdict"] == "unknown"
    assert all(e["status"] == "not_configured" for e in body["evidence"])


def test_scoring_prefers_malicious_signal():
    ev = [
        Evidence("AbuseIPDB", "ok", "x", "malicious", 60),
        Evidence("Shodan", "ok", "y", "suspicious", 20),
        Evidence("VirusTotal", "unavailable", "z"),
    ]
    s = score_evidence(ev)
    assert s["threatLevel"] == "CRITICAL"
    assert s["verdict"] == "malicious"
    assert s["sourcesAnswered"] == 2


@pytest.mark.asyncio
async def test_chat_with_key_calls_gemini(async_client, monkeypatch):
    import httpx

    captured = {}

    async def fake_post(self, url, json=None, headers=None, **kw):
        captured["url"], captured["body"], captured["headers"] = url, json, headers
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "Block it at the edge."}]}}]},
            request=httpx.Request("POST", url),
        )

    class FakeClient(httpx.AsyncClient):
        post = fake_post

    import app.agents.copilot as copilot_mod

    monkeypatch.setattr(get_settings(), "GEMINI_API_KEY", "test-key-123")
    monkeypatch.setattr(copilot_mod.httpx, "AsyncClient", FakeClient)
    r = await async_client.post(
        "/api/v1/copilot/chat",
        json={"messages": [{"role": "user", "content": "what now?"}], "context": {"target": "1.2.3.4"}, "model": "gemini-2.5-pro"},
    )
    assert r.status_code == 200
    assert r.json()["content"] == "Block it at the edge."
    assert "gemini-2.5-pro:generateContent" in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "test-key-123"
    assert "1.2.3.4" in captured["body"]["contents"][-1]["parts"][0]["text"]
