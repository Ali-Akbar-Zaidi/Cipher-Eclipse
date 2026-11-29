"""OpenAI-compatible LLM providers (Gemini, Groq, OpenRouter, ...) against a fake server."""

from __future__ import annotations

import dataclasses
import json

import pytest
from aiohttp import web

from app import config
from app.llm import summary as summary_mod

ANSWER = {"headline": "h", "overall_risk": "low", "executive_summary": "s", "key_findings": [],
          "recommendations": [], "limitations": []}


def _reply(content, finish="stop", model="gemini-3.8-flash"):
    return web.json_response({"model": model, "choices": [
        {"message": {"role": "assistant", "content": content}, "finish_reason": finish}]})


@pytest.fixture
def provider(aiohttp_server, monkeypatch):
    seen = []
    behaviour = {"mode": "ok"}

    async def chat(request):
        body = await request.json()
        seen.append({"auth": request.headers.get("Authorization"), "body": body})
        mode = behaviour["mode"]
        if mode == "no_schema" and body["response_format"]["type"] == "json_schema":
            return web.json_response({"error": "response_format json_schema not supported"}, status=400)
        if mode == "busy_primary" and body["model"] == "gemini-3.8-flash":
            return web.json_response({"error": {"code": 503, "message": "high demand"}}, status=503)
        if mode in ("401", "429", "500"):
            return web.json_response({"error": mode}, status=int(mode))
        if mode == "length":
            return _reply('{"headline":', finish="length")
        if mode == "fenced":
            return _reply("```json\n" + json.dumps(ANSWER) + "\n```")
        return web.json_response({"choices": [{"message": {"content": json.dumps(ANSWER)},
                                               "finish_reason": "stop"}]}) if mode == "no_model_field" \
            else _reply(json.dumps(ANSWER), model=body["model"])

    app = web.Application()
    app.router.add_post("/v1/chat/completions", chat)

    async def start(fallbacks=()):
        server = await aiohttp_server(app)
        s = dataclasses.replace(config.settings, llm_provider="gemini", llm_api_key="free-key",
                                llm_model="gemini-3.8-flash",
                                llm_fallback_models=fallbacks, llm_base_url=str(server.make_url("/v1")))
        monkeypatch.setattr(summary_mod, "settings", s)
        return seen, behaviour

    return start


async def test_strict_schema_request_and_answer(provider):
    seen, _ = await provider()
    out, model = await summary_mod.call_llm({"domain": "example.com"})
    assert out == ANSWER and model == "gemini-3.8-flash"
    assert seen[0]["auth"] == "Bearer free-key"
    rf = seen[0]["body"]["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True
    assert rf["json_schema"]["schema"] == summary_mod.SUMMARY_SCHEMA
    assert [m["role"] for m in seen[0]["body"]["messages"]] == ["system", "user"]


async def test_falls_back_to_json_mode_when_schema_unsupported(provider):
    seen, behaviour = await provider()
    behaviour["mode"] = "no_schema"
    out, _ = await summary_mod.call_llm({"domain": "example.com"})
    assert out == ANSWER and len(seen) == 2
    assert seen[1]["body"]["response_format"] == {"type": "json_object"}
    assert "JSON schema" in seen[1]["body"]["messages"][0]["content"]


async def test_code_fenced_json_is_accepted(provider):
    _, behaviour = await provider()
    behaviour["mode"] = "fenced"
    out, _ = await summary_mod.call_llm({})
    assert out == ANSWER


@pytest.mark.parametrize("mode, message", [("401", "key rejected"), ("429", "rate limited"),
                                           ("500", "HTTP 500"), ("length", "truncated")])
async def test_errors_become_llm_unavailable(provider, mode, message):
    _, behaviour = await provider()
    behaviour["mode"] = mode
    with pytest.raises(summary_mod.LLMUnavailable, match=message):
        await summary_mod.call_llm({})


def test_provider_presets(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    s = config.Settings()
    assert s.llm_provider == "groq" and s.llm_base_url == "https://api.groq.com/openai/v1"
    assert s.llm_model == "openai/gpt-oss-120b"
    monkeypatch.setenv("LLM_PROVIDER", "nonsense")
    assert config.Settings().llm_provider == "anthropic"
    monkeypatch.delenv("LLM_PROVIDER")
    assert config.Settings().llm_model == "claude-opus-5-5"


async def test_openrouter_needs_a_model(monkeypatch):
    s = dataclasses.replace(config.settings, llm_provider="openrouter", llm_api_key="k", llm_model="",
                            llm_base_url="https://openrouter.ai/api/v1")
    monkeypatch.setattr(summary_mod, "settings", s)
    with pytest.raises(summary_mod.LLMUnavailable, match="set LLM_MODEL"):
        await summary_mod.call_llm({})


async def test_busy_model_hands_over_to_fallback(provider):
    seen, behaviour = await provider(fallbacks=("gemini-3.5-flash-lite",))
    behaviour["mode"] = "busy_primary"
    out, model = await summary_mod.call_llm({})
    assert out == ANSWER and model == "gemini-3.5-flash-lite"
    assert [x["body"]["model"] for x in seen] == ["gemini-3.8-flash", "gemini-3.5-flash-lite"]


async def test_answering_model_is_reported_when_provider_omits_it(provider):
    _, behaviour = await provider(fallbacks=("gemini-3.5-flash-lite",))
    behaviour["mode"] = "no_model_field"
    _, model = await summary_mod.call_llm({})
    assert model == "gemini-3.8-flash"


async def test_all_models_rate_limited(provider):
    seen, behaviour = await provider(fallbacks=("gemini-3.5-flash-lite",))
    behaviour["mode"] = "429"
    with pytest.raises(summary_mod.LLMUnavailable, match="rate limited"):
        await summary_mod.call_llm({})
    assert len(seen) == 2


def test_gemini_has_default_fallbacks(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.delenv("LLM_FALLBACK_MODELS", raising=False)
    assert config.Settings().llm_fallback_models == config.LLM_FALLBACKS["gemini"]
    monkeypatch.setenv("LLM_FALLBACK_MODELS", "a, b,")
    assert config.Settings().llm_fallback_models == ("a", "b")


def test_load_dotenv_fills_missing_vars_only(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\nLLM_PROVIDER=gemini\nexport LLM_MODEL='m1'\nLOG_LEVEL=DEBUG\nnot a line\n")
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    import sys
    monkeypatch.delitem(sys.modules, "pytest")       # the loader is a no-op under pytest
    try:
        config.load_dotenv(env)
    finally:
        sys.modules["pytest"] = pytest
    import os
    assert os.environ["LLM_PROVIDER"] == "gemini" and os.environ["LLM_MODEL"] == "m1"
    assert os.environ["LOG_LEVEL"] == "INFO"            # real environment wins
    monkeypatch.delenv("LLM_PROVIDER")
    monkeypatch.delenv("LLM_MODEL")
