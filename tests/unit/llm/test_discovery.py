"""Dynamic provider model discovery tests (zero static model lists, no litellm import)."""
from __future__ import annotations

import subprocess
import sys

import httpx
import pytest

from autopwn.llm import LLMError
from autopwn.llm.discovery import discover_models


def _client_for(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_discovery_never_imports_litellm():
    code = "import sys, autopwn.llm.discovery; sys.exit('litellm' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_openai_discovers_chat_models_and_skips_non_chat():
    def handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "https://api.openai.com/v1/models"
        assert req.headers["authorization"] == "Bearer sk-openai-test-123456"
        return httpx.Response(200, json={
            "data": [
                {"id": "gpt-4.1"},
                {"id": "o3-mini"},
                {"id": "whisper-1"},
                {"id": "text-embedding-3-large"},
                {"id": "tts-1"},
                {"id": "dall-e-3"},
                {"id": "omni-moderation-latest"},
            ]
        })

    models = discover_models("openai", api_key="sk-openai-test-123456", client=_client_for(handler))
    assert [m.id for m in models] == ["openai/gpt-4.1", "openai/o3-mini"]


def test_anthropic_uses_x_api_key_and_version_header():
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "api.anthropic.com" and req.url.path == "/v1/models"
        assert req.headers["x-api-key"] == "sk-ant-test-123456"
        assert req.headers["anthropic-version"] == "2023-06-01"
        return httpx.Response(200, json={
            "data": [
                {"id": "claude-sonnet-4-5-20250929", "display_name": "Claude Sonnet 4.5"},
                {"id": "claude-opus-4-1-20250805"},
            ]
        })

    models = discover_models("anthropic", api_key="sk-ant-test-123456", client=_client_for(handler))
    assert [m.id for m in models] == [
        "anthropic/claude-opus-4-1-20250805",
        "anthropic/claude-sonnet-4-5-20250929",
    ]
    assert all(m.tools is True for m in models)


def test_gemini_sends_key_in_header_and_filters_generate_content():
    def handler(req: httpx.Request) -> httpx.Response:
        assert "AIza" not in str(req.url)  # never put key in query string
        assert req.headers["x-goog-api-key"] == "AIzaSyTestKey1234567890"
        return httpx.Response(200, json={
            "models": [
                {
                    "name": "models/gemini-2.5-pro",
                    "supportedGenerationMethods": ["generateContent", "countTokens"],
                    "inputTokenLimit": 1048576,
                },
                {
                    "name": "models/text-embedding-004",
                    "supportedGenerationMethods": ["embedContent"],
                    "inputTokenLimit": 2048,
                },
            ]
        })

    models = discover_models("gemini", api_key="AIzaSyTestKey1234567890", client=_client_for(handler))
    assert len(models) == 1
    assert models[0].id == "gemini/gemini-2.5-pro"
    assert models[0].context == 1048576
    assert models[0].tools is True


def test_openrouter_extracts_context_tools_and_pricing():
    def handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "https://openrouter.ai/api/v1/models"
        assert req.headers["authorization"] == "Bearer sk-or-test-123456"
        return httpx.Response(200, json={
            "data": [
                {
                    "id": "anthropic/claude-sonnet-4",
                    "context_length": 200000,
                    "supported_parameters": ["tools", "temperature"],
                    "pricing": {"prompt": "0.000003", "completion": "0.000015"},
                },
                {
                    "id": "meta-llama/llama-3-base",
                    "context_length": 8192,
                    "supported_parameters": ["temperature"],
                    "pricing": {"prompt": "0", "completion": "0"},
                },
            ]
        })

    models = discover_models("openrouter", api_key="sk-or-test-123456", client=_client_for(handler))
    by_id = {m.id: m for m in models}
    assert by_id["openrouter/anthropic/claude-sonnet-4"].context == 200000
    assert by_id["openrouter/anthropic/claude-sonnet-4"].tools is True
    assert by_id["openrouter/anthropic/claude-sonnet-4"].price_in == 3.0
    assert by_id["openrouter/anthropic/claude-sonnet-4"].price_out == 15.0
    assert by_id["openrouter/meta-llama/llama-3-base"].tools is False


def test_openrouter_filters_non_text_output_modalities():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "data": [
                {
                    "id": "google/lyria-3-clip-preview",
                    "architecture": {"output_modalities": ["audio"]},
                    "supported_parameters": [],
                },
                {
                    "id": "openai/image-gen",
                    "architecture": {"output_modalities": ["image"]},
                    "supported_parameters": [],
                },
                {
                    "id": "nvidia/nemotron-3-ultra-550b-a55b:free",
                    "architecture": {"output_modalities": ["text"]},
                    "supported_parameters": ["tools"],
                },
                {
                    "id": "google/gemini-2.5-flash",
                    "architecture": {"output_modalities": ["text", "image"]},
                    "supported_parameters": ["tools"],
                },
                {
                    "id": "openrouter/free",
                    "supported_parameters": ["tools"],
                },
            ]
        })

    models = discover_models("openrouter", api_key="sk-or-test-123456", client=_client_for(handler))
    ids = [m.id for m in models]
    assert "openrouter/google/lyria-3-clip-preview" not in ids
    assert "openrouter/openai/image-gen" not in ids
    assert ids == [
        "openrouter/google/gemini-2.5-flash",
        "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
        "openrouter/openrouter/free",
    ]


def test_groq_mistral_deepseek_xai_together_parsers():
    payloads = {
        "groq": ("https://api.groq.com/openai/v1/models", {"data": [{"id": "llama-3.3-70b-versatile", "active": True, "context_window": 131072}, {"id": "whisper-large-v3", "active": True}]}),
        "mistral": ("https://api.mistral.ai/v1/models", {"data": [{"id": "mistral-large-latest", "max_context_length": 128000, "capabilities": {"completion_chat": True, "function_calling": True}}, {"id": "mistral-embed", "capabilities": {"completion_chat": False}}]}),
        "deepseek": ("https://api.deepseek.com/models", {"data": [{"id": "deepseek-chat"}, {"id": "deepseek-reasoner"}]}),
        "xai": ("https://api.x.ai/v1/models", {"data": [{"id": "grok-3"}]}),
        "together_ai": ("https://api.together.xyz/v1/models", [{"id": "meta-llama/Llama-3.3-70B-Instruct", "type": "chat", "context_length": 131072}, {"id": "BAAI/bge-large", "type": "embedding"}]),
    }
    for pid, (expected_url, body) in payloads.items():
        def handler(req: httpx.Request, url=expected_url, resp=body) -> httpx.Response:
            assert str(req.url) == url
            return httpx.Response(200, json=resp)
        found = discover_models(pid, api_key="sk-test-key-123456", client=_client_for(handler))
        assert found, f"no models parsed for {pid}"
        assert all(m.id.startswith(f"{pid}/") for m in found)


def test_ollama_and_openai_compatible_use_custom_api_base(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.60", port or 443))],
    )

    def ollama_handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "http://192.168.1.50:11434/api/tags"
        return httpx.Response(200, json={"models": [{"name": "qwen2.5:14b"}, {"name": "llama3.2:latest"}]})

    ollama = discover_models("ollama_chat", api_base="http://192.168.1.50:11434/", client=_client_for(ollama_handler))
    assert [m.id for m in ollama] == ["ollama_chat/llama3.2:latest", "ollama_chat/qwen2.5:14b"]

    def compat_handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "https://vllm.local/v1/models"
        assert req.headers["authorization"] == "Bearer sk-local-123456"
        return httpx.Response(200, json={"data": [{"id": "Qwen/Qwen2.5-Coder-32B"}]})

    compat = discover_models("openai_compatible", api_key="sk-local-123456", api_base="https://vllm.local/v1", client=_client_for(compat_handler))
    assert [m.id for m in compat] == ["openai_compatible/Qwen/Qwen2.5-Coder-32B"]


def test_discovery_errors_redact_keys_and_block_metadata_ssrf():
    def fail_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "Invalid key sk-secret-99999999"}})

    with pytest.raises(LLMError) as exc:
        discover_models("openai", api_key="sk-secret-99999999", client=_client_for(fail_handler))
    assert "sk-secret-99999999" not in str(exc.value)
    assert "401" in str(exc.value)

    with pytest.raises(LLMError):
        discover_models("openai", api_key="")

    with pytest.raises(LLMError):
        discover_models("openai_compatible", api_base="http://169.254.169.254/latest")


def test_discovery_blocks_dns_metadata_and_mapped_ipv6(monkeypatch):
    import socket

    ok_client = _client_for(lambda req: httpx.Response(200, json={"data": []}))

    for bad_base in (
        "http://[::ffff:169.254.169.254]/latest",
        "http://100.100.100.200/latest",
        "http://[fd00:ec2::254]/latest",
        "http://0.0.0.0/v1",
        "http://[fe80::1]/v1",
        "http://224.0.0.1/v1",
        "http://metadata.azure.internal/v1",
        "http://metadata-server/v1",
        "http://2852039166/v1",
        "http://0251.0376.0251.0376/v1",
        "http://0xa9fea9fe/v1",
        "http://169.254.43518/v1",
    ):
        with pytest.raises(LLMError):
            discover_models("openai_compatible", api_base=bad_base, client=ok_client)

    def fake_getaddrinfo(host, port, *a, **kw):
        if host == "rebind.evil.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port or 80))]
        raise socket.gaierror("not found")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(LLMError, match="metadata|not allowed"):
        discover_models("openai_compatible", api_base="https://rebind.evil.test/v1", client=ok_client)

    # Fail closed on DNS lookup error
    with pytest.raises(LLMError, match="resolve"):
        discover_models("openai_compatible", api_base="https://missing.invalid/v1", client=ok_client)


def test_discovery_caps_body_at_2mb():
    huge = b'{"data": ["' + b"a" * (2 * 1024 * 1024 + 1024) + b'"]}'
    client = _client_for(lambda req: httpx.Response(200, content=huge))
    with pytest.raises(LLMError, match="2 MB|too large|limit"):
        discover_models("openai", api_key="sk-test-12345678", client=client)
