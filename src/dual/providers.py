"""AI providers for the contextual engine.

Every provider is reached over one of three wire protocols:

* openai    - POST {base}/chat/completions, Bearer key (Ollama, LM Studio,
              vLLM, llama.cpp, OpenAI, OpenRouter, Groq, Mistral, DeepSeek,
              xAI, Azure OpenAI v1 and any other OpenAI-compatible server)
* anthropic - POST {base}/messages, x-api-key (Claude)
* gemini    - POST {base}/models/{model}:generateContent, x-goog-api-key (Gemini)

The analyzer always builds an OpenAI-style body; `translate()` turns it into
the provider's request and `parse_reply()` returns the reply text. Adding a
provider is one `Provider(...)` line; a new protocol is one branch in each
function.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    kind: str  # local | cloud
    protocol: str = "openai"  # openai | anthropic | gemini
    base_url: str = ""
    default_model: str = ""
    needs_key: bool = False
    key_header: str = "Authorization"  # "Authorization" means "Bearer <key>"
    hint: str = ""


PROVIDERS: dict[str, Provider] = {p.id: p for p in (
    Provider("ollama", "Ollama (local)", "local", base_url="http://127.0.0.1:11434/v1", default_model="gemma4",
             hint="ollama pull gemma4"),
    Provider("lmstudio", "LM Studio (local)", "local", base_url="http://127.0.0.1:1234/v1",
             default_model="google/gemma-3-12b"),
    Provider("vllm", "vLLM (local / on-prem)", "local", base_url="http://127.0.0.1:8000/v1",
             default_model="google/gemma-3-27b-it"),
    Provider("llamacpp", "llama.cpp server (local)", "local", base_url="http://127.0.0.1:8080/v1",
             default_model="gemma"),
    Provider("openai", "OpenAI (ChatGPT)", "cloud", base_url="https://api.openai.com/v1",
             default_model="gpt-4.1-mini", needs_key=True),
    Provider("anthropic", "Anthropic (Claude)", "cloud", "anthropic", "https://api.anthropic.com/v1",
             "claude-sonnet-4-5", True, "x-api-key"),
    Provider("gemini", "Google (Gemini)", "cloud", "gemini", "https://generativelanguage.googleapis.com/v1beta",
             "gemini-2.5-flash", True, "x-goog-api-key"),
    Provider("openrouter", "OpenRouter", "cloud", base_url="https://openrouter.ai/api/v1",
             default_model="google/gemma-3-27b-it", needs_key=True),
    Provider("azure_openai", "Azure OpenAI", "cloud", base_url="https://<resource>.openai.azure.com/openai/v1",
             default_model="<deployment-name>", needs_key=True, key_header="api-key"),
    Provider("groq", "Groq", "cloud", base_url="https://api.groq.com/openai/v1",
             default_model="llama-3.3-70b-versatile", needs_key=True),
    Provider("mistral", "Mistral AI", "cloud", base_url="https://api.mistral.ai/v1",
             default_model="mistral-small-latest", needs_key=True),
    Provider("deepseek", "DeepSeek", "cloud", base_url="https://api.deepseek.com/v1",
             default_model="deepseek-chat", needs_key=True),
    Provider("xai", "xAI (Grok)", "cloud", base_url="https://api.x.ai/v1", default_model="grok-3-mini",
             needs_key=True),
    Provider("custom", "Other OpenAI-compatible endpoint", "custom"),
)}

DEFAULT_PROVIDER = "ollama"
ANTHROPIC_VERSION = "2023-06-01"


def get(provider_id: str | None) -> Provider:
    return PROVIDERS.get((provider_id or "").lower(), PROVIDERS["custom"])


def headers(p: Provider, api_key: str | None) -> dict[str, str]:
    out = {"Content-Type": "application/json"}
    if p.protocol == "anthropic":
        out["anthropic-version"] = ANTHROPIC_VERSION
    if api_key:
        if p.key_header == "Authorization":
            out["Authorization"] = f"Bearer {api_key}"
        else:
            out[p.key_header] = api_key
    if p.id == "openrouter":
        out["X-Title"] = "IAI ITC DLP"
    return out


def translate(p: Provider, base_url: str, body: dict, max_tokens: int = 4096) -> tuple[str, dict]:
    """(url, json body) for an OpenAI-style chat body."""
    base = base_url.rstrip("/")
    system = "\n\n".join(m["content"] for m in body["messages"] if m["role"] == "system")
    turns = [m for m in body["messages"] if m["role"] != "system"]
    json_mode = "response_format" in body
    if p.protocol == "anthropic":
        return f"{base}/messages", {
            "model": body["model"],
            "max_tokens": max_tokens,
            "temperature": body.get("temperature", 0),
            "system": system,
            "messages": [{"role": m["role"], "content": m["content"]} for m in turns],
        }
    if p.protocol == "gemini":
        model = body["model"].removeprefix("models/")
        out = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [
                {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
                for m in turns
            ],
            "generationConfig": {"temperature": body.get("temperature", 0), "maxOutputTokens": max_tokens},
        }
        if json_mode:
            out["generationConfig"]["responseMimeType"] = "application/json"
        return f"{base}/models/{model}:generateContent", out
    return f"{base}/chat/completions", body


def parse_reply(p: Provider, data: dict) -> str:
    if p.protocol == "anthropic":
        return "".join(part.get("text", "") for part in data["content"] if part.get("type", "text") == "text")
    if p.protocol == "gemini":
        parts = data["candidates"][0]["content"]["parts"]
        return "".join(part.get("text", "") for part in parts)
    return data["choices"][0]["message"]["content"] or ""


async def list_models(p: Provider, base_url: str, api_key: str | None, timeout: float = 15.0) -> list[str]:
    """Model ids the endpoint offers (for the dashboard dropdown)."""
    base = base_url.rstrip("/")
    async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
        resp = await client.get(f"{base}/models", headers=headers(p, api_key))
        resp.raise_for_status()
        data = resp.json()
    if p.protocol == "gemini":
        return sorted(
            m["name"].removeprefix("models/") for m in data.get("models", [])
            if "generateContent" in m.get("supportedGenerationMethods", ["generateContent"])
        )
    items = data.get("data", data.get("models", [])) if isinstance(data, dict) else data
    return sorted({str(m.get("id") or m.get("name")) for m in items if isinstance(m, dict)} - {"None"})
