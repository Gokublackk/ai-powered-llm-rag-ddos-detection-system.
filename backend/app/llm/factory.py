from __future__ import annotations

import httpx

from app.config import get_settings
from app.llm.anthropic_adapter import AnthropicAdapter
from app.llm.base_adapter import LLMAdapter
from app.llm.ollama_adapter import OllamaAdapter


async def ollama_available() -> bool:
    settings = get_settings()
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            response = await client.get(f"{settings.ollama_base_url.rstrip('/')}/api/tags")
            return response.status_code == 200
    except Exception:
        return False


async def resolve_adapter(ollama_is_available: bool | None = None) -> LLMAdapter | None:
    settings = get_settings()
    provider = (settings.llm_provider or "auto").lower()
    if provider == "retrieval":
        return None
    if provider == "ollama":
        return OllamaAdapter()
    if provider == "anthropic":
        return AnthropicAdapter()
    if provider == "auto":
        if ollama_is_available is None:
            ollama_is_available = await ollama_available()
        if ollama_is_available:
            return OllamaAdapter()
        if settings.anthropic_api_key:
            return AnthropicAdapter()
        return None
    return None
