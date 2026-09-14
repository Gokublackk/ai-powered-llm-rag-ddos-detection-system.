from __future__ import annotations

from abc import ABC, abstractmethod


class LLMAdapter(ABC):
    name: str = "base"

    @abstractmethod
    async def generate(self, prompt: str) -> str:
        """Return model text (expected to be JSON)."""
