"""AI Provider abstraction for security governance."""

from dataclasses import dataclass
from typing import Protocol


class AIProvider(Protocol):
    """Interface for AI assistance providers."""

    async def complete(self, prompt: str, system_prompt: str | None = None) -> str:
        """Generate AI response for a given prompt."""
        ...


@dataclass
class MockAIProvider:
    """Mock AI provider for testing and local development."""

    def __init__(self, response_text: str = "AI assistance unavailable in this mode."):
        self.response_text = response_text

    async def complete(self, prompt: str, system_prompt: str | None = None) -> str:
        return f"[MOCK AI]: {self.response_text}"


def get_ai_provider(provider_type: str, api_key: str | None = None) -> AIProvider:
    """Factory function to get the configured AI provider."""
    if provider_type == "mock":
        return MockAIProvider()
    # Placeholder for actual providers like OpenAI, etc.
    raise ValueError(f"Unknown AI provider: {provider_type}")
