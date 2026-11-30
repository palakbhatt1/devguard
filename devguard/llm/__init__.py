"""LLM Module for AI DevGuard."""

from devguard.llm.base import BaseLLMClient
from devguard.llm.provider import LLMUnavailableError, MockLLMClient, NullLLMClient, get_llm_client, is_offline_client
from devguard.llm.schemas import (
    CIFailureAnalysisResult,
    ErrorExplanationResult,
    SecretTriageResult,
)

__all__ = [
    "BaseLLMClient",
    "get_llm_client",
    "MockLLMClient",
    "NullLLMClient",
    "LLMUnavailableError",
    "is_offline_client",
    "SecretTriageResult",
    "ErrorExplanationResult",
    "CIFailureAnalysisResult",
]

