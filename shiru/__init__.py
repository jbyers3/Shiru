"""Shiru: evidence-first incident reasoning. Shiru advises. Engineers decide."""

from .engine import AnalysisError, Shiru, parse_analysis
from .models import Analysis, Attempt, Classification, Disposition, Hypothesis, Incident, Outcome, Signal
from .providers import AnthropicProvider, MockProvider, OpenAIProvider, get_provider
from .workspace import GuardrailError, PermissionDenied, RationExceeded, Workspace

__version__ = "0.4.0"

__all__ = [
    "Analysis", "AnalysisError", "AnthropicProvider", "Attempt", "Classification", "Disposition",
    "GuardrailError", "Hypothesis", "Incident", "MockProvider", "OpenAIProvider", "Outcome",
    "PermissionDenied", "RationExceeded", "Signal", "Workspace", "Shiru", "get_provider", "parse_analysis",
]
