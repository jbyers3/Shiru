"""Model providers. Shiru is model-agnostic: anything that turns a prompt into text works.

Real providers use only the standard library, so Shiru has no required
dependencies. The mock provider is deterministic and needs no API key, which
makes it the default for demos and tests.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Callable, Protocol


class ProviderError(RuntimeError):
    pass


class Provider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> str: ...


def _post_json(url: str, headers: dict[str, str], body: dict, timeout: int = 60) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"content-type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # network, HTTP, or decode failure
        raise ProviderError(f"provider request failed: {exc}") from exc


class AnthropicProvider:
    def __init__(self, model: str | None = None, api_key: str | None = None, max_tokens: int = 2000):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ProviderError("ANTHROPIC_API_KEY is not set")
        self.model = model or os.environ.get("SHIRU_MODEL", "claude-sonnet-5-5")
        self.max_tokens = max_tokens
        self.name = f"anthropic:{self.model}"

    def complete(self, system: str, user: str) -> str:
        data = _post_json(
            "https://api.anthropic.com/v1/messages",
            {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
            {
                "model": self.model,
                "max_tokens": self.max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        try:
            return "".join(block["text"] for block in data["content"] if block.get("type") == "text")
        except (KeyError, TypeError) as exc:
            raise ProviderError(f"unexpected Anthropic response: {data}") from exc


class OpenAIProvider:
    def __init__(self, model: str | None = None, api_key: str | None = None):
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY")
        if not self.api_key:
            raise ProviderError("OPENAI_API_KEY is not set")
        self.model = model or os.environ.get("SHIRU_MODEL", "gpt-4o")
        self.name = f"openai:{self.model}"

    def complete(self, system: str, user: str) -> str:
        data = _post_json(
            "https://api.openai.com/v1/chat/completions",
            {"authorization": f"Bearer {self.api_key}"},
            {
                "model": self.model,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
        )
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"unexpected OpenAI response: {data}") from exc


# (keywords, cause, next steps) used by the offline mock provider. A keyword
# matches at the start of a word, so "block" finds "blocked_sessions" but
# "lock" does not fire on "clock".
_RULES: list[tuple[tuple[str, ...], str, list[str]]] = [
    (("block", "lock", "deadlock"),
     "Lock contention from a long-running or uncommitted transaction",
     ["Find the head blocker and the statement it is running",
      "Check whether the blocking session belongs to a batch job or a user"]),
    (("long_running", "expensive_query", "slow_query"),
     "An expensive or long-running query is consuming database resources",
     ["Find the query by its hash and pull its current plan",
      "Check whether it is blocking other sessions or starving CPU"]),
    (("cpu",),
     "CPU saturation from an expensive query or a plan regression",
     ["Pull the top queries by CPU for the window",
      "Compare current plans against the last known good plan"]),
    (("page_life", "page life", "memory", "buffer"),
     "Memory pressure evicting the buffer pool",
     ["Check page life expectancy trend and memory grants pending",
      "Look for a large scan or new workload competing for memory"]),
    (("failover", "replica", "synchron", "redo", "send_queue"),
     "Availability Group replica lag or an unplanned failover",
     ["Check replica synchronization state and send/redo queues",
      "Confirm which replica is primary and when it changed"]),
    (("job", "batch", "etl"),
     "A batch or ETL job overlapping peak traffic",
     ["List jobs running during the window and their durations",
      "Compare against the job's normal schedule and runtime"]),
    (("disk", "storage", "io_", "read_latency", "write_latency"),
     "Storage latency slowing reads and writes",
     ["Check read/write latency per volume for the window",
      "Confirm whether backups or snapshots were running"]),
    (("deploy", "release", "change", "patch"),
     "A recent change introduced a regression",
     ["Diff behavior before and after the change time",
      "Ask the change owner whether a rollback is safe"]),
]


# A reading inside its normal range is not evidence of a problem, so the mock
# never cites it in support of a hypothesis. When the source reports a status
# (Miru does), that status decides; these ranges are the fallback.
# (metric fragment, "is normal" test)
_NORMAL_RANGES: list[tuple[str, Callable[[float], bool]]] = [
    ("cpu", lambda v: v < 80),
    ("page_life", lambda v: v >= 300),
    ("blocked_sessions", lambda v: v == 0),
    ("memory_grants_pending", lambda v: v == 0),
]
_READING = re.compile(r"=\s*(-?\d+(?:\.\d+)?)(?=\s|$)")
_STATUS = re.compile(r"\((healthy|warning|critical|unknown)\)")
# Abnormal readings about these are risks to flag, not causes of the incident.
_RISK_KEYS = ("certificate", "rotation", "expir")


def _mentions(line: str, keys: tuple[str, ...]) -> bool:
    lowered = line.lower()
    return any(re.search(r"(?<![a-z0-9])" + re.escape(k), lowered) for k in keys)


def _is_normal_reading(line: str) -> bool:
    status = _STATUS.search(line.lower())
    if status:
        return status.group(1) == "healthy"
    match = _READING.search(line)
    if not match:
        return False
    value, lowered = float(match.group(1)), line.lower()
    return any(fragment in lowered and is_normal(value) for fragment, is_normal in _NORMAL_RANGES)


class MockProvider:
    """Deterministic, offline stand-in for a model. Useful for demos and tests."""

    name = "mock"

    def complete(self, system: str, user: str) -> str:
        lines = user.splitlines()
        evidence_lines = [l[2:] for l in lines if l.startswith("- ") and "(none" not in l]
        lowered = user.lower()
        hypotheses = []
        for keys, cause, steps in _RULES:
            hits = [l for l in evidence_lines if _mentions(l, keys) and not _is_normal_reading(l)]
            if hits:
                hypotheses.append({
                    "cause": cause,
                    "evidence": hits[:4],
                    "confidence": round(min(0.9, 0.3 + 0.15 * len(hits)), 2),
                    "next_steps": steps,
                })

        in_maintenance = "maintenance windows:\n- (none scheduled)" not in lowered
        if in_maintenance:
            window = re.search(r"maintenance windows:\n- (.+)", user, re.I)
            hypotheses.append({
                "cause": "Expected impact from scheduled maintenance",
                "evidence": [window.group(1) if window else "maintenance window overlaps incident"],
                "confidence": 0.6,
                "next_steps": ["Confirm the maintenance owner and expected end time"],
            })

        if not hypotheses:
            classification = "noise"
        elif in_maintenance and len(hypotheses) == 1:
            classification = "maintenance"
        else:
            classification = "incident"

        at_risk = [l for l in evidence_lines if _mentions(l, _RISK_KEYS) and not _is_normal_reading(l)]

        return json.dumps({
            "classification": classification,
            "summary": f"Mock analysis found {len(hypotheses)} candidate cause(s).",
            "at_risk": at_risk,
            "hypotheses": hypotheses,
            "missing_context": [] if hypotheses else ["More signals are needed to form hypotheses"],
        })


def get_provider(name: str) -> Provider:
    name = name.lower()
    if name == "mock":
        return MockProvider()
    if name == "anthropic":
        return AnthropicProvider()
    if name == "openai":
        return OpenAIProvider()
    raise ProviderError(f"unknown provider '{name}' (use mock, anthropic, or openai)")
