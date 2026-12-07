"""Core data types for Zeus."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _text_list(value: Any, field_name: str) -> list[str]:
    """Accept a list of strings or a single string; never split a string into characters."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None and str(v).strip()]
    raise ValueError(f"incident field '{field_name}' must be a list of strings")


class Classification(str, Enum):
    INCIDENT = "incident"
    MAINTENANCE = "maintenance"
    NOISE = "noise"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, value: Any) -> "Classification":
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return cls.UNKNOWN


class Outcome(str, Enum):
    CONFIRMED = "confirmed"
    RULED_OUT = "ruled_out"
    INCONCLUSIVE = "inconclusive"


# Rank 0 is reserved for "none of the above": the engineer found a cause
# Zeus did not suggest. It is always available on every analysis.
NONE_OF_THE_ABOVE = 0


@dataclass
class Signal:
    source: str
    name: str
    value: Any
    unit: str | None = None
    timestamp: str | None = None
    resource: str | None = None
    status: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> "Signal":
        """Build a signal from Zeus or Montell field names.

        Montell signals use `metric` and `observed_at` and add `resource` and
        `status`; those map onto the Zeus fields. Unknown fields are ignored.
        """
        if not isinstance(data, dict):
            raise ValueError("each signal must be a JSON object")
        name = data.get("name") or data.get("metric")
        if not data.get("source") or not name:
            raise ValueError("each signal needs a 'source' and a 'name' (or 'metric')")
        if "value" not in data:
            raise ValueError(f"signal '{name}' is missing 'value'")

        def optional(*keys: str) -> str | None:
            for key in keys:
                if data.get(key) not in (None, ""):
                    return str(data[key])
            return None

        return cls(
            source=str(data["source"]),
            name=str(name),
            value=data["value"],
            unit=optional("unit"),
            timestamp=optional("timestamp", "observed_at"),
            resource=optional("resource"),
            status=optional("status"),
        )

    def render(self) -> str:
        target = f"{self.resource} " if self.resource else ""
        unit = f" {self.unit}" if self.unit else ""
        status = f" ({self.status})" if self.status else ""
        when = f" @ {self.timestamp}" if self.timestamp else ""
        return f"[{self.source}] {target}{self.name} = {self.value}{unit}{status}{when}"


@dataclass
class Incident:
    id: str
    app: str
    title: str
    severity: str = "unknown"
    opened_at: str = field(default_factory=utcnow)
    description: str = ""
    signals: list[Signal] = field(default_factory=list)
    recent_changes: list[str] = field(default_factory=list)
    maintenance_windows: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Incident":
        if not isinstance(data, dict):
            raise ValueError("an incident must be a JSON object")
        for key in ("id", "app", "title"):
            if not data.get(key):
                raise ValueError(f"incident is missing required field '{key}'")
        raw_signals = data.get("signals") or []
        if not isinstance(raw_signals, list):
            raise ValueError("incident field 'signals' must be a list")
        signals = [Signal.from_dict(s) for s in raw_signals]
        return cls(
            id=str(data["id"]),
            app=str(data["app"]),
            title=str(data["title"]),
            severity=str(data.get("severity", "unknown")),
            opened_at=str(data.get("opened_at") or utcnow()),
            description=str(data.get("description", "")),
            signals=signals,
            recent_changes=_text_list(data.get("recent_changes"), "recent_changes"),
            maintenance_windows=_text_list(data.get("maintenance_windows"), "maintenance_windows"),
            dependencies=_text_list(data.get("dependencies"), "dependencies"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Hypothesis:
    rank: int
    cause: str
    evidence: list[str]
    confidence: float
    next_steps: list[str] = field(default_factory=list)


@dataclass
class Analysis:
    incident_id: str
    classification: Classification
    summary: str
    hypotheses: list[Hypothesis]
    at_risk: list[str] = field(default_factory=list)
    missing_context: list[str] = field(default_factory=list)
    similar_events: list[str] = field(default_factory=list)
    model: str = "unknown"
    generated_at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["classification"] = self.classification.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Analysis":
        return cls(
            incident_id=data["incident_id"],
            classification=Classification.parse(data["classification"]),
            summary=data.get("summary", ""),
            hypotheses=[Hypothesis(**h) for h in data.get("hypotheses", [])],
            at_risk=data.get("at_risk", []),
            missing_context=data.get("missing_context", []),
            similar_events=data.get("similar_events", []),
            model=data.get("model", "unknown"),
            generated_at=data.get("generated_at", utcnow()),
        )

    def ranks(self) -> set[int]:
        return {h.rank for h in self.hypotheses}


@dataclass
class Attempt:
    incident_id: str
    hypothesis_rank: int
    user: str
    action: str
    result: str
    outcome: Outcome
    at: str = field(default_factory=utcnow)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["outcome"] = self.outcome.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Attempt":
        data = dict(data)
        data["outcome"] = Outcome(data["outcome"])
        return cls(**data)


@dataclass
class Disposition:
    incident_id: str
    app: str
    title: str
    root_cause: str
    resolution: str
    keywords: list[str]
    closed_by: str
    closed_at: str = field(default_factory=utcnow)

    def summary(self) -> str:
        return (
            f"{self.incident_id} ({self.app}): {self.title} -> root cause: "
            f"{self.root_cause}; resolved by: {self.resolution}"
        )
