"""Read live signals from a Montell backend and shape them into a Zeus incident.

Montell observes. Zeus reasons. Engineers decide.

Zeus only reads from Montell; it never writes back. Requests to a Montell
deployed on AWS are SigV4-signed with the caller's own AWS credentials, so
access is governed by IAM (execute-api:Invoke on the two GET routes).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from .models import Incident, Signal


class MontellError(RuntimeError):
    pass


ABNORMAL = ("critical", "warning")
_STATUS_ORDER = {"critical": 0, "warning": 1, "unknown": 2, "healthy": 3}


class MontellClient:
    """Read-only client for Montell's /api/signals and /api/collectors."""

    def __init__(self, base_url: str | None, *, sign: bool = True, region: str | None = None, timeout: float = 20):
        if not base_url:
            raise MontellError(
                "no Montell URL: set MONTELL_API_URL or pass --montell-url "
                "(the ApiUrl output of your Montell stack)"
            )
        self.base_url = base_url.rstrip("/")
        self.sign = sign
        self.timeout = timeout
        self.region = region
        if sign and not self.region:
            from .aws import default_region, region_from_url

            self.region = region_from_url(self.base_url) or default_region()
            if not self.region:
                raise MontellError("could not tell which AWS region Montell is in; pass --montell-region")

    def _get(self, path: str) -> Any:
        url = self.base_url + path
        headers = {"accept": "application/json"}
        if self.sign:
            from .aws import AWSError, signed_headers

            try:
                headers = signed_headers("GET", url, self.region)
            except AWSError as exc:
                raise MontellError(str(exc)) from exc
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                raise MontellError(
                    "Montell refused the request (HTTP 403). Unsigned requests are always refused; "
                    "signed ones need execute-api:Invoke on this API for your AWS identity."
                ) from exc
            raise MontellError(f"Montell returned HTTP {exc.code} for {path}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise MontellError(f"could not reach Montell at {self.base_url}: {exc}") from exc
        try:
            return json.loads(body)
        except ValueError as exc:
            raise MontellError(f"Montell's {path} response was not JSON") from exc

    def signals(self) -> list[dict[str, Any]]:
        data = self._get("/api/signals")
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise MontellError("Montell's /api/signals response was not a list of signals")
        return data

    def collectors(self) -> dict[str, Any]:
        data = self._get("/api/collectors")
        if not isinstance(data, dict):
            raise MontellError("Montell's /api/collectors response was not an object")
        return data


def _app(row: dict[str, Any]) -> str:
    return str(row.get("application") or "default")


def _status(row: dict[str, Any]) -> str:
    status = str(row.get("status") or "unknown").lower()
    return status if status in _STATUS_ORDER else "unknown"


def summarize(signals: Iterable[dict[str, Any]]) -> dict[str, Counter]:
    """Status counts per application, e.g. {"demo-commerce": Counter({"warning": 7, ...})}."""
    summary: dict[str, Counter] = {}
    for row in signals:
        summary.setdefault(_app(row), Counter())[_status(row)] += 1
    return dict(sorted(summary.items()))


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-.")[:80] or "app"


def incident_from_signals(
    signals: list[dict[str, Any]],
    app: str | None = None,
    *,
    incident_id: str | None = None,
    changes: Iterable[str] = (),
    maintenance: Iterable[str] = (),
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> Incident:
    """One application's latest Montell readings as a Zeus incident.

    Montell's status decides what is abnormal. Warning and critical readings
    come first so they survive Zeus's context limit; healthy readings are kept
    as context, because a normal reading is evidence against some causes.
    """
    if not signals:
        raise MontellError("Montell has no signals yet; wait for its next collection run")
    apps = sorted({_app(row) for row in signals})
    if app is None:
        if len(apps) > 1:
            raise MontellError("Montell has signals for several applications; choose one with --app: " + ", ".join(apps))
        app = apps[0]
    rows = [row for row in signals if _app(row) == app]
    if not rows:
        raise MontellError(f"Montell has no signals for application '{app}' (it has: {', '.join(apps)})")

    rows.sort(key=lambda r: (_STATUS_ORDER[_status(r)], str(r.get("source")), str(r.get("resource")), str(r.get("metric"))))
    counts = Counter(_status(row) for row in rows)
    abnormal = counts["critical"] + counts["warning"]
    if not abnormal:
        raise MontellError(f"all {len(rows)} Montell signals for {app} are healthy; nothing to analyze")

    stamp = now().astimezone(timezone.utc)
    parts = [f"{counts[s]} {s}" for s in ABNORMAL if counts[s]]
    return Incident(
        id=incident_id or f"MON-{_slug(app)}-{stamp:%Y%m%d-%H%M}",
        app=app,
        title=f"{app}: {' and '.join(parts)} signal{'s' if abnormal > 1 else ''} in Montell",
        severity="high" if counts["critical"] else "medium",
        opened_at=stamp.isoformat(timespec="seconds"),
        description=(
            f"Opened from Montell's latest readings for {app}. Statuses come from Montell's collectors. "
            f"Healthy readings ({counts['healthy']}) are included as context."
        ),
        signals=[Signal.from_dict(row) for row in rows],
        recent_changes=[c for c in changes if c.strip()],
        maintenance_windows=[m for m in maintenance if m.strip()],
    )
