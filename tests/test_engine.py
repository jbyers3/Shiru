import json
from pathlib import Path

import pytest

from shiru.context import ContextLimits, build_context
from shiru.engine import AnalysisError, Shiru, parse_analysis
from shiru.models import Classification, Incident, Signal
from shiru.providers import MockProvider
from shiru.redact import redact

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "incident_blocking.json"


def _incident(**overrides):
    data = {
        "id": "INC-1",
        "app": "payments",
        "title": "Checkout slow",
        "signals": [{"source": "sql", "name": "blocked_sessions", "value": 12}],
    }
    data.update(overrides)
    return Incident.from_dict(data)


def test_parse_ranks_by_confidence_and_drops_unsupported_hypotheses():
    raw = json.dumps({
        "classification": "incident",
        "summary": "s",
        "hypotheses": [
            {"cause": "low", "evidence": ["a"], "confidence": 0.2},
            {"cause": "no evidence", "evidence": [], "confidence": 0.99},
            {"cause": "high", "evidence": ["b"], "confidence": 0.8},
        ],
    })
    analysis = parse_analysis(raw, "INC-1", "test")
    assert [h.cause for h in analysis.hypotheses] == ["high", "low"]
    assert [h.rank for h in analysis.hypotheses] == [1, 2]


def test_parse_handles_code_fences_and_clamps_confidence():
    raw = "Here you go:\n```json\n" + json.dumps({
        "classification": "MAINTENANCE",
        "hypotheses": [{"cause": "c", "evidence": "single string", "confidence": 7}],
    }) + "\n```"
    analysis = parse_analysis(raw, "INC-1", "test")
    assert analysis.classification is Classification.MAINTENANCE
    assert analysis.hypotheses[0].confidence == 1.0
    assert analysis.hypotheses[0].evidence == ["single string"]


def test_parse_rejects_non_json():
    with pytest.raises(AnalysisError):
        parse_analysis("I think it's the database.", "INC-1", "test")


def test_unknown_classification_falls_back():
    raw = json.dumps({"classification": "catastrophe", "hypotheses": []})
    assert parse_analysis(raw, "INC-1", "t").classification is Classification.UNKNOWN


def test_redact_strips_secrets_and_personal_data():
    text = (
        "conn password=hunter2 user jb@example.com host 10.0.0.5 "
        "key AKIAABCDEFGHIJKLMNOP auth Bearer abcdefghijklmnopqrstuvwxyz"
    )
    cleaned = redact(text)
    for leaked in ("hunter2", "jb@example.com", "10.0.0.5", "AKIAABCDEFGHIJKLMNOP", "abcdefghijklmnop"):
        assert leaked not in cleaned


def test_context_is_bounded_and_redacted():
    incident = _incident(
        description="contact ops@example.com",
        signals=[{"source": "s", "name": f"sig{i}", "value": i} for i in range(100)],
    )
    text = build_context(incident, [], ContextLimits(max_signals=5))
    assert "sig4" in text and "sig5" not in text
    assert "95 more signals omitted" in text
    assert "ops@example.com" not in text


def test_mock_provider_end_to_end():
    analysis = Shiru(MockProvider()).analyze(_incident())
    assert analysis.classification is Classification.INCIDENT
    assert analysis.hypotheses[0].cause.startswith("Lock contention")
    assert all(h.evidence for h in analysis.hypotheses)


def test_mock_provider_classifies_noise_without_signals():
    analysis = Shiru(MockProvider()).analyze(_incident(signals=[]))
    assert analysis.classification is Classification.NOISE
    assert analysis.hypotheses == []

def test_malformed_hypothesis_container():
    with pytest.raises(AnalysisError, match="array"):
        parse_analysis('{"hypotheses": {"cause": "bad"}}', "INC-1", "test")


def test_nonfinite_confidence_and_nontext_evidence():
    raw = '{"hypotheses": [{"cause":"bad","evidence":[null,1],"confidence":1}, {"cause":"ok","evidence":["signal"],"confidence":NaN}]}'
    analysis = parse_analysis(raw, "INC-1", "test")
    assert len(analysis.hypotheses) == 1
    assert analysis.hypotheses[0].confidence == 0


def test_additional_token_redaction():
    values = ["AIza" + "a" * 35, "ya29.exampletoken", "xoxb-example-token", "ghp_" + "a" * 30, "postgres://demo:secret@host/db"]
    cleaned = redact(" ".join(values))
    assert all(value not in cleaned for value in values)


def test_mock_does_not_cite_normal_readings_as_evidence():
    analysis = Shiru(MockProvider()).analyze(Incident.from_dict(json.loads(EXAMPLE.read_text())))
    causes = [h.cause for h in analysis.hypotheses]
    assert causes[0].startswith("Lock contention")
    assert any("ETL" in c for c in causes)
    cited = " ".join(e for h in analysis.hypotheses for e in h.evidence)
    # CPU at 38%, healthy page life expectancy, and app endpoint latency are not
    # evidence of CPU saturation, memory pressure, or slow storage.
    for normal in ("cpu_percent", "page_life_expectancy", "submit_endpoint_p99_latency"):
        assert normal not in cited


def test_mock_cites_abnormal_readings():
    hot = _incident(signals=[{"source": "sql", "name": "cpu_percent", "value": 97, "unit": "%"}])
    assert Shiru(MockProvider()).analyze(hot).hypotheses[0].cause.startswith("CPU saturation")
    calm = _incident(signals=[{"source": "sql", "name": "blocked_sessions", "value": 0}])
    assert Shiru(MockProvider()).analyze(calm).hypotheses == []


def test_miru_style_signal_is_accepted():
    incident = _incident(signals=[{
        "source": "dynatrace", "application": "demo", "resource": "demo-api", "metric": "response_p95",
        "value": 820, "unit": "ms", "status": "warning", "observed_at": "2026-12-07T15:00:00Z",
    }])
    signal = incident.signals[0]
    assert (signal.name, signal.resource, signal.status, signal.timestamp) == (
        "response_p95", "demo-api", "warning", "2026-12-07T15:00:00Z")
    assert signal.render() == "[dynatrace] demo-api response_p95 = 820 ms (warning) @ 2026-12-07T15:00:00Z"


def test_bad_signal_shapes_raise_clear_errors():
    with pytest.raises(ValueError, match="source"):
        _incident(signals=[{"name": "x", "value": 1}])
    with pytest.raises(ValueError, match="missing 'value'"):
        _incident(signals=[{"source": "s", "name": "x"}])
    with pytest.raises(ValueError, match="must be a list"):
        _incident(signals={"source": "s"})
    with pytest.raises(ValueError, match="JSON object"):
        Incident.from_dict(["not", "an", "incident"])


def test_single_string_list_fields_are_not_split_into_characters():
    incident = _incident(recent_changes="CHG-1: deploy", maintenance_windows="", dependencies=["db", None])
    assert incident.recent_changes == ["CHG-1: deploy"]
    assert incident.maintenance_windows == []
    assert incident.dependencies == ["db"]
    with pytest.raises(ValueError, match="recent_changes"):
        _incident(recent_changes={"id": "CHG-1"})
