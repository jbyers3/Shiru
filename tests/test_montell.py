import json
import threading
from pathlib import Path
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zeus import aws
from zeus.cli import main
from zeus.engine import Zeus
from zeus.montell import MontellClient, MontellError, incident_from_signals, summarize
from zeus.providers import MockProvider
from zeus.workspace import _safe_id

# Shape of Montell's /api/signals rows (its demo collector, plus one other app).
ROWS = [
    {"source": s, "application": "demo-commerce", "resource": r, "metric": m, "value": v, "unit": u,
     "status": st, "observed_at": "2026-12-07T17:00:00+00:00"}
    for s, r, m, v, u, st in [
        ("CipherTrust", "demo-db", "encryption_status", "protected", "", "healthy"),
        ("TLS", "demo-api", "certificate_days_remaining", 18, "days", "warning"),
        ("CyberArk", "demo-service-account", "rotation_age", 42, "days", "warning"),
        ("Dynatrace", "demo-api", "response_p95", 820, "ms", "warning"),
        ("Dynatrace", "demo-api", "error_rate", 0.4, "%", "healthy"),
        ("CloudWatch", "demo-instance", "cpu_utilization", 71, "%", "warning"),
        ("CloudWatch", "demo-volume", "read_latency", 24, "ms", "warning"),
        ("SQL Server", "query-hash-demo-01", "expensive_query_cpu", 3100, "ms", "warning"),
        ("SQL Server", "query-hash-demo-02", "long_running_query", 95, "s", "critical"),
    ]
] + [{"source": "CloudWatch", "application": "payroll", "resource": "db", "metric": "cpu_utilization",
      "value": 12, "unit": "%", "status": "healthy", "observed_at": "2026-12-07T17:00:00+00:00"}]

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "incident_blocking.json"
FIXED_NOW = lambda: datetime(2026, 12, 7, 17, 4, tzinfo=timezone.utc)  # noqa: E731


# --- incident shaping -----------------------------------------------------------

def test_incident_from_one_application_orders_abnormal_first():
    incident = incident_from_signals(ROWS, "demo-commerce", now=FIXED_NOW, changes=["CHG-1: index rebuild moved to 10:00"])
    assert incident.id == "MON-demo-commerce-20261207-1704"
    assert incident.app == "demo-commerce" and incident.severity == "high"
    assert incident.title == "demo-commerce: 1 critical and 6 warning signals in Montell"
    assert [s.status for s in incident.signals][:2] == ["critical", "warning"]
    assert incident.signals[-1].status == "healthy"  # healthy readings stay as context
    assert all(s.resource for s in incident.signals)
    assert incident.recent_changes == ["CHG-1: index rebuild moved to 10:00"]
    assert _safe_id(incident.id) == incident.id


def test_incident_shaping_errors_say_what_to_do():
    with pytest.raises(MontellError, match="choose one with --app: demo-commerce, payroll"):
        incident_from_signals(ROWS)
    with pytest.raises(MontellError, match="no signals for application 'billing'"):
        incident_from_signals(ROWS, "billing")
    with pytest.raises(MontellError, match="are healthy; nothing to analyze"):
        incident_from_signals(ROWS, "payroll")
    with pytest.raises(MontellError, match="no signals yet"):
        incident_from_signals([])


def test_app_names_become_safe_incident_ids():
    rows = [{**ROWS[1], "application": "Loan Origination / east"}]
    incident = incident_from_signals(rows, now=FIXED_NOW)
    assert incident.id == "MON-Loan-Origination-east-20261207-1704"
    assert _safe_id(incident.id) == incident.id


def test_summarize_counts_statuses_per_application():
    summary = summarize(ROWS)
    assert list(summary) == ["demo-commerce", "payroll"]
    assert summary["demo-commerce"]["warning"] == 6 and summary["payroll"]["healthy"] == 1


def test_mock_trusts_montell_status_over_its_own_ranges():
    analysis = Zeus(MockProvider()).analyze(incident_from_signals(ROWS, "demo-commerce", now=FIXED_NOW))
    causes = [h.cause for h in analysis.hypotheses]
    assert causes[0].startswith("An expensive or long-running query")
    cpu = next(h for h in analysis.hypotheses if h.cause.startswith("CPU"))
    assert any("cpu_utilization = 71 %" in e for e in cpu.evidence)  # Montell says warning, so it counts
    assert any("certificate_days_remaining" in r for r in analysis.at_risk)
    assert not any("error_rate" in e for h in analysis.hypotheses for e in h.evidence)  # healthy


# --- client against a local HTTP server -------------------------------------------

class _Montell:
    def __init__(self, signals=ROWS, status=200, body=None):
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append({"path": self.path, "headers": dict(self.headers)})
                if status != 200:
                    self.send_error(status)
                    return
                if body is not None:
                    data = body
                elif self.path == "/v1/api/signals":
                    data = json.dumps(signals).encode()
                elif self.path == "/v1/api/collectors":
                    data = json.dumps({"mode": "demo", "collectors": [
                        {"source": "DemoCollector", "state": "ok", "count": len(signals), "checked_at": "now"}]}).encode()
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def montell():
    server = _Montell()
    yield server
    server.close()


def test_client_reads_signals_and_collectors(montell):
    client = MontellClient(montell.url + "/", sign=False)
    assert len(client.signals()) == len(ROWS)
    assert client.collectors()["mode"] == "demo"
    assert [r["path"] for r in montell.requests] == ["/v1/api/signals", "/v1/api/collectors"]
    assert "Authorization" not in montell.requests[0]["headers"]


@pytest.mark.parametrize("status,body,message", [
    (403, None, "HTTP 403"),
    (500, None, "HTTP 500"),
    (200, b"<html>not json</html>", "not JSON"),
    (200, b'{"not": "a list"}', "not a list"),
])
def test_client_errors_are_clear(status, body, message):
    server = _Montell(status=status, body=body)
    try:
        with pytest.raises(MontellError, match=message):
            MontellClient(server.url, sign=False).signals()
    finally:
        server.close()


def test_client_reports_unreachable_montell():
    with pytest.raises(MontellError, match="could not reach Montell"):
        MontellClient("http://127.0.0.1:9/v1", sign=False, timeout=2).signals()


def test_client_needs_a_url_and_a_region_for_signing():
    with pytest.raises(MontellError, match="MONTELL_API_URL"):
        MontellClient(None)
    assert MontellClient("https://abc123.execute-api.us-east-2.amazonaws.com/v1").region == "us-east-2"


def test_signed_requests_carry_sigv4_headers(montell, monkeypatch):
    pytest.importorskip("botocore")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "example-session-token")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    MontellClient(montell.url, sign=True, region="us-east-2").signals()
    headers = {k.lower(): v for k, v in montell.requests[0]["headers"].items()}
    assert headers["authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") and "/us-east-2/execute-api/aws4_request" in headers["authorization"]
    assert "x-amz-date" in headers and headers["x-amz-security-token"] == "example-session-token"


# --- AWS identity helpers ----------------------------------------------------------

@pytest.mark.parametrize("arn,name", [
    ("arn:aws:iam::111122223333:user/jb", "jb"),
    ("arn:aws:iam::111122223333:user/ops/jb", "jb"),
    ("arn:aws:sts::111122223333:assumed-role/Admin/jb", "Admin/jb"),
    ("arn:aws:iam::111122223333:root", "root"),
])
def test_principal_name(arn, name):
    assert aws.principal_name(arn) == name


def test_region_from_url():
    assert aws.region_from_url("https://abc123.execute-api.us-east-2.amazonaws.com/v1") == "us-east-2"
    assert aws.region_from_url("http://127.0.0.1:8080") is None


# --- CLI ----------------------------------------------------------------------------

def _cli(tmp_path, montell, *args):
    return main(["--home", str(tmp_path / "home"), *args[:1], "--montell-url", montell.url, "--montell-unsigned", *args[1:]])


def test_cli_status_dry_run_and_analyze(tmp_path, montell, capsys):
    assert _cli(tmp_path, montell, "montell-status") == 0
    out = capsys.readouterr().out
    assert "demo-commerce" in out and "1 critical, 6 warning, 2 healthy" in out

    assert _cli(tmp_path, montell, "analyze", "--from-montell", "--app", "demo-commerce", "--user", "jb", "--dry-run") == 0
    out = capsys.readouterr().out
    assert "Nothing was analyzed" in out and "long_running_query = 95 s (critical)" in out

    assert _cli(tmp_path, montell, "analyze", "--from-montell", "--app", "demo-commerce", "--user", "jb",
                "--incident-id", "INC-7") == 0
    out = capsys.readouterr().out
    assert "Incident INC-7" in out and "At risk:" in out
    assert "Analyses left this window: 4" in out  # the dry run used no budget


def test_cli_rejects_mixed_or_missing_inputs(tmp_path, montell, capsys):
    assert _cli(tmp_path, montell, "analyze", "--user", "jb") == 1
    assert "--from-montell" in capsys.readouterr().err
    assert main(["--home", str(tmp_path), "analyze", "x.json", "--from-montell", "--user", "jb"]) == 1
    assert "not both" in capsys.readouterr().err
    assert main(["--home", str(tmp_path), "analyze", "x.json", "--app", "a", "--user", "jb"]) == 1
    assert "only applies with --from-montell" in capsys.readouterr().err
    assert _cli(tmp_path, montell, "analyze", "--from-montell", "--user", "jb") == 1
    assert "choose one with --app" in capsys.readouterr().err


def test_cli_uses_aws_identity_when_no_user_is_given(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(aws, "caller_identity",
                        lambda region=None: {"arn": "arn:aws:iam::111122223333:user/jb", "account": "111122223333"})
    assert main(["--home", str(tmp_path), "whoami"]) == 0
    assert "jb  (your AWS identity)" in capsys.readouterr().out
    assert main(["--home", str(tmp_path), "analyze", str(EXAMPLE)]) == 0
    login = [e for e in json.loads("[" + ",".join((tmp_path / "audit.jsonl").read_text().splitlines()) + "]")
             if e["event"] == "login"][-1]
    assert login["user"] == "jb" and login["via"] == "aws"


def test_cli_explains_how_to_identify_yourself(tmp_path, monkeypatch, capsys):
    def no_credentials(region=None):
        raise aws.AWSError("no AWS credentials found")
    monkeypatch.setattr(aws, "caller_identity", no_credentials)
    assert main(["--home", str(tmp_path), "report", "INC-1"]) == 1
    assert "pass --user, or set up AWS credentials" in capsys.readouterr().err
