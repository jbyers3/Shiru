"""Command-line interface.

    zeus analyze examples/incident_blocking.json --user jb
    zeus analyze --from-montell --app demo-commerce          # user = your AWS identity
    zeus analyze --from-montell --app demo-commerce --dry-run
    zeus attempt INC-1001 --hypothesis 1 --tried "checked head blocker" --found "ETL job held locks" --outcome confirmed --user jb
    zeus close INC-1001 --root-cause "ETL job ran into business hours" --resolution "moved job window" --user jb
    zeus report INC-1001 --user jb
    zeus usage --user lead1 --role lead
    zeus montell-status
    zeus whoami
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .engine import likelihood_label
from .models import NONE_OF_THE_ABOVE, Analysis, Incident, Outcome
from .montell import MontellClient, MontellError, incident_from_signals, summarize
from .providers import ProviderError, get_provider
from .workspace import GuardrailError, PermissionDenied, RationExceeded, Workspace


def _print_analysis(analysis: Analysis, remaining: int) -> None:
    print(f"\nIncident {analysis.incident_id}  [{analysis.classification.value}]  via {analysis.model}")
    if analysis.summary:
        print(f"\n{analysis.summary}")
    print("\nCompeting hypotheses:")
    if not analysis.hypotheses:
        print("\n  None. The evidence does not support a specific cause yet.")
    for h in analysis.hypotheses:
        print(f"\n  {h.rank}. {h.cause}  (model likelihood: {likelihood_label(h.confidence)})")
        for e in h.evidence:
            print(f"       evidence: {e}")
        for s in h.next_steps:
            print(f"       next: {s}")
    print(f"\n  {NONE_OF_THE_ABOVE}. None of the above (log the real cause if it is something else)")
    if analysis.at_risk:
        print("\nAt risk:")
        for r in analysis.at_risk:
            print(f"  - {r}")
    if analysis.missing_context:
        print("\nWould help to collect:")
        for m in analysis.missing_context:
            print(f"  - {m}")
    if analysis.similar_events:
        print("\nSimilar past incidents:")
        for s in analysis.similar_events:
            print(f"  - {s}")
    print(f"\nAnalyses left this window: {remaining}")
    if analysis.hypotheses:
        print("Log what you try against each hypothesis with `zeus attempt` before closing.\n")
    else:
        print(f"Investigate by hand, then log what you find as hypothesis {NONE_OF_THE_ABOVE} with `zeus attempt` before closing.\n")


def _print_montell_status(client: MontellClient, collectors: dict, signals: list[dict]) -> None:
    print(f"Montell at {client.base_url}  (mode: {collectors.get('mode', 'unknown')}, "
          f"{'signed with your AWS identity' if client.sign else 'unsigned'})")
    print("\nCollectors:")
    rows = collectors.get("collectors") or []
    if not rows:
        print("  none have reported yet")
    for c in rows:
        detail = f"{c.get('count', '?')} signals" if c.get("state") == "ok" else c.get("error_type", "error")
        print(f"  {str(c.get('source', '?')):<22} {str(c.get('state', '?')):<6} {detail}  (checked {c.get('checked_at', '?')})")
    print("\nApplications:")
    summary = summarize(signals)
    if not summary:
        print("  no signals yet")
    for app, counts in summary.items():
        parts = ", ".join(f"{counts[s]} {s}" for s in ("critical", "warning", "unknown", "healthy") if counts[s])
        print(f"  {app:<22} {sum(counts.values())} signals: {parts}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zeus", description="Evidence-first incident reasoning. Engineers decide.")
    parser.add_argument("--home", default=os.environ.get("ZEUS_HOME", ".zeus"), help="state directory (default .zeus)")
    parser.add_argument("--provider", default=os.environ.get("ZEUS_PROVIDER", "mock"),
                        help="mock, anthropic, or openai (default mock)")
    sub = parser.add_subparsers(dest="command", required=True)

    def with_identity(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--user", help="who you are; defaults to your AWS identity when AWS credentials are available")
        p.add_argument("--role", default="engineer", choices=["viewer", "engineer", "lead"])
        return p

    def with_montell(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--montell-url", default=os.environ.get("MONTELL_API_URL"),
                       help="Montell API URL, the ApiUrl output of your Montell stack (or set MONTELL_API_URL)")
        p.add_argument("--montell-region", default=os.environ.get("MONTELL_REGION"),
                       help="AWS region of the Montell API (read from the URL when possible)")
        p.add_argument("--montell-unsigned", action="store_true",
                       help="send unsigned requests, for a local Montell on your own machine")
        return p

    p = with_montell(with_identity(sub.add_parser("analyze", help="analyze an incident file, or live signals from Montell")))
    p.add_argument("incident_file", type=Path, nargs="?")
    p.add_argument("--from-montell", action="store_true", help="build the incident from Montell's latest signals")
    p.add_argument("--app", help="Montell application to analyze (required if Montell reports several)")
    p.add_argument("--change", action="append", default=[], help="recent change to include, e.g. 'CHG-2231: ETL moved to 13:55' (repeatable)")
    p.add_argument("--maintenance", action="append", default=[], help="maintenance window to include (repeatable)")
    p.add_argument("--incident-id", help="incident id to use instead of the generated MON-<app>-<time> id")
    p.add_argument("--dry-run", action="store_true",
                   help="show exactly what would be sent to the model, without analyzing or using budget")
    p.add_argument("--json", action="store_true", help="print the raw analysis as JSON")

    p = with_identity(sub.add_parser("attempt", help="log what you tried against a hypothesis"))
    p.add_argument("incident_id")
    p.add_argument("--hypothesis", type=int, required=True, help=f"rank, or {NONE_OF_THE_ABOVE} for none of the above")
    p.add_argument("--tried", required=True)
    p.add_argument("--found", required=True)
    p.add_argument("--outcome", required=True, choices=[o.value for o in Outcome])

    p = with_identity(sub.add_parser("close", help="close an incident and record its disposition"))
    p.add_argument("incident_id")
    p.add_argument("--root-cause", required=True)
    p.add_argument("--resolution", required=True)

    p = with_identity(sub.add_parser("report", help="print a markdown incident report"))
    p.add_argument("incident_id")

    with_identity(sub.add_parser("usage", help="per-user activity summary (lead only)"))
    with_montell(sub.add_parser("montell-status", help="check the connection to Montell and summarize its signals"))
    with_identity(sub.add_parser("whoami", help="show who Zeus will record you as"))
    return parser


def _resolve_user(user: str | None, region: str | None = None) -> tuple[str, str]:
    """(user, how it was established). An explicit --user wins; otherwise use the AWS caller identity."""
    if user:
        return user, "cli"
    from .aws import AWSError, caller_identity, principal_name

    try:
        identity = caller_identity(region)
    except AWSError as exc:
        raise GuardrailError(f"pass --user, or set up AWS credentials so Zeus can use your AWS identity ({exc})") from exc
    return principal_name(identity["arn"]), "aws"


def _montell_client(args: argparse.Namespace) -> MontellClient:
    return MontellClient(args.montell_url, sign=not args.montell_unsigned, region=args.montell_region)


def _incident(args: argparse.Namespace) -> Incident:
    montell_only = [flag for flag, value in (("--app", args.app), ("--change", args.change),
                    ("--maintenance", args.maintenance), ("--incident-id", args.incident_id)) if value]
    if args.from_montell and args.incident_file:
        raise ValueError("use either an incident file or --from-montell, not both")
    if not args.from_montell:
        if not args.incident_file:
            raise ValueError("give an incident file, or use --from-montell to pull live signals")
        if montell_only:
            raise ValueError(f"{', '.join(montell_only)} only applies with --from-montell")
        return Incident.from_dict(json.loads(args.incident_file.read_text(encoding="utf-8")))
    signals = _montell_client(args).signals()
    return incident_from_signals(signals, args.app, incident_id=args.incident_id,
                                 changes=args.change, maintenance=args.maintenance)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "montell-status":
            client = _montell_client(args)
            _print_montell_status(client, client.collectors(), client.signals())
            return 0

        user, via = _resolve_user(args.user, getattr(args, "montell_region", None))
        if args.command == "whoami":
            print(f"{user}  ({'your AWS identity' if via == 'aws' else 'from --user'})")
            return 0

        ws = Workspace(Path(args.home), get_provider(args.provider))
        session = ws.login(user, args.role, via=via)

        if args.command == "analyze":
            incident = _incident(args)
            if args.dry_run:
                context = ws.preview(session, incident)
                print(f"Dry run for {incident.id}: this is exactly what Zeus would send to the model, after redaction.")
                print("Nothing was analyzed and no analyses were used.\n")
                print(context)
                return 0
            analysis = ws.analyze(session, incident)
            if args.json:
                print(json.dumps(analysis.to_dict(), indent=2))
            else:
                _print_analysis(analysis, ws.rationer.remaining(session.user))
        elif args.command == "attempt":
            ws.log_attempt(session, args.incident_id, args.hypothesis, args.tried, args.found, args.outcome)
            left = ws.unaddressed(args.incident_id)
            print("Logged." + (f" Hypotheses with nothing tried yet: {', '.join(map(str, left))}" if left else ""))
        elif args.command == "close":
            d = ws.close(session, args.incident_id, args.root_cause, args.resolution)
            print(f"Closed {d.incident_id}. Added to institutional memory.")
        elif args.command == "report":
            print(ws.report(session, args.incident_id))
        elif args.command == "usage":
            print(json.dumps(ws.usage(session), indent=2))
        return 0
    except (GuardrailError, PermissionDenied, RationExceeded, ProviderError, MontellError, ValueError, FileNotFoundError) as exc:
        print(f"zeus: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
