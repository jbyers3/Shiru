# Zeus

[![tests](https://github.com/jbyers3/zeus/actions/workflows/tests.yml/badge.svg)](https://github.com/jbyers3/zeus/actions/workflows/tests.yml)

**Evidence-first incident reasoning for on-call engineers. Zeus advises. Engineers decide.**

When an incident fires, Zeus gives the on-call engineer a ranked set of *competing hypotheses*. Each one comes with the evidence behind it, a model-assigned likelihood tier, and safe next steps. Zeus never runs commands or makes changes. Its guardrails keep people doing the thinking: suggestions are rationed, every hypothesis has to be investigated and logged, and every closed incident goes into institutional memory for the next one.

```
incident ──► redact + bound context ──► LLM ──► validate ──► ranked hypotheses
                   ▲                                              │
                   │                                              ▼
        similar past incidents ◄── disposition ◄── close ◄── engineer logs
          (institutional memory)                            what they tried
```

## Doctrine

1. **Competing hypotheses.** Zeus targets 2–5 ranked causes but may return fewer or none when evidence is insufficient. Option 0, *none of the above*, is always available.
2. **Evidence with every recommendation.** A hypothesis without a nonempty textual evidence field is dropped during validation. Evidence is not yet independently verified against telemetry.
3. **Bounded context.** The model sees a limited, redacted view of the incident. Anything it would need but doesn't have goes under `missing_context`.
4. **Institutional memory.** Closed incidents become dispositions. Similar past dispositions are shown to the model and to the engineer.
5. **Proportional recommendations.** Next steps match the severity, and read-only diagnostics come before changes.
6. **Humans retain authority.** Zeus has no actions it can take. It only produces analysis.

## Guardrails

| Guardrail | What it does |
| --- | --- |
| Local role simulation | `viewer` can read reports. `engineer` can analyze, log attempts, and close. `lead` can also see usage. |
| Rationed suggestions | Each supplied user identifier gets a fixed number of analyses per rolling window (default 5 per hour), reserved transactionally using SQLite. This keeps cost predictable and stops people from outsourcing their judgment. |
| Forced engagement | An incident can't be closed until something has been logged against every hypothesis, or a confirmed *none of the above* attempt has been recorded. If Zeus offers no hypotheses, a confirmed *none of the above* finding is required, so nothing enters institutional memory uninvestigated. |
| Redaction | Best-effort pattern-based filtering of common secrets and identifiers in outbound context; not a guarantee of anonymization. |
| Audit trail | Selected workspace events, including failed analyses, are appended to JSONL; the file is not tamper-proof. |

## Scope and limitations

Zeus is a local CLI prototype, not a production multi-tenant service. The user is either supplied with `--user` or, when that is omitted, taken from the caller's AWS identity (STS GetCallerIdentity). Because the CLI runs on the caller's machine, an explicit `--user` still overrides it, and roles are still caller-supplied; enforced identity needs Zeus to run server-side. Do not expose the CLI or workspace to untrusted users. Local files may contain raw incident data and model output; use synthetic or approved data only. Redaction cannot detect all credentials, PII, opaque tokens, or encoded secrets, and can over-redact numeric identifiers. External providers receive the filtered context.

The rolling-window budget uses SQLite transactions; individual JSON snapshots use atomic replacement. Other workspace operations and JSONL logs are still single-process oriented and are not transactionally coordinated. Use one workspace process at a time. The new budget store does not import prior JSON reservations; use a new demo workspace for this version. Failed provider requests consume a reservation.

Likelihood tiers are model-assigned, not calibrated probabilities. Evidence fields are checked for presence, not factual accuracy. Treat telemetry and historical records as untrusted input; prompt instructions alone do not eliminate prompt injection. Reanalysis is allowed before attempts are logged; after that, a new incident identifier is required until analysis versioning is implemented.

## Quickstart

```bash
pip install -e ".[dev]"

# Analyze the example incident with the offline mock provider (no API key needed)
zeus analyze examples/incident_blocking.json --user jb

# Log what you tried against each hypothesis
zeus attempt INC-1001 --hypothesis 1 --tried "checked head blocker" \
  --found "nightly rollup ETL session holding X locks" --outcome confirmed --user jb

# Or record a cause Zeus didn't suggest
zeus attempt INC-1001 --hypothesis 0 --tried "..." --found "..." --outcome confirmed --user jb

# Close the incident; it goes into institutional memory
zeus close INC-1001 --root-cause "ETL rollup moved into business hours by CHG-2231" \
  --resolution "moved schedule back to 02:00" --user jb

zeus report INC-1001 --user jb           # markdown incident report
zeus usage --user lead1 --role lead      # per-user activity
```

### Using a real model

Zeus has no required dependencies (AWS support is the optional `[aws]` extra) and works with any provider:

```bash
export ANTHROPIC_API_KEY=...   # or OPENAI_API_KEY
zeus --provider anthropic analyze examples/incident_blocking.json --user jb
```

Set `ZEUS_MODEL` to choose a specific model, and `ZEUS_HOME` to change where state is stored (default `.zeus/`).

## Connect to Montell

[Montell](https://github.com/jbyers3/montel) collects signals from security, database and cloud tools. Zeus can pull its latest readings and analyze them: **Montell observes. Zeus reasons. Engineers decide.**

```
Montell (AWS)                                   Zeus (your machine or CloudShell)
EventBridge ─► Collector Lambda ─► DynamoDB      GET /api/signals, SigV4-signed with your AWS identity
                                     ▲           ─► one application's readings become an incident
                    API Gateway (IAM only) ◄──── ─► analyze, attempt, close as usual
```

Zeus only reads from Montell; it never writes back. Requests are signed with your own AWS credentials, so IAM decides who can read signals, and Zeus records you by your AWS identity when you don't pass `--user`.

**From AWS CloudShell** (credentials are already there; Zeus needs Python 3.10 or newer, so check `python3 --version`):

```bash
git clone https://github.com/jbyers3/zeus && cd zeus
python3 -m pip install -e ".[aws]"   # outside a virtualenv, add --user
export MONTELL_API_URL=$(aws cloudformation describe-stacks --stack-name montell-demo \
  --query "Stacks[0].Outputs[?OutputKey=='ApiUrl'].OutputValue" --output text)

zeus whoami                                               # who Zeus will record you as
zeus montell-status                                       # collectors and signal counts per application
zeus analyze --from-montell --app demo-commerce --dry-run # exactly what would go to the model; uses no budget
zeus analyze --from-montell --app demo-commerce \
  --change "CHG-5150: index maintenance moved to 10:00"   # optional context Montell doesn't collect yet
```

If `zeus` isn't found after installing, run it as `python3 -m zeus.cli` instead (for example `python3 -m zeus.cli whoami`).

From your own machine, install with `pip install -e ".[aws]"` and use any AWS CLI credentials (`aws configure`, `aws sso login`, or `AWS_PROFILE`). For a local Montell (`python -m montell --mode demo`), add `--montell-url http://127.0.0.1:8080 --montell-unsigned`.

How readings become an incident:

- One application per incident. If Montell reports several, choose one with `--app`.
- Montell's `status` decides what is abnormal. Critical and warning readings come first so they survive the context limit; healthy readings stay as context, because a normal reading is evidence against some causes.
- If every reading is healthy, Zeus refuses to spend an analysis.
- The incident id is `MON-<app>-<UTC time>` unless you pass `--incident-id`.
- Montell doesn't collect change records or maintenance windows yet; add them with `--change` and `--maintenance`.

**Least-privilege IAM.** To give a person or role only what Zeus needs, attach this policy (fill in your region, account ID and API ID from the `ApiUrl`). `sts:GetCallerIdentity` needs no permission.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "execute-api:Invoke",
    "Resource": [
      "arn:aws:execute-api:REGION:ACCOUNT_ID:API_ID/v1/GET/api/signals",
      "arn:aws:execute-api:REGION:ACCOUNT_ID:API_ID/v1/GET/api/collectors"
    ]
  }]
}
```

## Incident format

```json
{
  "id": "INC-1001",
  "app": "loan-origination",
  "title": "Loan application submissions timing out",
  "severity": "high",
  "signals": [{"source": "sqlserver", "name": "blocked_sessions", "value": 47}],
  "recent_changes": ["CHG-2231: nightly rollup ETL schedule moved to 13:55"],
  "maintenance_windows": [],
  "dependencies": ["loan-db (SQL Server Availability Group)"]
}
```

Signals also accept [Montell](https://github.com/jbyers3/montel)'s field names: `metric` for `name`, `observed_at` for `timestamp`, plus optional `resource` and `status`. Other fields are ignored. A list field given as a single string is treated as a one-item list.

## Layout

| Module | Responsibility |
| --- | --- |
| `zeus/engine.py` | Builds context, calls the provider, validates and ranks the output |
| `zeus/context.py` | Bounded, redacted incident view |
| `zeus/redact.py` | Secret and personal-data scrubbing |
| `zeus/memory.py` | Disposition store and similar-incident retrieval |
| `zeus/workspace.py` | Roles, rationing, forced engagement, close-out |
| `zeus/audit.py` | Append-only audit log and usage summary |
| `zeus/providers.py` | Anthropic, OpenAI, and offline mock providers |
| `zeus/montell.py` | Read-only Montell client and incident shaping |
| `zeus/aws.py` | SigV4 signing and AWS caller identity (optional `[aws]` extra) |
| `zeus/cli.py` | Command-line interface |

## Tests

```bash
pytest
```

## License

Copyright © 2026 JB Byers. All rights reserved. The source is published so it can be read, and run locally to evaluate it; see [LICENSE](LICENSE).
