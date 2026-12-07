"""AWS helpers: SigV4 request signing and the caller's AWS identity.

These need botocore, installed with `pip install "shiru-incident[aws]"`. Shiru's
core has no dependencies, and nothing in this module is imported unless AWS
is actually used.
"""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlsplit


class AWSError(RuntimeError):
    pass


_EXECUTE_API_HOST = re.compile(r"^[a-z0-9]+\.execute-api\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$")


def region_from_url(url: str) -> str | None:
    """Read the region out of an API Gateway URL such as https://abc123.execute-api.us-east-2.amazonaws.com/v1."""
    match = _EXECUTE_API_HOST.match((urlsplit(url).hostname or "").lower())
    return match.group(1) if match else None


def default_region() -> str | None:
    return os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")


def _session() -> Any:
    try:
        from botocore.session import Session
    except ImportError as exc:
        raise AWSError('AWS support needs botocore: pip install "shiru-incident[aws]"') from exc
    return Session()


def _frozen_credentials(session: Any) -> Any:
    credentials = session.get_credentials()
    if credentials is None:
        raise AWSError(
            "no AWS credentials found; configure the AWS CLI (aws configure or aws sso login), "
            "set AWS_PROFILE, or run Shiru in AWS CloudShell"
        )
    return credentials.get_frozen_credentials()


def signed_headers(method: str, url: str, region: str, service: str = "execute-api", session: Any = None) -> dict[str, str]:
    """Headers for a SigV4-signed request made with the caller's own AWS credentials."""
    session = session or _session()
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    request = AWSRequest(method=method, url=url, headers={"accept": "application/json"})
    SigV4Auth(_frozen_credentials(session), service, region).add_auth(request)
    return dict(request.headers.items())


def caller_identity(region: str | None = None, session: Any = None) -> dict[str, str]:
    """Who the current AWS credentials belong to (STS GetCallerIdentity needs no IAM permission)."""
    session = session or _session()
    _frozen_credentials(session)  # clearer message than botocore's NoCredentialsError
    try:
        client = session.create_client("sts", region_name=region or default_region() or "us-east-1")
        data = client.get_caller_identity()
    except Exception as exc:  # network, expired token, or service error
        raise AWSError(f"could not confirm your AWS identity: {exc}") from exc
    return {"arn": data["Arn"], "account": data["Account"]}


def principal_name(arn: str) -> str:
    """A readable user name from an IAM or STS ARN.

    arn:aws:iam::111122223333:user/ops/jb              -> jb
    arn:aws:sts::111122223333:assumed-role/Admin/jb    -> Admin/jb
    arn:aws:iam::111122223333:root                     -> root
    """
    resource = arn.split(":", 5)[-1]
    kind, _, rest = resource.partition("/")
    if not rest:
        return kind
    if kind == "user":
        return rest.rsplit("/", 1)[-1]
    return rest
