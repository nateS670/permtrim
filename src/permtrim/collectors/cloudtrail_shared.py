"""Shared CloudTrail parsing primitives (leaf module).

The pure helpers and botocore error-code families that BOTH the
``lookup_events`` collector (:mod:`permtrim.collectors.aws_collector`)
and the S3/Athena stack
(:mod:`permtrim.collectors.cloudtrail_athena`,
:mod:`permtrim.collectors.cloudtrail_athena_parser`) need. They lived in
``aws_collector`` while the Athena modules did not import it back; Task
8.4's wiring made the collector depend on the Athena stack, which would
turn that arrangement into an import cycle — so the shared primitives
moved here, a leaf module with no collector imports. The reuse pattern is
unchanged: every consumer imports from one place, nothing is duplicated.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from ..models.activity import PrincipalKind, PrincipalRef

__all__ = [
    "_AUTH_ERROR_CODES",
    "_THROTTLE_CODES",
    "_coerce_bool",
    "_parse_iso_utc",
    "_resolve_cloudtrail_principal",
    "_resource_name_from_arn",
    "_service_from_event_source",
    "_session_name_from_identity",
]

LOGGER = logging.getLogger(__name__)

_AUTH_ERROR_CODES = frozenset(
    {
        "AuthFailure",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "SignatureDoesNotMatch",
        "MissingAuthenticationToken",
        "AccessDenied",
    }
)
"""botocore error codes that mean the credentials were rejected."""

_THROTTLE_CODES = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
        "PriorRequestNotComplete",
        "ProvisionedThroughputExceededException",
    }
)
"""botocore error codes that mean the API is rate-limiting the caller."""


def _parse_iso_utc(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp (CloudTrail ``eventTime`` style) to aware UTC.

    Handles the ``Z`` suffix on Python versions where ``fromisoformat``
    does not (>= 3.10 support matrix) and treats naive input as UTC.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _service_from_event_source(event_source: str) -> str:
    """Map a CloudTrail ``eventSource`` (``s3.amazonaws.com``) to a service prefix (``s3``)."""
    source = event_source.strip().lower()
    for suffix in (".amazonaws.com.cn", ".amazonaws.com"):
        if source.endswith(suffix):
            return source[: -len(suffix)]
    return source.split(".", 1)[0]


def _resource_name_from_arn(arn: Any) -> str | None:
    """Extract the entity name from an IAM/STS ARN (last path segment)."""
    if not isinstance(arn, str) or not arn:
        return None
    resource = arn.split(":", 5)[-1]  # e.g. "user/path/alice", "assumed-role/Role/Session"
    name = resource.rsplit("/", 1)[-1]
    return name or None


def _session_name_from_identity(user_identity: dict[str, Any]) -> str | None:
    """Best-effort session name for temporary credentials (assumed-role / federated)."""
    arn = user_identity.get("arn")
    if isinstance(arn, str) and "/" in arn:
        tail = arn.rsplit("/", 1)[-1]
        if tail:
            return tail
    principal_id = user_identity.get("principalId")
    if isinstance(principal_id, str) and ":" in principal_id:
        tail = principal_id.rsplit(":", 1)[-1]
        if tail:
            return tail
    return None


def _resolve_cloudtrail_principal(parsed: Mapping[str, Any], fallback: str | None) -> PrincipalRef:
    """Derive a durable :class:`PrincipalRef` from a CloudTrail ``userIdentity``.

    Assumed-role sessions are attributed to the *role* (the analyzable
    entity); the ephemeral session name is kept in ``PrincipalRef.session``.
    ``fallback`` is a flat caller-supplied user name (the ``Username``
    column of ``lookup_events``), used when the embedded identity block
    is missing. Shared by the ``lookup_events`` parser
    (:mod:`permtrim.collectors.aws_collector`) and the Athena record
    parser (:mod:`permtrim.collectors.cloudtrail_athena_parser`) —
    imported from here, not duplicated.
    """
    identity = parsed.get("userIdentity")
    if not isinstance(identity, dict):
        identity = {}
    identity_type = identity.get("type")
    account_id = identity.get("accountId") if isinstance(identity.get("accountId"), str) else None

    if identity_type == "IAMUser":
        name = (
            identity.get("userName") or _resource_name_from_arn(identity.get("arn")) or fallback or "unknown"
        )
        return PrincipalRef(PrincipalKind.USER, name, identity.get("arn"), None, account_id)

    if identity_type == "AssumedRole":
        issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
        role_arn = issuer.get("arn") or identity.get("arn")
        name = issuer.get("userName") or _resource_name_from_arn(role_arn) or fallback or "unknown"
        session = _session_name_from_identity(identity)
        return PrincipalRef(PrincipalKind.ROLE, name, role_arn, session, account_id)

    if identity_type == "Root":
        root_arn = identity.get("arn") or f"arn:aws:iam::{account_id}:root"
        return PrincipalRef(PrincipalKind.ROOT, "root", root_arn, None, account_id)

    if identity_type in {"FederatedUser", "SAMLUser", "OIDCUser"}:
        name = fallback or identity.get("userName") or "unknown"
        return PrincipalRef(
            PrincipalKind.FEDERATED,
            name,
            identity.get("arn"),
            _session_name_from_identity(identity),
            account_id,
        )

    name = (
        fallback
        or identity.get("userName")
        or _resource_name_from_arn(identity.get("arn"))
        or (identity.get("principalId") or "unknown")
    )
    return PrincipalRef(PrincipalKind.UNKNOWN, name, identity.get("arn"), None, account_id)


def _coerce_bool(value: Any) -> bool | None:
    """Normalize truthy API fields (CloudTrail sends ``"true"``/``"false"`` strings)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None
