"""Dynamic-side models: observed API activity of cloud principals.

The activity side of the unified snapshot answers one question:
*who actually invoked which ``service:action`` during the analysis window?*

Design notes
------------
* ``PrincipalRef`` is intentionally minimal (kind + name + optional session)
  so that AWS assumed-role sessions can be folded back onto the IAM *role*
  entity, which is what a least-privilege analysis needs to reason about.
* ``UsageSummary`` is keyed by ``(kind, name)`` because IAM users and roles
  live in separate ARN namespaces and may share a name.
* ``is_error`` events (e.g. ``AccessDenied``) are counted separately: a denied
  call proves the permission does *not* work today, which matters when the
  LLM proposes tightened policies.
* Task 8 adds **ingestion provenance and coverage** without changing the
  existing contracts: every event may carry ``event_category`` (CloudTrail's
  ``Management``/``Data`` split), the ``resources`` it touched, and the
  ``ingestion_source`` that produced it (``cloudtrail:lookup_events`` today;
  ``cloudtrail:s3-athena`` once data events are read from S3 via Athena).
  ``ActivityLog.coverage`` records what the collected window *verifiably*
  covers per event category, because "no usage record" only means "unused"
  when the relevant event category, resource types and time window are
  verifiably covered — otherwise it may simply mean the source was never
  enabled (fail-closed; the analyzer consumes this in Task 8.5). Coverage
  additionally carries the trail-side selectors (:class:`SelectorScope` —
  what they verifiably let through), rejects contradictory status/window
  combinations at construction, and answers per-usage completeness via
  ``EventCoverage.is_complete_for``. Selector conditions use CloudTrail's
  generic ``field``/``operator``/``value`` shape so the whole
  advanced-selector vocabulary (ARN prefixes, eventSource/eventName,
  ``resources.type``, eventType, readOnly, ``userIdentity.arn``, …) is
  representable; selectors OR while conditions inside one selector AND —
  several values for the *same* field combine CloudTrail-style (SELECT
  operators OR among themselves, DESELECT operators AND, and the two
  sets AND together) — and a dimension the selector narrows but the
  caller cannot supply answers "not complete" (fail-closed) — record
  existence for a covered type+region proves nothing about a resource,
  action or identity the selectors may have filtered out. A selector
  group must carry at least one condition (AWS requires it, and an
  empty group OR-ed into a scope would vacuously certify every query),
  and a *partial* coverage only certifies a usage whose restricted
  resource-type / region dimensions the call actually supplies — an
  unanchored usage cannot be located inside the verified subset.
* All Task 8 fields are optional and serialize **only when set**: objects
  built before Task 8 (and snapshots without a ``coverage`` block) keep
  producing exactly the same JSON as before.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

__all__ = [
    "PrincipalKind",
    "PrincipalRef",
    "ActivityWindow",
    "ActivityEvent",
    "UsageSummary",
    "CoverageStatus",
    "SelectorOperator",
    "SelectorCondition",
    "SelectorGroup",
    "SelectorScope",
    "EventCoverage",
    "ActivityCoverage",
    "ActivityLog",
    "summarize_usage",
    "FIELD_EVENT_CATEGORY",
    "FIELD_EVENT_SOURCE",
    "FIELD_EVENT_NAME",
    "FIELD_EVENT_TYPE",
    "FIELD_RESOURCES_ARN",
    "FIELD_RESOURCES_TYPE",
    "FIELD_READ_ONLY",
    "FIELD_USER_IDENTITY_ARN",
    "FIELD_SESSION_CREDENTIAL_FROM_CONSOLE",
    "FIELD_ERROR_MESSAGE",
    "FIELD_USER_AGENT",
    "FIELD_RECIPIENT_ACCOUNT_ID",
    "FIELD_AWS_REGION",
    "FIELD_MANAGEMENT_EVENT",
    "FIELD_EVENT_ID",
]


class PrincipalKind(str, Enum):
    """Normalized identity kind, independent of the cloud provider."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    ROOT = "root"
    FEDERATED = "federated"
    UNKNOWN = "unknown"


@dataclass
class PrincipalRef:
    """Identity that performed an action, as observed in an audit log.

    ``session`` is set for temporary credentials (e.g. an assumed-role
    session name); the ``name``/``arn`` always point at the *durable*
    entity (the role itself), so usage aggregates join cleanly onto the
    static IAM snapshot.
    """

    kind: PrincipalKind
    name: str
    arn: str | None = None
    session: str | None = None
    account_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "name": self.name,
            "arn": self.arn,
            "session": self.session,
            "account_id": self.account_id,
        }


@dataclass
class ActivityWindow:
    """Time window covered by the dynamic analysis.

    ``source`` stays the legacy single-source label (and the default);
    ``ingestion_sources`` lists every pipeline that contributed events to
    this window, e.g. ``["cloudtrail:lookup_events", "cloudtrail:s3-athena"]``
    once Task 8.2+ merges lookup_events with S3/Athena data events. It is
    serialized only when non-empty, so pre-Task-8 output is unchanged.
    """

    start: datetime
    end: datetime
    lookback_days: int
    source: str = "cloudtrail:lookup_events"
    truncated: bool = False
    ingestion_sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "lookback_days": self.lookback_days,
            "source": self.source,
            "truncated": self.truncated,
        }
        if self.ingestion_sources:
            doc["ingestion_sources"] = list(self.ingestion_sources)
        return doc


@dataclass
class ActivityEvent:
    """One observed API call, normalized across providers.

    Task 8 provenance fields (all optional, default "absent"):

    * ``event_category`` — CloudTrail's own split, ``"Management"`` or
      ``"Data"`` (kept as a free string so AWS can add categories without a
      model change).
    * ``resources`` — the resource ARNs the call touched, normalized to
      ``{"type": ..., "arn": ...}`` entries (e.g.
      ``{"type": "AWS::S3::Object", "arn": "arn:aws:s3:::bucket/key"}``).
    * ``ingestion_source`` — which pipeline produced the event:
      ``cloudtrail:lookup_events`` (management events via the API) or
      ``cloudtrail:s3-athena`` (data events read from S3 via Athena).
    """

    event_id: str | None
    time: datetime
    principal: PrincipalRef
    service: str
    action: str
    event_source: str
    event_name: str
    is_error: bool
    error_code: str | None
    read_only: bool | None = None
    event_category: str | None = None
    resources: list[dict[str, str]] = field(default_factory=list)
    ingestion_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "event_id": self.event_id,
            "time": self.time.isoformat(),
            "principal": self.principal.to_dict(),
            "service": self.service,
            "action": self.action,
            "event_source": self.event_source,
            "event_name": self.event_name,
            "is_error": self.is_error,
            "error_code": self.error_code,
            "read_only": self.read_only,
        }
        if self.event_category is not None:
            doc["event_category"] = self.event_category
        if self.resources:
            doc["resources"] = [dict(resource) for resource in self.resources]
        if self.ingestion_source is not None:
            doc["ingestion_source"] = self.ingestion_source
        return doc


@dataclass
class UsageSummary:
    """Aggregated activity for one ``(kind, name)`` principal."""

    event_count: int = 0
    error_event_count: int = 0
    action_counts: dict[str, int] = field(default_factory=dict)
    error_action_counts: dict[str, int] = field(default_factory=dict)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_count": self.event_count,
            "error_event_count": self.error_event_count,
            "action_counts": dict(self.action_counts),
            "error_action_counts": dict(self.error_action_counts),
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class CoverageStatus(str, Enum):
    """How much of the requested scope an activity source verifiably covers.

    * ``complete`` — the requested scope was collected and verified.
    * ``partial`` — only some resources / regions / time ranges are covered.
    * ``unknown`` — there is no information to verify coverage (default:
      never claim completeness without evidence).
    * ``unavailable`` — the data source could not be reached.
    * ``not_configured`` — the source is not enabled at all (e.g. CloudTrail
      data events were never selected on any trail).
    """

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"
    NOT_CONFIGURED = "not_configured"


class SelectorOperator(str, Enum):
    """Operators of CloudTrail advanced event selectors."""

    EQUALS = "Equals"
    NOT_EQUALS = "NotEquals"
    STARTS_WITH = "StartsWith"
    NOT_STARTS_WITH = "NotStartsWith"
    ENDS_WITH = "EndsWith"
    NOT_ENDS_WITH = "NotEndsWith"


# CloudTrail's advanced-selector field names. The vocabulary grows over
# time, so ``SelectorCondition.field`` is a free string: unknown fields are
# representable but can never be certified against a query (fail-closed).
FIELD_EVENT_CATEGORY = "eventCategory"
FIELD_EVENT_SOURCE = "eventSource"
FIELD_EVENT_NAME = "eventName"
FIELD_EVENT_TYPE = "eventType"
FIELD_RESOURCES_ARN = "resources.ARN"
FIELD_RESOURCES_TYPE = "resources.type"
FIELD_READ_ONLY = "readOnly"
FIELD_USER_IDENTITY_ARN = "userIdentity.arn"
FIELD_SESSION_CREDENTIAL_FROM_CONSOLE = "sessionCredentialFromConsole"
FIELD_ERROR_MESSAGE = "errorMessage"
FIELD_USER_AGENT = "userAgent"
FIELD_RECIPIENT_ACCOUNT_ID = "recipientAccountId"
FIELD_AWS_REGION = "awsRegion"
FIELD_MANAGEMENT_EVENT = "managementEvent"
FIELD_EVENT_ID = "eventID"


def _coerce_bool(value: str) -> bool | None:
    """Case-insensitive ``"true"``/``"false"`` coercion (else ``None``)."""
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    return None


@dataclass(frozen=True)
class SelectorCondition:
    """One CloudTrail advanced-selector term: ``field`` / ``operator`` / ``value``.

    ``operator`` accepts CloudTrail's names case-insensitively and is
    normalized to :class:`SelectorOperator`; anything unknown is kept as
    the raw string and never certifies (fail-closed). Boolean values
    (``readOnly``, ``sessionCredentialFromConsole``) are normalized to
    ``"true"``/``"false"``.
    """

    field: str
    operator: SelectorOperator | str
    value: str | bool

    def __post_init__(self) -> None:
        if not isinstance(self.operator, SelectorOperator):
            lowered = str(self.operator).lower()
            for known in SelectorOperator:
                if known.value.lower() == lowered:
                    object.__setattr__(self, "operator", known)
                    break
        if isinstance(self.value, bool):
            object.__setattr__(self, "value", "true" if self.value else "false")

    def to_dict(self) -> dict[str, Any]:
        operator = self.operator.value if isinstance(self.operator, SelectorOperator) else str(self.operator)
        return {"field": self.field, "operator": operator, "value": self.value}

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> SelectorCondition:
        return cls(field=str(doc["field"]), operator=doc["operator"], value=doc["value"])


# CloudTrail's rule for several values of the same field (AWS docs):
# SELECT operators (Equals/StartsWith/EndsWith) OR among themselves,
# DESELECT operators (NotEquals/NotStartsWith/NotEndsWith) AND among
# themselves, and the SELECT and DESELECT sets AND together.
_SELECT_OPERATORS = frozenset(
    {
        SelectorOperator.EQUALS,
        SelectorOperator.STARTS_WITH,
        SelectorOperator.ENDS_WITH,
    }
)
_DESELECT_OPERATORS = frozenset(
    {
        SelectorOperator.NOT_EQUALS,
        SelectorOperator.NOT_STARTS_WITH,
        SelectorOperator.NOT_ENDS_WITH,
    }
)


def _condition_holds(condition: SelectorCondition, query: Mapping[str, Any]) -> bool:
    """Whether ``query`` *proves* that one condition lets the usage through.

    Fails closed both ways: a condition on a dimension the query does not
    supply (absent or ``None``) is not satisfied, and neither is an
    operator that is not understood.
    """
    if condition.field not in query or query[condition.field] is None:
        return False  # the selector narrows this dimension; the query does not supply it
    if not isinstance(condition.operator, SelectorOperator):
        return False  # unknown operator — cannot be evaluated
    actual = query[condition.field]
    expected = str(condition.value)
    if condition.field == FIELD_READ_ONLY:
        wanted = _coerce_bool(expected)
        if wanted is None or not isinstance(actual, bool):
            return False
        if condition.operator is SelectorOperator.EQUALS:
            return actual is wanted
        if condition.operator is SelectorOperator.NOT_EQUALS:
            return actual is not wanted
        return False
    if not isinstance(actual, str):
        return False
    if condition.operator is SelectorOperator.EQUALS:
        return actual == expected
    if condition.operator is SelectorOperator.NOT_EQUALS:
        return actual != expected
    if condition.operator is SelectorOperator.STARTS_WITH:
        return actual.startswith(expected)
    if condition.operator is SelectorOperator.NOT_STARTS_WITH:
        return not actual.startswith(expected)
    if condition.operator is SelectorOperator.ENDS_WITH:
        return actual.endswith(expected)
    if condition.operator is SelectorOperator.NOT_ENDS_WITH:
        return not actual.endswith(expected)
    return False


def _field_certifies(conditions: Iterable[SelectorCondition], query: Mapping[str, Any]) -> bool:
    """Whether one field's conditions provably let the usage through.

    Follows CloudTrail's rule for several values of the same field (AWS
    docs): SELECT operators (``Equals``/``StartsWith``/``EndsWith``) OR
    among themselves, DESELECT operators (``NotEquals``/
    ``NotStartsWith``/``NotEndsWith``) AND among themselves, and the
    SELECT and DESELECT sets AND together. Fails closed both ways: a
    value the query does not supply satisfies no condition, and neither
    does an operator that is not understood.
    """
    selects: list[SelectorCondition] = []
    deselects: list[SelectorCondition] = []
    for condition in conditions:
        if not isinstance(condition.operator, SelectorOperator):
            return False  # unknown operator — cannot be evaluated
        if condition.operator in _SELECT_OPERATORS:
            selects.append(condition)
        elif condition.operator in _DESELECT_OPERATORS:
            deselects.append(condition)
        else:
            return False  # future operator vocabulary — fail closed
    selects_hold = not selects or any(_condition_holds(select, query) for select in selects)
    deselects_hold = all(_condition_holds(deselect, query) for deselect in deselects)
    return selects_hold and deselects_hold


@dataclass(frozen=True)
class SelectorGroup:
    """One selector's terms, combined the way CloudTrail combines them.

    Different fields AND inside one selector, while several values for
    the *same* field follow CloudTrail's multi-value rule (SELECT
    operators OR, DESELECT operators AND, the two sets AND — see
    :func:`_field_certifies`). Flattening several selectors into shared
    lists would silently certify cross-combinations (one selector's
    bucket + the other selector's action), so each selector stays its
    own group. A group with no conditions is rejected: AWS's
    advanced-selector API requires every FieldSelector to carry at
    least one Field condition, and an empty group vacuously certifies
    every query — one OR-ed into a scope next to a restrictive group
    would neutralize it entirely.
    """

    conditions: tuple[SelectorCondition, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "conditions", tuple(self.conditions))
        if not self.conditions:
            raise ValueError(
                "SelectorGroup requires at least one condition — CloudTrail's "
                "PutEventSelectors API rejects a FieldSelector with no Field "
                "conditions, and an empty group would certify every query"
            )

    def certifies(self, query: Mapping[str, Any]) -> bool:
        """Whether the query proves every field's conditions let the usage through."""
        by_field: dict[str, list[SelectorCondition]] = {}
        for condition in self.conditions:
            by_field.setdefault(condition.field, []).append(condition)
        return all(_field_certifies(field_conditions, query) for field_conditions in by_field.values())

    def to_dict(self) -> dict[str, Any]:
        return {"conditions": [condition.to_dict() for condition in self.conditions]}

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> SelectorGroup:
        return cls(
            conditions=tuple(SelectorCondition.from_dict(entry) for entry in doc.get("conditions", []))
        )


@dataclass(frozen=True)
class SelectorScope:
    """What a source's event selectors verifiably let through.

    ``groups`` mirrors CloudTrail's selector list: an event is recorded
    when it matches any group (OR), and every group carries at least
    one condition (:class:`SelectorGroup` rejects an empty one — AWS
    does too, and an empty group OR-ed into this list would certify
    every query). A group list that is *empty* is a *positive* claim —
    "the selectors were inspected and nothing was filtered" — and is
    only correct for a source that verifiably records every event of
    its category. It must never represent a source that records
    *nothing* of the category: a trail on which no data-event
    selector is configured records no data events at all, and that
    state belongs in the coverage status (``not_configured``), not in
    an empty scope — the Task 8.4 translator must keep the
    distinction, or "never selected" would masquerade as
    "verifiably recorded everything". ``EventCoverage.selector_scope
    is None`` means they were never inspected, which fails closed.
    """

    groups: tuple[SelectorGroup, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "groups", tuple(self.groups))

    def is_unrestricted(self) -> bool:
        """True when no selector narrows anything (every event is captured).

        Only a scope with *no groups at all* is unrestricted: every group
        now carries at least one condition (an empty one is rejected at
        construction), so a non-empty group list always narrows.
        """
        return not self.groups

    def certifies(self, query: Mapping[str, Any]) -> bool:
        """Whether the selectors provably captured a usage matching ``query``.

        ``query`` maps CloudTrail field names to the usage's values; a
        dimension the caller cannot supply must be absent or ``None`` —
        any condition on it then fails, so a selector known to narrow that
        dimension never certifies (fail-closed).
        """
        return self.is_unrestricted() or any(group.certifies(query) for group in self.groups)

    def to_dict(self) -> dict[str, Any]:
        return {"groups": [group.to_dict() for group in self.groups]}

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> SelectorScope:
        return cls(groups=tuple(SelectorGroup.from_dict(entry) for entry in doc.get("groups", [])))


@dataclass
class EventCoverage:
    """Coverage of one CloudTrail event category (``Management`` or ``Data``).

    Defaults are deliberately fail-closed: ``unknown`` status, no verified
    resource types or regions, ``window_complete=False`` and no recorded
    selector scope — an absent verification must never be read as a
    completeness guarantee, or an invisible data source would turn
    unused-looking grants into removable ones.

    ``selector_scope`` records what the source's event selectors
    verifiably let through (CloudTrail advanced selectors: one group per
    selector, CloudTrail's per-field combination inside a group, groups
    OR); ``None`` (the default) means the scope was never inspected, and ``is_complete_for``
    then refuses to answer "complete", because record existence for the
    right type in the right region does not prove the *specific*
    resource, action or identity was captured. An explicitly
    unrestricted scope is recorded evidence that nothing was filtered —
    but even so, a ``partial`` coverage only certifies usages located
    inside its verified resource types / regions, so a call that does
    not supply a restricted dimension still answers ``False``.

    Contradictory combinations raise ``ValueError`` at construction: status
    ``complete`` requires ``window_complete=True``, and no unverified status
    (``unknown``/``unavailable``/``not_configured``) may claim a complete
    window.
    """

    status: CoverageStatus = CoverageStatus.UNKNOWN
    resource_types: list[str] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    window_complete: bool = False
    selector_scope: SelectorScope | None = None

    def __post_init__(self) -> None:
        if self.status is CoverageStatus.COMPLETE and not self.window_complete:
            raise ValueError(
                "EventCoverage(status=complete) requires window_complete=True — "
                "'complete' must never coexist with an unverified time window"
            )
        if self.window_complete and self.status not in (
            CoverageStatus.COMPLETE,
            CoverageStatus.PARTIAL,
        ):
            raise ValueError(
                "window_complete=True requires status 'complete' or 'partial' — an "
                "unverified, unavailable or not-configured source cannot claim a "
                "covered window"
            )

    def is_complete_for(
        self,
        *,
        resource_type: str | None = None,
        region: str | None = None,
        arn: str | None = None,
        event_source: str | None = None,
        event_name: str | None = None,
        read_only: bool | None = None,
        principal_arn: str | None = None,
        event_category: str | None = None,
    ) -> bool:
        """Whether this coverage verifiably extends to the given usage.

        A ``partial`` coverage is still *complete for* the specific ARNs,
        actions and identities its verified selector scope includes — that
        is the point of carrying the scope. Fails closed: an unverified
        status, an incomplete window, a missing selector scope, an
        uncovered type/region, or a dimension the selector narrows but
        this call does not supply answers ``False`` — a trail recording
        only one bucket must not verify another, and a trail filtering by
        ``userIdentity.arn`` must not verify a principal it never named.
        A ``partial`` coverage is additionally anchored to its verified
        resource types and regions: when the coverage restricts either
        dimension, a call that does not supply it answers ``False`` — an
        unrestricted scope must not certify a usage that cannot be
        located inside the verified subset (fail-closed).
        ``resource_type`` reaches the selector query as CloudTrail's
        ``resources.type`` field, so data-event selectors narrowing it
        (as AWS requires, alongside ``eventCategory``) can be certified
        when the type is supplied. Dimensions no selector narrows are
        unconstrained and need not be supplied; conditions on fields
        outside these parameters (``eventType``, ``userAgent``,
        ``errorMessage``, …) can never be certified, so such trails
        always answer ``False`` — by design.
        """
        if self.status not in (CoverageStatus.COMPLETE, CoverageStatus.PARTIAL):
            return False
        if not self.window_complete:
            return False
        if self.selector_scope is None:
            return False
        if resource_type is not None and resource_type not in self.resource_types:
            return False
        if region is not None and region not in self.regions:
            return False
        if self.status is CoverageStatus.PARTIAL:
            # A partial coverage is verified only for its recorded resource
            # types and regions: when the call does not supply a restricted
            # dimension, the usage cannot be located inside the verified
            # subset, so even an unrestricted scope must not certify it.
            if self.resource_types and resource_type is None:
                return False
            if self.regions and region is None:
                return False
        dimensions = (
            resource_type,
            region,
            arn,
            event_source,
            event_name,
            read_only,
            principal_arn,
            event_category,
        )
        if not any(value is not None for value in dimensions) and self.status is not CoverageStatus.COMPLETE:
            return False
        query: dict[str, Any] = {
            FIELD_RESOURCES_ARN: arn,
            FIELD_RESOURCES_TYPE: resource_type,
            FIELD_EVENT_SOURCE: event_source,
            FIELD_EVENT_NAME: event_name,
            FIELD_READ_ONLY: read_only,
            FIELD_USER_IDENTITY_ARN: principal_arn,
            FIELD_EVENT_CATEGORY: event_category,
            FIELD_AWS_REGION: region,
        }
        return self.selector_scope.certifies(query)

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "status": self.status.value,
            "resource_types": list(self.resource_types),
            "regions": list(self.regions),
            "window_complete": self.window_complete,
        }
        if self.selector_scope is not None:
            doc["selector_scope"] = self.selector_scope.to_dict()
        return doc


@dataclass
class ActivityCoverage:
    """What the collected activity window verifiably covers, per event category.

    ``management_events`` describes the ``lookup_events`` side (the AWS API
    covers management events only); ``data_events`` describes the S3/Athena
    side (Task 8.2+), which stays ``not_configured``/``unknown`` until the
    user's own trail actually delivers data events.
    """

    management_events: EventCoverage = field(default_factory=EventCoverage)
    data_events: EventCoverage = field(default_factory=EventCoverage)

    def to_dict(self) -> dict[str, Any]:
        return {
            "management_events": self.management_events.to_dict(),
            "data_events": self.data_events.to_dict(),
        }


@dataclass
class ActivityLog:
    """Result of the dynamic collection stage.

    ``coverage`` is optional: ``None`` (the pre-Task-8 shape) serializes to
    no ``coverage`` key at all, keeping old snapshots byte-identical.
    """

    window: ActivityWindow
    events: list[ActivityEvent]
    usage: dict[tuple[str, str], UsageSummary] = field(default_factory=dict)
    coverage: ActivityCoverage | None = None

    def to_dict(self, *, include_events: bool = True) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "window": self.window.to_dict(),
            "usage": {
                f"{kind}:{name}": summary.to_dict() for (kind, name), summary in sorted(self.usage.items())
            },
        }
        if self.coverage is not None:
            doc["coverage"] = self.coverage.to_dict()
        if include_events:
            doc["events"] = [event.to_dict() for event in self.events]
        else:
            doc["events"] = f"omitted ({len(self.events)} events)"
        return doc


def summarize_usage(events: list[ActivityEvent]) -> dict[tuple[str, str], UsageSummary]:
    """Aggregate raw events into per-principal usage summaries.

    Args:
        events: Parsed activity events from one collection window.

    Returns:
        Mapping of ``(kind, name)`` to the aggregated :class:`UsageSummary`.
    """
    usage: dict[tuple[str, str], UsageSummary] = {}
    for event in events:
        key = (event.principal.kind.value, event.principal.name)
        summary = usage.setdefault(key, UsageSummary())
        summary.event_count += 1
        summary.action_counts[event.action] = summary.action_counts.get(event.action, 0) + 1
        if event.is_error:
            summary.error_event_count += 1
            summary.error_action_counts[event.action] = summary.error_action_counts.get(event.action, 0) + 1
        if summary.first_seen is None or event.time < summary.first_seen:
            summary.first_seen = event.time
        if summary.last_seen is None or event.time > summary.last_seen:
            summary.last_seen = event.time
    return usage
