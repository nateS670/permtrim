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
  additionally carries the trail-side :class:`SelectorScope` (what the
  user's event selectors actually let through), rejects contradictory
  status/window combinations at construction, and answers per-usage
  completeness via ``EventCoverage.is_complete_for`` — record existence
  for a covered type+region does not prove a *specific* resource was
  captured, because selectors can pin or exclude single ARN prefixes,
  event sources/names, or read/write calls.
* All Task 8 fields are optional and serialize **only when set**: objects
  built before Task 8 (and snapshots without a ``coverage`` block) keep
  producing exactly the same JSON as before.
"""

from __future__ import annotations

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
    "ReadWriteType",
    "SelectorScope",
    "EventCoverage",
    "ActivityCoverage",
    "ActivityLog",
    "summarize_usage",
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


class ReadWriteType(str, Enum):
    """Read/write dimension of a CloudTrail event selector.

    Mirrors CloudTrail's ``ReadWriteType``: ``All`` records every call,
    ``ReadOnly`` only read-like ones (``GetObject``) and ``WriteOnly``
    only write-like ones (``PutObject``).
    """

    ALL = "All"
    READ_ONLY = "ReadOnly"
    WRITE_ONLY = "WriteOnly"


@dataclass
class SelectorScope:
    """What a source's event selectors actually let through (post-filtering).

    CloudTrail selectors narrow event capture beyond region and resource
    type: they can keep only certain ARN prefixes (``resources.ARN``),
    certain ``eventSource``/``eventName`` values, or only read/write calls.
    A record existing for *one* bucket of a covered type in a covered
    region therefore does not mean every resource is covered — the
    analyzer must be able to ask whether *this* ARN or action was
    verifiably captured.

    Semantics (mirroring CloudTrail's ``StartsWith``/``Equals`` terms):

    * empty include/exclude lists mean "no restriction on that dimension";
    * ``resource_arns`` / ``exclude_resource_arns`` hold ARN *prefixes*;
    * exclusion always wins over inclusion, so a selector covering all S3
      *except* one bucket stays expressible — that bucket would otherwise
      silently look covered (fail-closed).
    """

    read_write: ReadWriteType = ReadWriteType.ALL
    resource_arns: list[str] = field(default_factory=list)
    event_sources: list[str] = field(default_factory=list)
    event_names: list[str] = field(default_factory=list)
    exclude_resource_arns: list[str] = field(default_factory=list)
    exclude_event_sources: list[str] = field(default_factory=list)
    exclude_event_names: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Tolerate raw CloudTrail strings ("All"/"ReadOnly"/"WriteOnly");
        # unknown values raise from the enum lookup (fail-closed).
        if isinstance(self.read_write, str) and not isinstance(self.read_write, ReadWriteType):
            self.read_write = ReadWriteType(self.read_write)

    def is_unrestricted(self) -> bool:
        """True when the selector keeps every event of the covered types."""
        return (
            self.read_write is ReadWriteType.ALL
            and not self.resource_arns
            and not self.event_sources
            and not self.event_names
            and not self.exclude_resource_arns
            and not self.exclude_event_sources
            and not self.exclude_event_names
        )

    def covers_arn(self, arn: str) -> bool:
        """Whether an event on ``arn`` passes the selector's ARN terms."""
        if any(arn.startswith(prefix) for prefix in self.exclude_resource_arns):
            return False
        if not self.resource_arns:
            return True
        return any(arn.startswith(prefix) for prefix in self.resource_arns)

    def covers_event(
        self,
        *,
        event_source: str | None = None,
        event_name: str | None = None,
        read_only: bool | None = None,
    ) -> bool:
        """Whether an event matching the given facts passes the selector.

        ``event_source``/``event_name`` are compared for equality; dimensions
        left as ``None`` are not checked on this call.
        """
        if event_source is not None:
            if event_source in self.exclude_event_sources:
                return False
            if self.event_sources and event_source not in self.event_sources:
                return False
        if event_name is not None:
            if event_name in self.exclude_event_names:
                return False
            if self.event_names and event_name not in self.event_names:
                return False
        if read_only is not None:
            if self.read_write is ReadWriteType.READ_ONLY and not read_only:
                return False
            if self.read_write is ReadWriteType.WRITE_ONLY and read_only:
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "read_write": self.read_write.value,
            "resource_arns": list(self.resource_arns),
            "event_sources": list(self.event_sources),
            "event_names": list(self.event_names),
            "exclude_resource_arns": list(self.exclude_resource_arns),
            "exclude_event_sources": list(self.exclude_event_sources),
            "exclude_event_names": list(self.exclude_event_names),
        }


@dataclass
class EventCoverage:
    """Coverage of one CloudTrail event category (``Management`` or ``Data``).

    Defaults are deliberately fail-closed: ``unknown`` status, no verified
    resource types or regions, ``window_complete=False`` and no recorded
    selector scope — an absent verification must never be read as a
    completeness guarantee, or an invisible data source would turn
    unused-looking grants into removable ones.

    ``selector_scope`` records what the source's event selectors let
    through; ``None`` (the default) means the scope was never inspected, and
    ``is_complete_for`` then refuses to answer "complete", because record
    existence for the right type in the right region does not prove the
    *specific* resource was captured. An explicitly unrestricted scope is
    recorded evidence that nothing was filtered.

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
    ) -> bool:
        """Whether this coverage verifiably extends to the given usage.

        A ``partial`` coverage is still *complete for* the specific ARNs,
        regions, actions and read/write-ness its verified scope includes —
        that is the point of carrying the selector scope. Every dimension
        the caller passes is checked; omitted dimensions are skipped.
        Fails closed: an unverified status, an incomplete window, a missing
        selector scope or an uncovered dimension answers ``False``, and a
        ``partial`` coverage without any dimension answers ``False`` too
        (it is only ever complete *for* something).
        """
        if self.status not in (CoverageStatus.COMPLETE, CoverageStatus.PARTIAL):
            return False
        if not self.window_complete:
            return False
        asked = (
            resource_type is not None
            or region is not None
            or arn is not None
            or event_source is not None
            or event_name is not None
            or read_only is not None
        )
        if not asked and self.status is not CoverageStatus.COMPLETE:
            return False
        if self.selector_scope is None:
            return False
        if resource_type is not None and resource_type not in self.resource_types:
            return False
        if region is not None and region not in self.regions:
            return False
        if arn is not None and not self.selector_scope.covers_arn(arn):
            return False
        return self.selector_scope.covers_event(
            event_source=event_source, event_name=event_name, read_only=read_only
        )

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
