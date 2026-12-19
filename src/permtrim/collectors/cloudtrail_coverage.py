"""Translate CloudTrail trail settings onto the activity-coverage models (Task 8.4).

Pipeline position:

    CloudTrail trail settings (DescribeTrails + GetEventSelectors)
        -> **this module** (8.4 coverage translation, pure) -> unified snapshot

What this layer is
------------------
A pure translation from the CloudTrail trail configuration APIs onto
the Task 8.1 coverage models. No API calls, no boto3 import, no clock:
the AWS collector fetches ``describe_trails`` / ``get_event_selectors``
responses and hands them to :func:`translate_data_event_coverage` and
:func:`translate_management_coverage`; the functions return
:class:`~permtrim.models.activity.EventCoverage` values ready for the
unified snapshot.

The standing assumption (the collector's, documented here because every
claim below rests on it): the Athena table the pipeline queries is fed
by the S3 delivery of the trails returned by ``describe_trails`` in the
queried account and region. A table aggregating some other source makes
these coverage claims wrong — the pipeline cannot detect that.

Data events — what a trail verifiably records
----------------------------------------------
Data events reach the table only through event selectors, so the
selectors are the coverage evidence, translated fail-closed:

* **Advanced selectors** (``AdvancedEventSelectors``): an entry is a
  data-event selector when it carries ``eventCategory`` ``Equals``
  ``Data`` — AWS requires exactly that form for data events (and
  ``resources.type`` ``Equals``, one per entry). Every FieldSelector of
  a data entry becomes a :class:`SelectorCondition`, so the 8.1 group
  logic (per-field SELECT-OR / DESELECT-AND, fields AND, groups OR)
  answers "would this trail provably capture this usage?".
* **Basic selectors** (``EventSelectors``): only ``DataResources``
  entries record data events, and only for the three AWS-supported
  basic types. Each ``DataResources`` entry becomes one
  :class:`SelectorGroup`: a ``resources.type`` ``Equals`` condition plus
  ARN conditions translated per the documented basic-selector matching
  rules:

  - ``AWS::S3::Object`` — ``arn:aws:s3`` (or ``arn:aws:s3:::``) means
    all objects in all buckets (no ARN condition); a bare bucket ARN
    (no ``/``) means every object in that bucket, translated as
    ``StartsWith`` of the bucket ARN plus ``/`` so a same-prefix bucket
    name can never be over-certified; any other value is an explicit
    object prefix (``StartsWith``).
  - ``AWS::Lambda::Function`` — ``arn:aws:lambda`` means every function
    (no ARN condition); a value ending ``:*`` matches the function and
    its qualified forms and is translated conservatively as
    ``StartsWith`` without the ``*`` (the unqualified ARN itself then
    fails certification — under-claiming is the safe direction); any
    other value is an exact function ARN (``Equals`` — AWS documents
    function ARNs as exact).
  - ``AWS::DynamoDB::Stream`` — ``arn:aws:dynamodb`` means every table
    (no ARN condition); any other value is a stream ARN (``Equals``).
  - Any other ``Type`` has unknown matching semantics and contributes
    nothing.

  When any value of one ``DataResources`` entry means "all ARNs", the
  whole entry's group carries no ARN conditions — CloudTrail ORs the
  values, so ``all`` OR anything is ``all``. ``ReadWriteType``
  ``ReadOnly`` / ``WriteOnly`` adds a ``readOnly`` condition; ``All``
  (or absent, the documented default) adds none; any other value makes
  the selector untrusted and it contributes nothing.
* A trail that is not logging (``IsLogging`` false or missing — shadow /
  deleted / stopped trails) records nothing and cannot make the data
  coverage "unknown" either: it is skipped entirely.
* A single-region trail only records its own region's events: its
  contribution is anchored to ``HomeRegion`` (a single-region trail
  without a readable ``HomeRegion`` contributes nothing — its events
  cannot be located). Multi-region trails record every region, which
  the flat ``regions`` list cannot enumerate, so they add no region
  restriction (see below for what that means for certification).
* Data-event coverage is **never** ``complete``: a trail's data
  selectors are type-anchored (``resources.type`` is required), and the
  universe of data-event types is open-ended, so the honest ceiling is
  ``partial`` with the verified types recorded.
* **No data selectors anywhere, all inspected → ``not_configured``** —
  the Task 8.1 model's demanded distinction: "never selected" is a
  coverage status, never an empty selector scope masquerading as
  "verifiably records everything". Conversely, if any logging trail's
  selectors could not be read, "no data events" cannot be proven, so
  the answer is ``unknown`` (fail-closed).
* ``window_complete`` additionally requires every *contributing* trail
  to predate the window start (``CreateTimestamp``), so a trail created
  mid-window never certifies a window older than itself — and a missing
  ``CreateTimestamp`` fails closed. What this cannot see: a trail paused
  and resumed mid-window leaves no trace in these APIs; on Glue-loaded
  tables the resulting delivery gap usually surfaces as a missing
  partition (the ingestion layer's window verification catches that),
  but on partition-projection tables it does not.

Region semantics (a model limitation, honestly applied): the flat
``regions`` list certifies only the regions it names. All-contributing-
trails-multi-region → ``regions`` stays empty, which anchors nothing
for region-less queries yet fails any region-supplied one (the
enumerable Regions are not known). Any contributing single-region trail
→ ``regions`` holds those trails' home regions, and an unanchored
(region-less) query then fails certification too. Both directions
under-claim rather than over-claim; that is the fail-closed bias of the
8.1 model applied unchanged.

Management events — the lookup_events side
-------------------------------------------
:func:`translate_management_coverage` describes the ``lookup_events``
transport: CloudTrail's per-region event history, which records
management events for the last 90 days regardless of trail
configuration, with no selectors of its own. The coverage is therefore
``complete`` only when the whole requested window lay within the 90-day
reach and the event cap was not hit; otherwise it is ``partial`` with
``window_complete`` unset. ``selector_scope`` is an explicitly
unrestricted scope (no groups) — the positive claim "nothing was
filtered", which is true for event history — and ``regions`` holds the
one queried region when known.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..models.activity import (
    FIELD_EVENT_CATEGORY,
    FIELD_READ_ONLY,
    FIELD_RESOURCES_ARN,
    FIELD_RESOURCES_TYPE,
    ActivityWindow,
    CoverageStatus,
    EventCoverage,
    SelectorCondition,
    SelectorGroup,
    SelectorOperator,
    SelectorScope,
)

__all__ = [
    "TrailSelectorEvidence",
    "data_events_configured",
    "trail_is_logging",
    "translate_data_event_coverage",
    "translate_management_coverage",
]

LOGGER = logging.getLogger(__name__)

S3_OBJECT_TYPE = "AWS::S3::Object"
LAMBDA_FUNCTION_TYPE = "AWS::Lambda::Function"
DYNAMODB_STREAM_TYPE = "AWS::DynamoDB::Stream"

_ALL_S3_ARN_VALUES = frozenset({"arn:aws:s3", "arn:aws:s3:::"})
_ALL_LAMBDA_ARN_VALUE = "arn:aws:lambda"
_ALL_DYNAMODB_ARN_VALUE = "arn:aws:dynamodb"

# Values CloudTrail's ReadWriteType can take; the documented default is All.
_READ_WRITE_TYPES = frozenset({"ReadOnly", "WriteOnly", "All"})


@dataclass(frozen=True)
class TrailSelectorEvidence:
    """One trail's settings plus the event selectors fetched for it.

    Attributes:
        trail: One ``describe_trails`` ``trailList`` entry (``Name``,
            ``IsLogging``, ``IsMultiRegionTrail``, ``HomeRegion``,
            ``CreateTimestamp``, ``HasCustomEventSelectors``, ...).
        selectors: The ``get_event_selectors`` response for the trail
            (``EventSelectors`` and/or ``AdvancedEventSelectors``), the
            synthesized management-only default when the trail has no
            custom selectors, or ``None`` when the fetch failed — an
            unreadable selector set never certifies anything and never
            proves "no data events" either.
    """

    trail: Mapping[str, Any]
    selectors: Mapping[str, Any] | None


def trail_is_logging(trail: Mapping[str, Any]) -> bool:
    """Whether the trail is currently logging (missing/false → not logging)."""
    return bool(trail.get("IsLogging"))


# --------------------------------------------------------------------------- #
# Data events: selector translation
# --------------------------------------------------------------------------- #


def _read_write_condition(read_write_type: Any) -> SelectorCondition | None:
    """Basic-selector ``ReadWriteType`` as a ``readOnly`` condition (None = All)."""
    if read_write_type == "ReadOnly":
        return SelectorCondition(field=FIELD_READ_ONLY, operator="Equals", value=True)
    if read_write_type == "WriteOnly":
        return SelectorCondition(field=FIELD_READ_ONLY, operator="Equals", value=False)
    return None


def _arn_conditions(resource_type: str, value: str) -> list[SelectorCondition] | None:
    """One basic-selector value as ARN conditions; ``None`` = unknown semantics.

    ``[]`` (empty list, not None) is the strongest translation: the value
    covers every ARN of the type, so the group carries no ARN condition.
    """
    if resource_type == S3_OBJECT_TYPE:
        if value in _ALL_S3_ARN_VALUES:
            return []
        if "/" not in value:
            # A bare bucket ARN: every object in the bucket, boundary-exact —
            # appending '/' prevents certifying a same-prefix bucket name.
            return [SelectorCondition(field=FIELD_RESOURCES_ARN, operator="StartsWith", value=value + "/")]
        return [SelectorCondition(field=FIELD_RESOURCES_ARN, operator="StartsWith", value=value)]
    if resource_type == LAMBDA_FUNCTION_TYPE:
        if value == _ALL_LAMBDA_ARN_VALUE:
            return []
        if value.endswith(":*"):
            # Qualified-function wildcard: keep the prefix, drop the '*' — the
            # unqualified ARN then fails certification (under-claim, never over).
            return [SelectorCondition(field=FIELD_RESOURCES_ARN, operator="StartsWith", value=value[:-1])]
        # AWS documents basic-selector Lambda function ARNs as exact.
        return [SelectorCondition(field=FIELD_RESOURCES_ARN, operator="Equals", value=value)]
    if resource_type == DYNAMODB_STREAM_TYPE:
        if value == _ALL_DYNAMODB_ARN_VALUE:
            return []
        return [SelectorCondition(field=FIELD_RESOURCES_ARN, operator="Equals", value=value)]
    LOGGER.warning(
        "Unknown basic-selector DataResources type %r — matching semantics unknown, "
        "the entry contributes no coverage",
        resource_type,
    )
    return None


def _basic_data_groups(selector: Mapping[str, Any]) -> list[SelectorGroup]:
    """One basic ``EventSelectors`` entry's DataResources as selector groups."""
    read_write_type = selector.get("ReadWriteType", "All")
    if read_write_type not in _READ_WRITE_TYPES:
        LOGGER.warning(
            "Unknown ReadWriteType %r — the selector is untrusted and contributes nothing",
            read_write_type,
        )
        return []
    read_write = _read_write_condition(read_write_type)
    groups: list[SelectorGroup] = []
    for resource in selector.get("DataResources") or []:
        if not isinstance(resource, dict):
            continue
        resource_type = resource.get("Type")
        values = resource.get("Values")
        if not (
            isinstance(resource_type, str)
            and resource_type
            and isinstance(values, list)
            and values
            and all(isinstance(value, str) and value for value in values)
        ):
            LOGGER.warning("Malformed DataResources entry %r — contributes nothing", resource)
            continue
        arn_conditions: list[SelectorCondition] = []
        unknown_semantics = False
        for value in values:
            conditions = _arn_conditions(resource_type, value)
            if conditions is None:
                unknown_semantics = True  # unknown matching: this entry contributes nothing
                break
            if not conditions:
                arn_conditions = []  # "all ARNs of the type" ORs away any other value
                break
            arn_conditions.extend(conditions)
        if unknown_semantics:
            continue
        group_conditions = [
            SelectorCondition(field=FIELD_RESOURCES_TYPE, operator="Equals", value=resource_type)
        ]
        group_conditions.extend(arn_conditions)
        if read_write is not None:
            group_conditions.append(read_write)
        groups.append(SelectorGroup(conditions=tuple(group_conditions)))
    return groups


def _advanced_conditions(entry: Mapping[str, Any]) -> list[SelectorCondition] | None:
    """One advanced entry's FieldSelectors as conditions; ``None`` = malformed."""
    conditions: list[SelectorCondition] = []
    for field_selector in entry.get("FieldSelectors") or []:
        if not isinstance(field_selector, dict):
            return None
        field = field_selector.get("Field")
        operator = field_selector.get("Operator")
        values = field_selector.get("Values")
        if not (
            isinstance(field, str)
            and field
            and isinstance(operator, str)
            and operator
            and isinstance(values, list)
            and values
            and all(isinstance(value, str) and value for value in values)
        ):
            return None
        for value in values:
            conditions.append(SelectorCondition(field=field, operator=operator, value=value))
    return conditions or None


def _is_data_advanced_entry(entry: Mapping[str, Any]) -> bool:
    """Whether an advanced entry is a data-event selector.

    AWS requires data-event advanced selectors to carry ``eventCategory``
    ``Equals`` ``Data``; entries without it record management events.
    """
    for field_selector in entry.get("FieldSelectors") or []:
        if not isinstance(field_selector, dict):
            continue
        if field_selector.get("Field") != FIELD_EVENT_CATEGORY or field_selector.get("Operator") != "Equals":
            continue
        values = field_selector.get("Values")
        if isinstance(values, list) and "Data" in values:
            return True
    return False


@dataclass(frozen=True)
class _DataSelectorInfo:
    """What the data-side evidence verifiably certifies (an internal summary)."""

    groups: tuple[SelectorGroup, ...]
    resource_types: tuple[str, ...]
    regions: tuple[str, ...]
    any_selectors_unknown: bool
    all_trails_predate_window: bool


def _advanced_resource_type(conditions: list[SelectorCondition]) -> str | None:
    """The ``resources.type`` Equals value of an advanced data entry, if any."""
    for condition in conditions:
        if condition.field == FIELD_RESOURCES_TYPE and condition.operator == SelectorOperator.EQUALS:
            return str(condition.value)
    return None


def _collect_data_selector_info(
    evidence: list[TrailSelectorEvidence] | None, window: ActivityWindow | None
) -> _DataSelectorInfo:
    """Summarize the data-side evidence (pure; see the module docstring).

    ``window=None`` skips the trail-creates-before-window check (used by
    :func:`data_events_configured`, whose answer is window-independent).
    """
    groups: list[SelectorGroup] = []
    resource_types: set[str] = set()
    regions: set[str] = set()
    any_unknown = evidence is None
    predates_window = True
    for item in evidence or []:
        trail = item.trail
        if not isinstance(trail, dict) or not trail_is_logging(trail):
            continue  # a non-logging trail records nothing and proves nothing
        selectors = item.selectors
        if selectors is None:
            any_unknown = True
            continue
        trail_groups: list[SelectorGroup] = []
        trail_types: set[str] = set()
        advanced = selectors.get("AdvancedEventSelectors")
        if isinstance(advanced, list):
            for entry in advanced:
                if not isinstance(entry, dict) or not _is_data_advanced_entry(entry):
                    continue
                conditions = _advanced_conditions(entry)
                if conditions is None:
                    LOGGER.warning(
                        "Malformed advanced event selector %r — it contributes no "
                        "coverage and 'no data events' cannot be proven",
                        entry,
                    )
                    any_unknown = True  # data events ARE configured — not_configured stays unprovable
                    continue
                trail_groups.append(SelectorGroup(conditions=tuple(conditions)))
                advanced_type = _advanced_resource_type(conditions)
                if advanced_type is not None:
                    trail_types.add(advanced_type)
        else:
            basic = selectors.get("EventSelectors")
            if not isinstance(basic, list):
                any_unknown = True  # neither selector shape: cannot reason about the trail
                continue
            for selector in basic:
                if not isinstance(selector, dict):
                    continue
                entry_groups = _basic_data_groups(selector)
                trail_groups.extend(entry_groups)
                for group in entry_groups:
                    for condition in group.conditions:
                        if (
                            condition.field == FIELD_RESOURCES_TYPE
                            and condition.operator == SelectorOperator.EQUALS
                        ):
                            trail_types.add(str(condition.value))
                if selector.get("DataResources") and not entry_groups:
                    # The selector TRIED to record data events but none of its
                    # entries could be translated — data events exist, so
                    # "not configured" must not be claimed.
                    any_unknown = True
        if not trail_groups:
            continue  # this trail records no data events
        if trail.get("IsMultiRegionTrail"):
            pass  # records every region — unenumerable, adds no restriction
        else:
            home_region = trail.get("HomeRegion")
            if not (isinstance(home_region, str) and home_region.strip()):
                LOGGER.warning(
                    "Single-region trail %r has no readable HomeRegion — its "
                    "events cannot be located, so it contributes no coverage",
                    trail.get("Name"),
                )
                any_unknown = True  # it records data events — not_configured stays unprovable
                continue
            regions.add(home_region.strip())
        created = trail.get("CreateTimestamp")
        if window is not None and not (isinstance(created, datetime) and created <= window.start):
            predates_window = False  # created mid-window (or unknown) — fail closed
        groups.extend(trail_groups)
        resource_types.update(trail_types)
    return _DataSelectorInfo(
        groups=tuple(groups),
        resource_types=tuple(sorted(resource_types)),
        regions=tuple(sorted(regions)),
        any_selectors_unknown=any_unknown,
        all_trails_predate_window=predates_window,
    )


def data_events_configured(evidence: list[TrailSelectorEvidence] | None) -> bool | None:
    """Whether any trail verifiably records data events.

    Returns:
        ``True`` — at least one logging trail contributes data-event
        selectors; ``False`` — no trail does, and every logging trail's
        selectors were read (or synthesized), so "no data events" is
        proven; ``None`` — undeterminable: the trail list itself was
        unreadable, or a logging trail's selectors could not be read, so
        "no data events" cannot be proven.
    """
    info = _collect_data_selector_info(evidence, window=None)
    if info.groups:
        return True
    return None if info.any_selectors_unknown else False


def translate_data_event_coverage(
    evidence: list[TrailSelectorEvidence] | None,
    window: ActivityWindow,
    *,
    window_verified: bool,
) -> EventCoverage:
    """Translate trail-selector evidence into the data-events coverage.

    Args:
        evidence: Per-trail settings plus selectors (``None`` = the trail
            list itself could not be read).
        window: The collection window the coverage describes.
        window_verified: Whether the Athena table verifiably held data for
            every day of the window (partition verification from the
            ingestion stage); ``False`` keeps ``window_complete`` unset.

    Returns:
        The :class:`EventCoverage` for the ``Data`` event category:
        ``partial`` with the contributing selector scope when any trail
        records data events; ``not_configured`` only when "no data events"
        is proven; ``unknown`` when it is not (fail-closed).
    """
    info = _collect_data_selector_info(evidence, window)
    if not info.groups:
        if evidence is None or info.any_selectors_unknown:
            return EventCoverage(status=CoverageStatus.UNKNOWN)
        return EventCoverage(status=CoverageStatus.NOT_CONFIGURED)
    # Data-event coverage is never "complete": selectors are type-anchored
    # and the type universe is open-ended, so the honest ceiling is partial.
    return EventCoverage(
        status=CoverageStatus.PARTIAL,
        resource_types=list(info.resource_types),
        regions=list(info.regions),
        window_complete=window_verified and info.all_trails_predate_window,
        selector_scope=SelectorScope(groups=info.groups),
    )


def translate_management_coverage(
    *,
    region: str | None,
    truncated: bool,
    window_complete: bool,
) -> EventCoverage:
    """Describe the ``lookup_events`` side as the management-events coverage.

    Args:
        region: The region the lookup queried (``None`` = unknown, which
            certifies no specific region).
        truncated: Whether the ``lookup_events`` event cap cut the scan
            short (the collected set is then not the whole window).
        window_complete: Whether the whole requested window lay within the
            90-day reach of CloudTrail's per-region event history (an
            Athena-extended window answers ``False`` — lookup only covered
            its last 90 days).

    Returns:
        The :class:`EventCoverage` for the ``Management`` event category:
        ``complete`` only with a fully reached window and no truncation,
        otherwise ``partial``; the scope is explicitly unrestricted
        (event history filters nothing).
    """
    complete = window_complete and not truncated
    return EventCoverage(
        status=CoverageStatus.COMPLETE if complete else CoverageStatus.PARTIAL,
        resource_types=[],
        regions=[region] if region else [],
        window_complete=complete,
        selector_scope=SelectorScope(),
    )
