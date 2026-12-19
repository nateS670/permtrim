"""Parse Athena query results into activity models (Task 8.3).

Pipeline position:

    CloudTrail trail -> S3 delivery -> Athena/Glue table -> (8.2) transport
        -> **this module** (8.3 record parser) -> (8.4) coverage wiring -> (8.5) decisions

What this layer is
------------------
A pure function from
:class:`~permtrim.collectors.cloudtrail_athena.AthenaQueryResult` to
:class:`~permtrim.models.activity.ActivityEvent` — the parsing half of the
S3/Athena side of Task 8. No API calls, no collector registration, no CLI
flag, no snapshot merge (8.4), no analyzer semantics (8.5); the
``lookup_events`` parser in :mod:`permtrim.collectors.aws_collector` is
untouched.

The row contract
----------------
Each row must carry ONE full CloudTrail record as JSON in a single
column — ``message`` by default (:data:`DEFAULT_RECORD_COLUMN`),
overridable for whatever the 8.4 query-construction layer settles on. Why
a full record and not SQL-selected typed columns:

* :class:`~permtrim.models.activity.ActivityEvent` needs the *nested*
  record data — ``userIdentity`` (with the assumed-role session folded
  back onto the durable role), ``resources`` (the
  ``[{type, ARN}]`` array), ``eventCategory``, ``readOnly``,
  ``errorCode``;
* Athena's ``GetQueryResults`` serializes STRUCT/ARRAY columns as lossy
  Hive-text strings (``{arn=..., accountId=...}``), so typed-column rows
  are not a reliable parse source;
* a full-record JSON column is table-layout agnostic: JSON-serde tables
  with a ``message`` column deliver it natively, and typed/parquet
  layouts can produce it with ``CAST``/``to_json`` in the SELECT — that
  SQL is 8.4's decision; this module only pins what its input must look
  like.

Parsing rules mirror the ``lookup_events`` parser on purpose — the same
skip rules, so both transports feed identical models:

* ``event_id`` <- ``eventID``;
* ``principal`` <- ``userIdentity`` via the shared resolver
  (:func:`cloudtrail_shared._resolve_cloudtrail_principal` — imported,
  not duplicated);
* ``service``/``action`` <- ``_service_from_event_source`` + eventName;
* ``is_error`` <- ``errorCode``/``errorMessage`` (the code is kept when
  a string);
* ``read_only`` <- ``readOnly`` (bool or ``"true"``/``"false"`` string);
* ``event_category`` <- ``eventCategory`` (free string: ``Data`` /
  ``Management``);
* ``resources`` <- ``resources`` normalized to ``{"type": ..., "arn": ...}``
  (CloudTrail writes the ARN key as ``ARN`` in record JSON; both the
  ``ARN`` and ``arn`` spellings — and ``type``/``Type`` — are read, and
  only non-empty values survive);
* ``ingestion_source`` = ``cloudtrail:s3-athena`` (the label the
  activity models reserve for this pipeline).

Skipped rows (with a warning, never a crash): a NULL/empty record cell,
corrupt record JSON, a JSON value that is not an object, a non-API
``eventType`` (``AwsServiceEvent``, ``Insight``, ...), a record without
``eventSource``/``eventName``, or one without a usable ``eventTime``.

Deliberately NOT here: SQL construction (8.4 — including the date-range
partition filters the 8.2 cost discipline demands), the
duplicate-record policy (S3 delivery can repeat records; deduplication
is an ingestion decision — a duplicate parses as a duplicated event),
and any coverage bookkeeping (8.4/8.5).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import Any

from ..errors import CollectorConfigError
from ..models.activity import ActivityEvent
from .cloudtrail_athena import AthenaQueryResult
from .cloudtrail_shared import (
    _coerce_bool,
    _parse_iso_utc,
    _resolve_cloudtrail_principal,
    _service_from_event_source,
)

__all__ = [
    "ATHENA_INGESTION_SOURCE",
    "DEFAULT_RECORD_COLUMN",
    "parse_athena_events",
]

LOGGER = logging.getLogger(__name__)

ATHENA_INGESTION_SOURCE = "cloudtrail:s3-athena"
"""Ingestion-source label the activity models reserve for this pipeline."""

DEFAULT_RECORD_COLUMN = "message"
"""Default name of the column carrying one full CloudTrail record JSON."""


def _load_record(cell: str | None, *, record_column: str, row_index: int) -> dict[str, Any] | None:
    """Decode one row's record JSON; ``None`` (logged) when unusable."""
    if not isinstance(cell, str) or not cell.strip():
        LOGGER.warning(
            "Athena row %d carries no record in column %r — skipped",
            row_index,
            record_column,
        )
        return None
    try:
        record = json.loads(cell)
    except json.JSONDecodeError:
        LOGGER.warning("Athena row %d has corrupt record JSON — skipped", row_index)
        return None
    if not isinstance(record, dict):
        LOGGER.warning("Athena row %d record JSON is not an object — skipped", row_index)
        return None
    return record


def _resources_of(record: Mapping[str, Any]) -> list[dict[str, str]]:
    """Normalize CloudTrail ``resources`` entries to ``{"type"/"arn"}`` dicts.

    Only non-empty string values are kept (an entry with neither is
    dropped, so is a non-object entry); anything that is not a list
    reads as no resources — never as a parse failure.
    """
    raw = record.get("resources")
    if not isinstance(raw, list):
        return []
    normalized: list[dict[str, str]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        resource: dict[str, str] = {}
        resource_type = entry.get("type") or entry.get("Type")
        if isinstance(resource_type, str) and resource_type.strip():
            resource["type"] = resource_type.strip()
        arn = entry.get("ARN") or entry.get("arn")
        if isinstance(arn, str) and arn.strip():
            resource["arn"] = arn.strip()
        if resource:
            normalized.append(resource)
    return normalized


def _parse_record(record: Mapping[str, Any]) -> ActivityEvent | None:
    """Map one decoded CloudTrail record onto an :class:`ActivityEvent`.

    Returns ``None`` (with a log line) for records that carry no
    principal action — the same rules the ``lookup_events`` parser
    applies: non-API events, records missing ``eventSource``/
    ``eventName``, or records without a usable timestamp.
    """
    event_type = record.get("eventType")
    if event_type is not None and event_type != "AwsApiCall":
        LOGGER.debug("Skipping non-API Athena record (eventType=%s)", event_type)
        return None

    event_source = str(record.get("eventSource") or "").strip()
    event_name = str(record.get("eventName") or "").strip()
    if not event_source or not event_name:
        LOGGER.warning("Athena record %s has no source/action; skipped", record.get("eventID"))
        return None

    event_time = _parse_iso_utc(record.get("eventTime"))
    if event_time is None:
        LOGGER.warning("Athena record %s has no usable timestamp; skipped", record.get("eventID"))
        return None

    error_code = record.get("errorCode")
    is_error = bool(error_code or record.get("errorMessage"))
    event_id = record.get("eventID")
    event_category = record.get("eventCategory")
    service = _service_from_event_source(event_source)
    return ActivityEvent(
        event_id=event_id if isinstance(event_id, str) and event_id.strip() else None,
        time=event_time,
        principal=_resolve_cloudtrail_principal(record, None),
        service=service,
        action=f"{service}:{event_name}",
        event_source=event_source,
        event_name=event_name,
        is_error=is_error,
        error_code=error_code if isinstance(error_code, str) else None,
        read_only=_coerce_bool(record.get("readOnly")),
        event_category=(
            event_category if isinstance(event_category, str) and event_category.strip() else None
        ),
        resources=_resources_of(record),
        ingestion_source=ATHENA_INGESTION_SOURCE,
    )


def parse_athena_events(
    result: AthenaQueryResult,
    *,
    record_column: str = DEFAULT_RECORD_COLUMN,
) -> list[ActivityEvent]:
    """Parse an Athena query result's rows into :class:`ActivityEvent` models.

    Args:
        result: A finished :class:`AthenaQueryResult` (Task 8.2) whose rows
            each carry one full CloudTrail record JSON in ``record_column``
            (see the module docstring's row contract).
        record_column: Name of the column holding the record JSON —
            ``"message"`` by default, overridable for whatever shape the
            8.4 query-construction layer settles on.

    Raises:
        CollectorConfigError: ``record_column`` is not among the result's
            columns — the query and the parser disagree on the row shape;
            fix the SELECT (or the column name), not the data.

    Returns:
        The parsed events, row order preserved; rows that carry no usable
        record are skipped with a warning (NULL cell, corrupt JSON, a
        non-object JSON value, non-API ``eventType``, missing
        ``eventSource``/``eventName``, or no usable ``eventTime``) — the
        same rules the ``lookup_events`` parser applies.
    """
    if record_column not in result.columns:
        raise CollectorConfigError(
            f"record_column {record_column!r} is not among the Athena result's columns "
            f"({result.columns!r}) — the query must select each record's full JSON "
            "under that column (see the cloudtrail_athena_parser row contract)."
        )
    events: list[ActivityEvent] = []
    for row_index, row in enumerate(result.rows_as_dicts()):
        record = _load_record(row.get(record_column), record_column=record_column, row_index=row_index)
        if record is None:
            continue
        event = _parse_record(record)
        if event is not None:
            events.append(event)
    LOGGER.info("Parsed %d activity events from Athena result %s", len(events), result.query_id)
    return events
