"""Athena data-event ingestion stage (Task 8.4).

Pipeline position:

    CloudTrail trail -> S3 delivery -> Athena/Glue table
        -> (8.2) transport -> (8.3) record parser
        -> **this module** (8.4 ingestion: query + verify + filter + dedupe)
        -> (8.4) coverage wiring -> (8.5) decisions

What this layer is
------------------
The composition that finally connects the Task 8.2 transport to real
CloudTrail data: build the day-bounded record query
(:mod:`permtrim.collectors.cloudtrail_athena_query`), execute it through
the injected :class:`~permtrim.collectors.cloudtrail_athena.CloudTrailAthenaClient`,
parse the rows with the Task 8.3 parser, then apply the ingestion-stage
decisions the earlier slices deliberately deferred:

* **Window precision** — the SQL partition bounds are day-granular, so
  events outside the requested window's edges are trimmed here, after
  parsing.
* **Category discipline** — this pipeline exists to read *data* events
  (the ``lookup_events`` transport already provides management events,
  so keeping them would double-count usage): only events whose parsed
  ``eventCategory`` equals the requested category survive. The filter
  runs in Python even when the SQL also filters, because the two must
  agree even if the table's category column is misconfigured.
* **Duplicate policy** — S3 delivery can repeat records and overlapping
  partitions can repeat rows; duplicates by ``eventID`` are dropped
  (first occurrence wins; events without an ``eventID`` cannot be
  identified as duplicates and are kept).
* **Window evidence** — before the record query, the stage runs the
  metastore-only ``SHOW PARTITIONS`` (with ``header=False`` — UTILITY
  statements carry no SELECT header row) and checks that every day of
  the window has a partition. A missing day cannot be distinguished
  from "no events that day", so verification failure keeps
  ``window_verified=False`` (the coverage layer then refuses
  ``window_complete`` — fail-closed). A failed verification never
  blocks the record query: the events are facts either way.

Errors: partition-verification failures degrade to
``window_verified=False`` with a warning; the record query's errors
propagate to the caller (the AWS collector marks the data side
``unavailable``).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from ..errors import CollectorError
from ..models.activity import ActivityEvent, ActivityWindow
from .cloudtrail_athena import CloudTrailAthenaClient
from .cloudtrail_athena_parser import parse_athena_events
from .cloudtrail_athena_query import (
    CloudTrailTableSpec,
    build_partition_list_query,
    build_record_query,
    parse_partition_values,
    partitions_cover_window,
)

__all__ = ["AthenaIngestionResult", "ingest_athena_events"]

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class AthenaIngestionResult:
    """Outcome of one data-event ingestion run.

    Attributes:
        events: The kept events — requested category only, inside the
            window, deduplicated by ``eventID`` (first occurrence wins).
        window_verified: Whether every day of the window had a partition
            in the table (fail-closed: ``False`` also covers a failed
            verification, never a silent pass).
        data_scanned_bytes: ``Statistics.DataScannedInBytes`` of the
            record query, as reported by Athena.
    """

    events: list[ActivityEvent]
    window_verified: bool
    data_scanned_bytes: int | None


def ingest_athena_events(
    client: CloudTrailAthenaClient,
    spec: CloudTrailTableSpec,
    window: ActivityWindow,
    *,
    event_category: str = "Data",
) -> AthenaIngestionResult:
    """Run the data-event ingestion stage for one window.

    Args:
        client: The Task 8.2 Athena transport (queries run against the
            table described by ``spec``).
        spec: The table's schema knowledge (partition scheme, record
            column, optional category column).
        window: The exact requested window — partition bounds are
            day-granular, so events are trimmed to these edges here.
        event_category: The single CloudTrail event category this
            pipeline ingests (``Data`` — management events already
            arrive through ``lookup_events``).

    Raises:
        permtrim.errors.CollectorError: the record query itself failed
            (auth, throttling, a FAILED/CANCELLED query, ...). A failed
            partition *verification* does NOT raise — it degrades to
            ``window_verified=False``.

    Returns:
        The :class:`AthenaIngestionResult` of the run.
    """
    # 1. Window evidence: metastore-only, cheap, fail-closed.
    window_verified = False
    try:
        partition_result = client.execute_query(build_partition_list_query(spec), header=False)
        present = parse_partition_values(partition_result.rows, spec)
        window_verified = partitions_cover_window(present, window, spec)
        if not window_verified:
            LOGGER.warning(
                "Athena table %s.%s: partitions (%d) do not cover every day of the "
                "window %s..%s — window completeness cannot be verified",
                spec.database,
                spec.table,
                len(present),
                window.start.isoformat(),
                window.end.isoformat(),
            )
    except CollectorError as exc:
        LOGGER.warning(
            "Partition verification for %s.%s failed (%s: %s) — the window is treated as unverified",
            spec.database,
            spec.table,
            type(exc).__name__,
            exc,
        )

    # 2. The day-bounded record query (Task 8.3 row contract).
    result = client.execute_query(build_record_query(spec, window))
    parsed = parse_athena_events(result, record_column=spec.record_column)

    # 3. Category, window and duplicate discipline.
    kept: list[ActivityEvent] = []
    seen_event_ids: set[str] = set()
    dropped_category = 0
    dropped_window = 0
    dropped_duplicate = 0
    for event in parsed:
        if event.event_category != event_category:
            dropped_category += 1
            continue
        if not window.start <= event.time <= window.end:
            dropped_window += 1
            continue
        if event.event_id is not None:
            if event.event_id in seen_event_ids:
                dropped_duplicate += 1
                continue
            seen_event_ids.add(event.event_id)
        kept.append(event)
    if dropped_category or dropped_window or dropped_duplicate:
        LOGGER.info(
            "Athena ingestion kept %d of %d parsed records "
            "(dropped: %d other-category, %d out-of-window, %d duplicates)",
            len(kept),
            len(parsed),
            dropped_category,
            dropped_window,
            dropped_duplicate,
        )
    LOGGER.info(
        "Athena data-event ingestion: %d events, window verified=%s, %d bytes scanned",
        len(kept),
        window_verified,
        result.data_scanned_bytes or 0,
    )
    return AthenaIngestionResult(
        events=kept,
        window_verified=window_verified,
        data_scanned_bytes=result.data_scanned_bytes,
    )
