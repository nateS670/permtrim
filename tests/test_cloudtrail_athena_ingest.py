"""Unit tests for the Athena data-event ingestion stage (Task 8.4).

A duck-typed fake transport stands in for
:class:`~permtrim.collectors.cloudtrail_athena.CloudTrailAthenaClient`: the
stage's contract is what matters — partition verification first
(``header=False``), then the day-bounded record query, then the ingestion
disciplines (category, window edges, ``eventID`` dedup).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from permtrim.collectors.cloudtrail_athena import AthenaQueryResult
from permtrim.collectors.cloudtrail_athena_ingest import ingest_athena_events
from permtrim.collectors.cloudtrail_athena_query import CloudTrailTableSpec
from permtrim.errors import CollectorOperationError
from permtrim.models.activity import ActivityWindow

WINDOW = ActivityWindow(
    start=datetime(2026, 11, 5, 10, 0, tzinfo=timezone.utc),
    end=datetime(2026, 11, 7, 22, 0, tzinfo=timezone.utc),
    lookback_days=3,
)

SPEC = CloudTrailTableSpec(database="default", table="cloudtrail_events")

ALICE = {
    "type": "IAMUser",
    "principalId": "AIDAEXAMPLEALICE",
    "arn": "arn:aws:iam::111122223333:user/alice",
    "accountId": "111122223333",
    "userName": "alice",
}


def record(event_id: str | None, time: str, category: str = "Data") -> str:
    """One full CloudTrail record JSON as the ``message`` column carries it."""
    doc: dict[str, Any] = {
        "eventVersion": "1.09",
        "eventTime": time,
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "eventType": "AwsApiCall",
        "eventCategory": category,
        "readOnly": "true",
        "userIdentity": ALICE,
        "resources": [{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::corp-data/report.csv"}],
    }
    if event_id is not None:
        doc["eventID"] = event_id
    return json.dumps(doc)


def partition_rows() -> list[list[str]]:
    return [["eventdate=2026/11/05"], ["eventdate=2026/11/06"], ["eventdate=2026/11/07"]]


class FakeAthenaClient:
    """Duck-typed transport: canned results, a call log, optional failures."""

    def __init__(
        self,
        *,
        partitions: list[list[str]] | None = None,
        records: list[str] | None = None,
        partition_error: Exception | None = None,
        record_error: Exception | None = None,
        data_scanned_bytes: int = 4242,
    ) -> None:
        self._partitions = partitions if partitions is not None else partition_rows()
        self._records = records if records is not None else []
        self._partition_error = partition_error
        self._record_error = record_error
        self._data_scanned = data_scanned_bytes
        self.calls: list[tuple[str, bool]] = []  # (sql, header)

    def execute_query(self, sql: str, *, header: bool = True) -> AthenaQueryResult:
        self.calls.append((sql, header))
        if sql.startswith("SHOW PARTITIONS"):
            if self._partition_error is not None:
                raise self._partition_error
            return AthenaQueryResult(
                query_id="qid-partitions", sql=sql, columns=["partition"], rows=self._partitions
            )
        if self._record_error is not None:
            raise self._record_error
        return AthenaQueryResult(
            query_id="qid-records",
            sql=sql,
            columns=["message"],
            rows=[[cell] for cell in self._records],
            data_scanned_bytes=self._data_scanned,
        )


# --------------------------------------------------------------------------- #
# submission grammar: which query, with which header flag
# --------------------------------------------------------------------------- #


def test_partition_query_submitted_without_header_then_record_query_with_header() -> None:
    client = FakeAthenaClient()
    ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]

    assert [header for sql, header in client.calls] == [False, True]
    partition_sql, _ = client.calls[0]
    assert partition_sql == 'SHOW PARTITIONS "default"."cloudtrail_events"'
    record_sql, _ = client.calls[1]
    assert record_sql == "\n".join(
        [
            'SELECT "message"',
            'FROM "default"."cloudtrail_events"',
            "WHERE \"eventdate\" >= '2026/11/05'",
            "AND \"eventdate\" <= '2026/11/07'",
        ]
    )


# --------------------------------------------------------------------------- #
# ingestion disciplines: category, window edges, dedup
# --------------------------------------------------------------------------- #


def test_kept_events_are_category_filtered_window_trimmed_and_deduplicated() -> None:
    client = FakeAthenaClient(
        records=[
            record("id-1", "2026-11-06T10:00:00Z"),  # in window, Data — kept
            record("id-mgmt", "2026-11-06T11:00:00Z", category="Management"),  # other category — dropped
            record("id-early", "2026-11-05T09:00:00Z"),  # same partition day, before window start — dropped
            record("id-1", "2026-11-06T12:00:00Z"),  # duplicate eventID — first occurrence wins
            record("id-late", "2026-11-07T23:00:00Z"),  # after window end — dropped
            record(None, "2026-11-07T20:00:00Z"),  # no eventID — cannot be deduped, kept
        ]
    )
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]

    assert [event.event_id for event in result.events] == ["id-1", None]
    kept_times = [event.time for event in result.events]
    assert kept_times == [
        datetime(2026, 11, 6, 10, 0, tzinfo=timezone.utc),
        datetime(2026, 11, 7, 20, 0, tzinfo=timezone.utc),
    ]
    assert all(event.event_category == "Data" for event in result.events)
    assert all(event.ingestion_source == "cloudtrail:s3-athena" for event in result.events)
    assert result.window_verified is True
    assert result.data_scanned_bytes == 4242


def test_python_category_filter_stands_even_without_sql_category_column() -> None:
    """The filter runs in Python: a Management record never survives, even
    though this spec has no category column for SQL to filter on."""
    client = FakeAthenaClient(records=[record("m-1", "2026-11-06T10:00:00Z", category="Management")])
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert result.events == []


def test_empty_result_is_reported_cleanly() -> None:
    client = FakeAthenaClient(records=[])
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert result.events == []
    assert result.window_verified is True


# --------------------------------------------------------------------------- #
# window evidence: fail-closed partition verification
# --------------------------------------------------------------------------- #


def test_missing_partition_day_keeps_window_unverified_but_ingests_events() -> None:
    client = FakeAthenaClient(partitions=[["eventdate=2026/11/05"], ["eventdate=2026/11/07"]])
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert result.window_verified is False  # 11/06 has no partition — fail closed
    assert len(client.calls) == 2  # the record query still ran: events are facts


def test_partition_verification_error_degrades_to_unverified() -> None:
    client = FakeAthenaClient(partition_error=CollectorOperationError("athena down"))
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert result.window_verified is False
    assert len(client.calls) == 2  # the record query still ran


def test_record_query_error_propagates() -> None:
    """The record query's errors are the caller's to handle (unavailable)."""
    client = FakeAthenaClient(record_error=CollectorOperationError("query failed"))
    with pytest.raises(CollectorOperationError, match="query failed"):
        ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert len(client.calls) == 2  # partitions first, then the failing record query


def test_extra_partitions_do_not_block_verification() -> None:
    partitions = [["eventdate=2026/11/04"]] + partition_rows() + [["eventdate=2026/11/08"]]
    client = FakeAthenaClient(partitions=partitions)
    result = ingest_athena_events(client, SPEC, WINDOW)  # type: ignore[arg-type]
    assert result.window_verified is True
