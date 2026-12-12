"""Unit tests for the CloudTrail Athena record parser (Task 8.3).

No AWS account, no network, no botocore: every test builds an
:class:`AthenaQueryResult` directly (the Task 8.2 transport is covered by
its own suite) and feeds it canned CloudTrail record JSON, so the parser
is tested purely against the row contract — one full record per row in a
single column (``message`` by default, overridable).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from permtrim.collectors.cloudtrail_athena import AthenaQueryResult
from permtrim.collectors.cloudtrail_athena_parser import (
    ATHENA_INGESTION_SOURCE,
    DEFAULT_RECORD_COLUMN,
    parse_athena_events,
)
from permtrim.errors import CollectorConfigError
from permtrim.models.activity import PrincipalKind

QID = "qid-8-3"
T0_ISO = "2026-01-01T10:00:00Z"
T0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
SQL = "SELECT message FROM cloudtrail_events WHERE dt BETWEEN '2026-01-01' AND '2026-01-02'"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def base_record(**overrides: Any) -> dict[str, Any]:
    """A realistic S3 data-event record (assumed role, one object resource)."""
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": "AROAXEXAMPLE:session-1",
            "arn": "arn:aws:sts::111122223333:assumed-role/DataRole/session-1",
            "accountId": "111122223333",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROAXEXAMPLE",
                    "arn": "arn:aws:iam::111122223333:role/DataRole",
                    "accountId": "111122223333",
                    "userName": "DataRole",
                }
            },
        },
        "eventTime": T0_ISO,
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "awsRegion": "eu-west-1",
        "sourceIpAddress": "10.0.0.1",
        "userAgent": "aws-sdk-python/1.34",
        "requestParameters": {"bucketName": "permtrim-data", "key": "obj.bin"},
        "requestID": "req-8-3",
        "eventID": "11111111-2222-3333-4444-555555555555",
        "readOnly": True,
        "resources": [
            {"ARN": "arn:aws:s3:::permtrim-data/obj.bin", "accountId": "", "type": "AWS::S3::Object"}
        ],
        "eventType": "AwsApiCall",
        "apiVersion": "1.08",
        "managementEvent": False,
        "eventCategory": "Data",
        "recipientAccountId": "111122223333",
    }
    record.update(overrides)
    return record


def dumps(record: dict[str, Any]) -> str:
    """One record's JSON, as a single-column Athena cell value."""
    return json.dumps(record)


def athena_result(rows: list[list[str | None]], columns: list[str]) -> AthenaQueryResult:
    """An :class:`AthenaQueryResult` with the given raw rows (column order)."""
    return AthenaQueryResult(query_id=QID, sql=SQL, columns=columns, rows=rows)


def single_column_result(cells: list[str | None], *, column: str = "message") -> AthenaQueryResult:
    """The canonical shape: rows of one record-JSON column."""
    return athena_result([[cell] for cell in cells], [column])


# --------------------------------------------------------------------------- #
# Happy path — one full data-event record
# --------------------------------------------------------------------------- #


def test_parses_full_data_event_record() -> None:
    events = parse_athena_events(single_column_result([dumps(base_record())]))

    assert len(events) == 1
    event = events[0]
    assert event.event_id == "11111111-2222-3333-4444-555555555555"
    assert event.time == T0
    assert event.event_source == "s3.amazonaws.com"
    assert event.event_name == "GetObject"
    assert event.service == "s3"
    assert event.action == "s3:GetObject"
    assert event.is_error is False
    assert event.error_code is None
    assert event.read_only is True
    assert event.event_category == "Data"
    assert event.resources == [{"type": "AWS::S3::Object", "arn": "arn:aws:s3:::permtrim-data/obj.bin"}]
    assert event.ingestion_source == ATHENA_INGESTION_SOURCE == "cloudtrail:s3-athena"


def test_assumed_role_session_folds_back_onto_the_durable_role() -> None:
    events = parse_athena_events(single_column_result([dumps(base_record())]))

    principal = events[0].principal
    assert principal.kind is PrincipalKind.ROLE
    assert principal.name == "DataRole"
    assert principal.arn == "arn:aws:iam::111122223333:role/DataRole"
    assert principal.session == "session-1"
    assert principal.account_id == "111122223333"


def test_iam_user_identity_maps_to_user_principal() -> None:
    record = base_record(
        userIdentity={
            "type": "IAMUser",
            "principalId": "AIDAXEXAMPLE",
            "arn": "arn:aws:iam::111122223333:user/alice",
            "accountId": "111122223333",
            "userName": "alice",
        }
    )
    events = parse_athena_events(single_column_result([dumps(record)]))

    principal = events[0].principal
    assert principal.kind is PrincipalKind.USER
    assert principal.name == "alice"
    assert principal.session is None


def test_root_identity_maps_to_root_principal() -> None:
    record = base_record(
        userIdentity={"type": "Root", "accountId": "111122223333"},
        eventName="DeleteBucket",
    )
    events = parse_athena_events(single_column_result([dumps(record)]))

    principal = events[0].principal
    assert principal.kind is PrincipalKind.ROOT
    assert principal.name == "root"
    assert principal.arn == "arn:aws:iam::111122223333:root"


def test_missing_identity_falls_back_to_unknown() -> None:
    record = base_record(userIdentity={})
    events = parse_athena_events(single_column_result([dumps(record)]))

    assert events[0].principal.kind is PrincipalKind.UNKNOWN


def test_multiple_records_preserve_row_order() -> None:
    records = [base_record(eventID=f"evt-{i}", eventName="GetObject") for i in range(3)]
    events = parse_athena_events(single_column_result([dumps(r) for r in records]))

    assert [event.event_id for event in events] == ["evt-0", "evt-1", "evt-2"]


# --------------------------------------------------------------------------- #
# Resources normalization
# --------------------------------------------------------------------------- #


def test_resources_normalize_type_and_arn_spellings() -> None:
    record = base_record(
        resources=[
            {"ARN": "arn:aws:s3:::bucket/key", "accountId": "", "type": "AWS::S3::Object"},
            {"arn": "arn:aws:s3:::lowercase", "type": "AWS::S3::Object"},
            {"type": "AWS::DynamoDB::Table"},
            {"ARN": "arn:aws:sqs:::queue-only"},
            {"accountId": "neither-type-nor-arn"},
            "not-an-object",
        ]
    )
    events = parse_athena_events(single_column_result([dumps(record)]))

    assert events[0].resources == [
        {"type": "AWS::S3::Object", "arn": "arn:aws:s3:::bucket/key"},
        {"type": "AWS::S3::Object", "arn": "arn:aws:s3:::lowercase"},
        {"type": "AWS::DynamoDB::Table"},
        {"arn": "arn:aws:sqs:::queue-only"},
    ]


def test_absent_or_non_list_resources_read_as_none() -> None:
    for resources in (None, "junk", 42):
        record = base_record(resources=resources)
        events = parse_athena_events(single_column_result([dumps(record)]))
        assert events[0].resources == []


# --------------------------------------------------------------------------- #
# Skip rules (mirroring the lookup_events parser)
# --------------------------------------------------------------------------- #


def test_skips_non_api_event_types() -> None:
    for event_type in ("AwsServiceEvent", "Insight"):
        record = base_record(eventType=event_type)
        assert parse_athena_events(single_column_result([dumps(record)])) == []


def test_skips_corrupt_record_json() -> None:
    cells = ["{not valid json", dumps(base_record(eventID="good"))]
    events = parse_athena_events(single_column_result(cells))

    assert [event.event_id for event in events] == ["good"]


def test_skips_json_value_that_is_not_an_object() -> None:
    cells = [json.dumps(["not", "an", "object"]), dumps(base_record(eventID="good"))]
    events = parse_athena_events(single_column_result(cells))

    assert [event.event_id for event in events] == ["good"]


def test_skips_null_record_cell() -> None:
    cells = [None, dumps(base_record(eventID="good"))]
    events = parse_athena_events(single_column_result(cells))

    assert [event.event_id for event in events] == ["good"]


def test_skips_record_missing_event_source_or_name() -> None:
    assert parse_athena_events(single_column_result([dumps(base_record(eventSource=""))])) == []
    assert parse_athena_events(single_column_result([dumps(base_record(eventName="  "))])) == []


def test_skips_record_without_usable_event_time() -> None:
    assert parse_athena_events(single_column_result([dumps(base_record(eventTime="not-a-date"))])) == []
    assert parse_athena_events(single_column_result([dumps(base_record(eventTime=None))])) == []


# --------------------------------------------------------------------------- #
# Field coercions
# --------------------------------------------------------------------------- #


def test_read_only_accepts_bool_string_and_garbage_forms() -> None:
    for value, expected in ((True, True), ("true", True), ("false", False), ("maybe", None)):
        record = base_record(readOnly=value)
        events = parse_athena_events(single_column_result([dumps(record)]))
        assert events[0].read_only is expected

    record = base_record()
    record.pop("readOnly")
    events = parse_athena_events(single_column_result([dumps(record)]))
    assert events[0].read_only is None


def test_error_fields_from_error_code_and_message() -> None:
    denied = base_record(errorCode="AccessDenied")
    events = parse_athena_events(single_column_result([dumps(denied)]))
    assert events[0].is_error is True
    assert events[0].error_code == "AccessDenied"

    failed = base_record(errorMessage="operation not permitted")
    events = parse_athena_events(single_column_result([dumps(failed)]))
    assert events[0].is_error is True
    assert events[0].error_code is None

    weird = base_record(errorCode=403)
    events = parse_athena_events(single_column_result([dumps(weird)]))
    assert events[0].is_error is True
    assert events[0].error_code is None


def test_event_category_kept_only_when_present() -> None:
    management = base_record(eventCategory="Management", eventName="PutBucketPolicy")
    events = parse_athena_events(single_column_result([dumps(management)]))
    assert events[0].event_category == "Management"

    record = base_record()
    record.pop("eventCategory")
    events = parse_athena_events(single_column_result([dumps(record)]))
    assert events[0].event_category is None


def test_event_id_absent_maps_to_none() -> None:
    record = base_record()
    record.pop("eventID")
    events = parse_athena_events(single_column_result([dumps(record)]))

    assert events[0].event_id is None


# --------------------------------------------------------------------------- #
# The row contract itself
# --------------------------------------------------------------------------- #


def test_missing_record_column_raises_config_error() -> None:
    result = single_column_result([dumps(base_record())])
    with pytest.raises(CollectorConfigError, match="record_column"):
        parse_athena_events(result, record_column="rowjson")


def test_custom_record_column_is_honored() -> None:
    result = single_column_result([dumps(base_record())], column="eventjson")
    events = parse_athena_events(result, record_column="eventjson")

    assert len(events) == 1
    assert events[0].ingestion_source == ATHENA_INGESTION_SOURCE


def test_record_column_is_looked_up_by_name_not_position() -> None:
    """Multi-column rows: the parser reads the record by column name, not position 0."""
    result = athena_result(
        rows=[
            ["2026-01-01", dumps(base_record(eventID="first"))],
            ["2026-01-02", dumps(base_record(eventID="second"))],
        ],
        columns=["dt", "message"],
    )
    events = parse_athena_events(result)

    assert [event.event_id for event in events] == ["first", "second"]


def test_short_rows_are_padded_and_skipped() -> None:
    """A row shorter than the column list pads with NULLs (rows_as_dicts) — no record, skipped."""
    result = athena_result(rows=[[dumps(base_record(eventID="only"))], []], columns=["message"])
    events = parse_athena_events(result)

    assert [event.event_id for event in events] == ["only"]


def test_empty_result_yields_no_events() -> None:
    assert parse_athena_events(single_column_result([])) == []


def test_default_record_column_is_message() -> None:
    assert DEFAULT_RECORD_COLUMN == "message"


# --------------------------------------------------------------------------- #
# Deliberate boundary
# --------------------------------------------------------------------------- #


def test_parser_module_defines_no_collector_and_makes_no_api_calls() -> None:
    """Boundary per the Task 8.3 plan: a pure function module — no boto3 import."""
    import permtrim.collectors.cloudtrail_athena_parser as parser_module

    assert not hasattr(parser_module, "boto3")
    assert not hasattr(parser_module, "CloudTrailAthenaClient")
