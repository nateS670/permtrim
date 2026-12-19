"""Unit tests for the CloudTrail Athena client (Task 8.2), botocore Stubber only.

No AWS account, no network, no ``moto``: every boto3 call is replayed from
canned responses validated against the real Athena service model. The
polling clock and sleeper are injected through the config, so no real
sleeps happen and the timeout budget is deterministic. The one
deliberately un-stubbed path — real boto3 client construction through the
production ``_client()`` chokepoint — gets its own offline smoke test
(constructing a boto3 client needs no credentials).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber

from permtrim.collectors.cloudtrail_athena import (
    ATHENA_MAX_PAGE_SIZE,
    AthenaQueryError,
    AthenaQueryState,
    AthenaTimeoutError,
    CloudTrailAthenaClient,
    CloudTrailAthenaConfig,
)
from permtrim.collectors.factory import SUPPORTED_PROVIDERS, create_collector
from permtrim.errors import (
    AuthenticationError,
    CollectorConfigError,
    CollectorOperationError,
    ProviderNotSupportedError,
    ThrottlingError,
)

REGION = "eu-west-1"
QID = "qid-8-2"
SQL = "SELECT eventname FROM cloudtrail_events_parquet WHERE dt > '2026-01-01'"
T0 = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(seconds=42)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def make_config(**overrides: Any) -> CloudTrailAthenaConfig:
    """Valid transport config; tests override single fields."""
    defaults: dict[str, Any] = {
        "database": "default",
        "output_location": "s3://permtrim-athena-results/prefix/",
        "region": REGION,
        "poll_interval_s": 0.001,
        "timeout_s": 30.0,
        "sleep": lambda _seconds: None,
    }
    defaults.update(overrides)
    return CloudTrailAthenaConfig(**defaults)


def stubbed_client() -> tuple[CloudTrailAthenaClient, Stubber]:
    """A client whose boto3 athena client is Stubber-backed (dummy credentials)."""
    boto_client = boto3.Session(region_name=REGION).client(
        "athena", aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    stubber = Stubber(boto_client)
    client = CloudTrailAthenaClient(make_config())
    client._athena = boto_client
    return client, stubber


def execution_payload(state: str, *, reason: str | None = None) -> dict[str, Any]:
    """A GetQueryExecution response body for ``state`` (reason only when present)."""
    status: dict[str, Any] = {
        "State": state,
        "SubmissionDateTime": T0,
        "CompletionDateTime": T1,
    }
    if reason is not None:
        status["StateChangeReason"] = reason
    return {
        "QueryExecution": {
            "QueryExecutionId": QID,
            "Status": status,
            "Statistics": {"DataScannedInBytes": 1234567},
        }
    }


def result_set(rows: list[list[str | None]], columns: list[str], *, header: bool = True) -> dict[str, Any]:
    """A ResultSet payload; ``header`` prepends the column-name row (page 1 only).

    ``None`` cells model Athena NULLs (a Datum with no VarCharValue).
    """

    def cell(value: str | None) -> dict[str, Any]:
        return {"VarCharValue": value} if value is not None else {}

    column_info = [{"Name": name, "Type": "string"} for name in columns]
    all_rows = [[cell(column) for column in columns]] if header else []  # header row
    all_rows += [[cell(value) for value in row] for row in rows]
    return {
        "ResultSet": {
            "Rows": [{"Data": row} for row in all_rows],
            "ResultSetMetadata": {"ColumnInfo": column_info},
        }
    }


class FakeClock:
    """Deterministic clock: returns now, then advances ``step_s`` per call."""

    def __init__(self, step_s: float) -> None:
        self._now = T0
        self._step = timedelta(seconds=step_s)

    def __call__(self) -> datetime:
        now = self._now
        self._now += self._step
        return now


class SleepClock:
    """Clock whose time advances only by the durations actually slept.

    API calls are instantaneous on this clock, so the slept durations
    alone decide when the polling deadline is hit — exactly what the
    budget-capping tests need to observe.
    """

    def __init__(self) -> None:
        self.now = T0
        self.slept: list[float] = []

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += timedelta(seconds=seconds)


# --------------------------------------------------------------------------- #
# Configuration validation
# --------------------------------------------------------------------------- #


def test_config_rejects_blank_database() -> None:
    with pytest.raises(CollectorConfigError, match="database"):
        CloudTrailAthenaConfig(database="   ", output_location="s3://bucket/prefix/")


def test_config_rejects_output_location_without_s3_scheme() -> None:
    with pytest.raises(CollectorConfigError, match="output_location"):
        CloudTrailAthenaConfig(database="default", output_location="https://example.com/results")


def test_config_rejects_page_size_above_api_bound() -> None:
    with pytest.raises(CollectorConfigError, match="page_size"):
        CloudTrailAthenaConfig(
            database="default", output_location="s3://bucket/prefix/", page_size=ATHENA_MAX_PAGE_SIZE + 1
        )


def test_config_rejects_page_size_below_api_bound() -> None:
    with pytest.raises(CollectorConfigError, match="page_size"):
        CloudTrailAthenaConfig(database="default", output_location="s3://bucket/prefix/", page_size=0)


def test_config_rejects_non_positive_poll_interval() -> None:
    with pytest.raises(CollectorConfigError, match="poll_interval_s"):
        CloudTrailAthenaConfig(database="default", output_location="s3://bucket/prefix/", poll_interval_s=0)


def test_config_rejects_non_positive_timeout() -> None:
    with pytest.raises(CollectorConfigError, match="timeout_s"):
        CloudTrailAthenaConfig(database="default", output_location="s3://bucket/prefix/", timeout_s=-1)


def test_config_rejects_blank_workgroup() -> None:
    with pytest.raises(CollectorConfigError, match="workgroup"):
        CloudTrailAthenaConfig(database="default", output_location="s3://bucket/prefix/", workgroup="  ")


# --------------------------------------------------------------------------- #
# start_query
# --------------------------------------------------------------------------- #


def test_start_query_refuses_blank_sql() -> None:
    client = CloudTrailAthenaClient(make_config())
    with pytest.raises(CollectorConfigError, match="blank SQL"):
        client.start_query("   ")


def test_start_query_sends_database_context_and_result_location() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "start_query_execution",
        {"QueryExecutionId": QID},
        expected_params={
            "QueryString": SQL,
            "QueryExecutionContext": {"Database": "default"},
            "ResultConfiguration": {"OutputLocation": "s3://permtrim-athena-results/prefix/"},
        },
    )
    with stubber:
        assert client.start_query(SQL) == QID


def test_start_query_passes_workgroup_when_configured() -> None:
    client, stubber = stubbed_client()
    client._config.workgroup = "permtrim-wg"
    stubber.add_response(
        "start_query_execution",
        {"QueryExecutionId": QID},
        expected_params={
            "QueryString": SQL,
            "QueryExecutionContext": {"Database": "default"},
            "ResultConfiguration": {"OutputLocation": "s3://permtrim-athena-results/prefix/"},
            "WorkGroup": "permtrim-wg",
        },
    )
    with stubber:
        assert client.start_query(SQL) == QID


def test_start_query_omits_workgroup_when_unset() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "start_query_execution",
        {"QueryExecutionId": QID},
        expected_params={
            "QueryString": SQL,
            "QueryExecutionContext": {"Database": "default"},
            "ResultConfiguration": {"OutputLocation": "s3://permtrim-athena-results/prefix/"},
        },
    )
    with stubber:
        assert client.start_query(SQL) == QID


# --------------------------------------------------------------------------- #
# wait_for_query: terminal states and the timeout budget
# --------------------------------------------------------------------------- #


def test_execute_query_full_lifecycle() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "start_query_execution",
        {"QueryExecutionId": QID},
        expected_params={
            "QueryString": SQL,
            "QueryExecutionContext": {"Database": "default"},
            "ResultConfiguration": {"OutputLocation": "s3://permtrim-athena-results/prefix/"},
        },
    )
    stubber.add_response(
        "get_query_execution", execution_payload("QUEUED"), expected_params={"QueryExecutionId": QID}
    )
    stubber.add_response(
        "get_query_execution", execution_payload("RUNNING"), expected_params={"QueryExecutionId": QID}
    )
    stubber.add_response(
        "get_query_execution", execution_payload("SUCCEEDED"), expected_params={"QueryExecutionId": QID}
    )
    stubber.add_response(
        "get_query_results",
        result_set(rows=[["GetObject"], ["PutObject"]], columns=["eventname"]),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        result = client.execute_query(SQL)

    assert result.query_id == QID
    assert result.sql == SQL
    assert result.columns == ["eventname"]
    assert result.rows == [["GetObject"], ["PutObject"]]
    assert result.rows_as_dicts() == [{"eventname": "GetObject"}, {"eventname": "PutObject"}]
    assert result.data_scanned_bytes == 1234567
    assert result.submitted_at == T0
    assert result.completed_at == T1


def test_wait_for_query_failed_state_preserves_reason() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_execution",
        execution_payload("FAILED", reason="SYNTAX_ERROR: line 1:8: ..."),
        expected_params={"QueryExecutionId": QID},
    )
    with stubber, pytest.raises(AthenaQueryError) as excinfo:
        client.wait_for_query(QID)
    assert excinfo.value.state is AthenaQueryState.FAILED
    assert excinfo.value.reason == "SYNTAX_ERROR: line 1:8: ..."
    assert excinfo.value.query_id == QID


def test_wait_for_query_cancelled_state_raises_query_error() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_execution",
        execution_payload("CANCELLED", reason="cancelled by user"),
        expected_params={"QueryExecutionId": QID},
    )
    with stubber, pytest.raises(AthenaQueryError) as excinfo:
        client.wait_for_query(QID)
    assert excinfo.value.state is AthenaQueryState.CANCELLED


def test_wait_for_query_unrecognized_state_fails_closed_as_unknown() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_execution",
        execution_payload("GLITCHED"),
        expected_params={"QueryExecutionId": QID},
    )
    with stubber, pytest.raises(AthenaQueryError) as excinfo:
        client.wait_for_query(QID)
    assert excinfo.value.state is AthenaQueryState.UNKNOWN
    assert excinfo.value.reason is None


def test_wait_for_query_budget_exhaustion_raises_timeout() -> None:
    client, stubber = stubbed_client()
    client._config.clock = FakeClock(step_s=10.0)  # 10s per clock call; timeout_s=30
    # Exactly ONE poll is registered: the deadline is re-checked before
    # every poll, so no second API request may happen once the budget is
    # spent — a Stubber failure here would mean an extra call slipped in.
    stubber.add_response(
        "get_query_execution", execution_payload("RUNNING"), expected_params={"QueryExecutionId": QID}
    )
    with stubber, pytest.raises(AthenaTimeoutError) as excinfo:
        client.wait_for_query(QID)
    assert excinfo.value.query_id == QID
    assert excinfo.value.budget_s == 30.0
    assert "NOT stopped" in str(excinfo.value)


def test_wait_for_query_sleep_is_capped_to_the_remaining_budget() -> None:
    """A 60s poll interval must not overshoot a 5s budget: the sleep is capped."""
    client, stubber = stubbed_client()
    clock = SleepClock()
    client._config.clock = clock
    client._config.sleep = clock.sleep
    client._config.poll_interval_s = 60.0
    client._config.timeout_s = 5.0
    stubber.add_response(
        "get_query_execution", execution_payload("RUNNING"), expected_params={"QueryExecutionId": QID}
    )
    with stubber, pytest.raises(AthenaTimeoutError):
        client.wait_for_query(QID)

    assert clock.slept == [5.0]  # capped to the budget, not the 60s interval


def test_wait_for_query_final_sleep_is_trimmed_to_the_budget_left() -> None:
    """Multi-poll tail: last sleep shrinks to the leftover budget (2s interval, 5s budget)."""
    client, stubber = stubbed_client()
    clock = SleepClock()
    client._config.clock = clock
    client._config.sleep = clock.sleep
    client._config.poll_interval_s = 2.0
    client._config.timeout_s = 5.0
    for _ in range(3):
        stubber.add_response(
            "get_query_execution", execution_payload("RUNNING"), expected_params={"QueryExecutionId": QID}
        )
    with stubber, pytest.raises(AthenaTimeoutError):
        client.wait_for_query(QID)

    assert clock.slept == [2.0, 2.0, 1.0]
    assert sum(clock.slept) == 5.0  # never a second over the budget


# --------------------------------------------------------------------------- #
# fetch_results
# --------------------------------------------------------------------------- #


def test_fetch_results_follows_next_token_pagination() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        {"ResultSet": result_set(rows=[["a"]], columns=["col"])["ResultSet"], "NextToken": "page-2"},
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    stubber.add_response(
        "get_query_results",
        {"ResultSet": result_set(rows=[["b"], ["c"]], columns=["col"], header=False)["ResultSet"]},
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE, "NextToken": "page-2"},
    )
    with stubber:
        columns, rows = client.fetch_results(QID)

    assert columns == ["col"]
    assert rows == [["a"], ["b"], ["c"]]  # page-2's first row is data, not a dropped header


def test_fetch_results_drops_header_row() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        result_set(rows=[["GetObject"]], columns=["eventname"]),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        columns, rows = client.fetch_results(QID)
    assert columns == ["eventname"]
    assert rows == [["GetObject"]]


def test_fetch_results_null_cells_become_none() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        result_set(rows=[["GetObject", None]], columns=["eventname", "eventsource"]),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        _, rows = client.fetch_results(QID)
    assert rows == [["GetObject", None]]


def test_fetch_results_empty_result_set_returns_no_rows() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        result_set(rows=[], columns=["eventname"]),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        columns, rows = client.fetch_results(QID)
    assert columns == ["eventname"]
    assert rows == []


def test_fetch_results_malformed_result_set_raises() -> None:
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        {"ResultSet": {"Rows": []}},  # no ResultSetMetadata / ColumnInfo
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber, pytest.raises(CollectorOperationError, match="ColumnInfo"):
        client.fetch_results(QID)


def test_fetch_results_applies_configured_page_size() -> None:
    client, stubber = stubbed_client()
    client._config.page_size = 7
    stubber.add_response(
        "get_query_results",
        result_set(rows=[["a"]], columns=["col"]),
        expected_params={"QueryExecutionId": QID, "MaxResults": 7},
    )
    with stubber:
        columns, _rows = client.fetch_results(QID)
    assert columns == ["col"]


# --------------------------------------------------------------------------- #
# The header flag (Task 8.4): UTILITY statements carry no SELECT header row
# --------------------------------------------------------------------------- #


def test_fetch_results_without_header_keeps_the_first_row() -> None:
    """SHOW PARTITIONS/DESCRIBE results start with data: header=False must
    not drop the first partition."""
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        result_set(
            rows=[["eventdate=2026/11/05"], ["eventdate=2026/11/06"]],
            columns=["partition"],
            header=False,
        ),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        columns, rows = client.fetch_results(QID, header=False)

    assert columns == ["partition"]
    assert rows == [["eventdate=2026/11/05"], ["eventdate=2026/11/06"]]


def test_fetch_results_header_flag_only_applies_to_the_first_page() -> None:
    """Page 2+ never carries a header row — the flag must leave them alone."""
    client, stubber = stubbed_client()
    stubber.add_response(
        "get_query_results",
        {
            "ResultSet": result_set(rows=[["a"]], columns=["col"], header=False)["ResultSet"],
            "NextToken": "p2",
        },
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    stubber.add_response(
        "get_query_results",
        {"ResultSet": result_set(rows=[["b"]], columns=["col"], header=False)["ResultSet"]},
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE, "NextToken": "p2"},
    )
    with stubber:
        _, rows = client.fetch_results(QID, header=False)

    assert rows == [["a"], ["b"]]


def test_execute_query_passes_the_header_flag_through() -> None:
    """The composed lifecycle forwards header=False (the partition-verification
    path of the 8.4 ingestion stage)."""
    show_sql = 'SHOW PARTITIONS "default"."cloudtrail_events"'
    client, stubber = stubbed_client()
    stubber.add_response(
        "start_query_execution",
        {"QueryExecutionId": QID},
        expected_params={
            "QueryString": show_sql,
            "QueryExecutionContext": {"Database": "default"},
            "ResultConfiguration": {"OutputLocation": "s3://permtrim-athena-results/prefix/"},
        },
    )
    stubber.add_response(
        "get_query_execution", execution_payload("SUCCEEDED"), expected_params={"QueryExecutionId": QID}
    )
    stubber.add_response(
        "get_query_results",
        result_set(rows=[["eventdate=2026/11/05"]], columns=["partition"], header=False),
        expected_params={"QueryExecutionId": QID, "MaxResults": ATHENA_MAX_PAGE_SIZE},
    )
    with stubber:
        result = client.execute_query(show_sql, header=False)

    assert result.rows == [["eventdate=2026/11/05"]]  # the partition survived
    assert result.sql == show_sql


# --------------------------------------------------------------------------- #
# Error translation at the API chokepoint
# --------------------------------------------------------------------------- #


def test_access_denied_becomes_authentication_error() -> None:
    client, stubber = stubbed_client()
    stubber.add_client_error(
        "get_query_execution", service_error_code="AccessDeniedException", http_status_code=403
    )
    with stubber, pytest.raises(AuthenticationError, match="AccessDeniedException"):
        client.wait_for_query(QID)


def test_throttling_becomes_throttling_error() -> None:
    client, stubber = stubbed_client()
    stubber.add_client_error(
        "get_query_execution", service_error_code="TooManyRequestsException", http_status_code=429
    )
    with stubber, pytest.raises(ThrottlingError, match="TooManyRequestsException"):
        client.wait_for_query(QID)


def test_other_client_error_becomes_collector_operation_error() -> None:
    client, stubber = stubbed_client()
    stubber.add_client_error("get_query_execution", service_error_code="InvalidRequestException")
    with stubber, pytest.raises(CollectorOperationError, match="InvalidRequestException"):
        client.wait_for_query(QID)


def test_missing_region_becomes_collector_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    config = make_config(region=None)
    client = CloudTrailAthenaClient(config)
    with pytest.raises(CollectorConfigError, match="region"):
        client._client()


# --------------------------------------------------------------------------- #
# Deliberate boundaries
# --------------------------------------------------------------------------- #


def test_client_is_not_registered_in_the_collector_factory() -> None:
    """Boundary per the Task 8.2 plan: an independent client, not a collector."""
    assert "athena" not in SUPPORTED_PROVIDERS
    with pytest.raises(ProviderNotSupportedError):
        create_collector("athena")


def test_real_client_constructs_through_the_production_chokepoint() -> None:
    """Smoke: the real boto3 athena client builds via ``_client()`` (Stubber never covers this)."""
    client = CloudTrailAthenaClient(make_config())
    boto_client = client._client()
    assert boto_client.meta.service_model.service_name == "athena"
