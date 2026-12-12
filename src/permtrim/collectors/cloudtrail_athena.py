"""Athena query transport for CloudTrail history (Task 8.2).

Pipeline position:

    CloudTrail trail -> S3 delivery -> Athena/Glue table -> **this module**
        -> (8.3) result parser -> (8.4) coverage wiring -> (8.5) decisions

Why a second transport
----------------------
``cloudtrail:lookup_events`` (Task 1) is bounded by two hard AWS limits:
**90 days** of history and **management events only** — data-plane actions
(``s3:GetObject``, Lambda invokes, DynamoDB item ops) never appear there,
no matter how the trail is configured. Task 8 reads that history through
the trail's existing S3 → Athena deliveries instead, which reach back as
far as the trail retains its S3 objects and include the recorded data
events. This module pins the transport contract first, so the later
data-mapping slices (8.3 parser, 8.4 coverage wiring, 8.5 analyzer
decisions) stay pure and independently testable.

Read-only by construction
-------------------------
Exactly THREE Athena operations are ever issued:

* ``StartQueryExecution`` — submit SQL for execution;
* ``GetQueryExecution`` — poll the query's state;
* ``GetQueryResults`` — page through the finished result set.

No table, partition or workgroup is ever created, and the user's
CloudTrail configuration is never modified. On a polling-budget overrun the
query is NOT stopped (no ``StopQueryExecution``, no hidden writes) — the
overrun surfaces as :class:`AthenaTimeoutError` and the query is left to
finish or fail on its own.

Cost discipline (the caller's contract)
---------------------------------------
Athena bills by bytes scanned, and ``Statistics.DataScannedInBytes`` is
reported on every result precisely so callers can see what a query cost.
Bounding the date range with partition filters is the CALLER's job: this
client refuses blank SQL but never silently rewrites queries.

Deliberate boundary (per the Task 8.2 plan): an independent client, NOT a
collector — not registered in the factory, no snapshot merge, no CLI flag;
that wiring belongs to 8.3/8.4.

Required IAM permissions (read-only)
------------------------------------
``athena:StartQueryExecution``, ``athena:GetQueryExecution``,
``athena:GetQueryResults`` — plus read access to the trail's S3 objects
behind the Glue table.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, cast

import boto3
from botocore.client import BaseClient
from botocore.config import Config as BotocoreConfig
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    NoRegionError,
)

from ..errors import (
    AuthenticationError,
    CollectorConfigError,
    CollectorError,
    CollectorOperationError,
    ThrottlingError,
)
from .aws_collector import _AUTH_ERROR_CODES, _THROTTLE_CODES

__all__ = [
    "ATHENA_MAX_PAGE_SIZE",
    "AthenaQueryError",
    "AthenaQueryResult",
    "AthenaQueryState",
    "AthenaTimeoutError",
    "CloudTrailAthenaClient",
    "CloudTrailAthenaConfig",
]

LOGGER = logging.getLogger(__name__)

ATHENA_MAX_PAGE_SIZE = 1000
"""GetQueryResults MaxResults upper bound (Athena API contract)."""

ATHENA_REQUEST_TIMEOUT_S = 30
"""Per-request connect/read timeout for the Athena client."""

ATHENA_MAX_ATTEMPTS = 8
"""Total attempts per call for botocore adaptive retries."""

ATHENA_AUTH_ERROR_CODES = _AUTH_ERROR_CODES | {"AccessDeniedException"}
"""Access-denied code family (aws_collector's, plus Athena's own exception)."""

ATHENA_THROTTLE_CODES = _THROTTLE_CODES | {"TooManyRequestsException"}
"""Throttling code family (aws_collector's, plus Athena's own exception)."""


def _utcnow() -> datetime:
    """Timezone-aware now (module-level so dataclass field factories can share it)."""
    return datetime.now(tz=timezone.utc)


class AthenaQueryState(Enum):
    """States an Athena query execution can be in.

    ``UNKNOWN`` is the fail-closed bucket: anything the SDK did not
    enumerate is treated as a terminal failure, never as "still running".
    """

    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNKNOWN = "UNKNOWN"


def _state_of(value: Any) -> AthenaQueryState:
    """Map a raw ``Status.State`` string onto the enum; unrecognized → ``UNKNOWN``."""
    try:
        return AthenaQueryState(str(value))
    except ValueError:
        return AthenaQueryState.UNKNOWN


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class AthenaQueryError(CollectorError):
    """A query ended in a non-success terminal state.

    The Athena ``State`` (mapped to :class:`AthenaQueryState`; unrecognized
    values fail closed as ``UNKNOWN``) and the human-readable
    ``StateChangeReason`` are preserved, so callers can tell syntax errors,
    resource exhaustion and cancelled runs apart without touching botocore.
    """

    def __init__(
        self,
        message: str,
        *,
        query_id: str,
        state: AthenaQueryState,
        reason: str | None,
    ) -> None:
        super().__init__(message)
        self.query_id = query_id
        self.state = state
        self.reason = reason


class AthenaTimeoutError(CollectorError):
    """The polling budget was exhausted before the query reached a terminal state.

    The query was NOT stopped server-side — permtrim never issues
    ``StopQueryExecution``; it keeps running (and billing for the bytes it
    scans) until it finishes or fails on its own.
    """

    def __init__(self, message: str, *, query_id: str, budget_s: float) -> None:
        super().__init__(message)
        self.query_id = query_id
        self.budget_s = budget_s


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass
class CloudTrailAthenaConfig:
    """Transport settings for :class:`CloudTrailAthenaClient`.

    Attributes:
        database: Glue database holding the CloudTrail table (the one the
            trail's Athena configuration points at).
        output_location: S3 URI (``s3://bucket/prefix/``) where Athena
            writes its results — Athena refuses to run without one.
        workgroup: Named Athena workgroup, when queries should run inside
            one; ``None`` submits without a workgroup.
        region: Query region; ``None`` uses the default chain
            (``AWS_DEFAULT_REGION`` / instance metadata).
        poll_interval_s: Delay between two ``GetQueryExecution`` polls.
        timeout_s: Total polling budget before :class:`AthenaTimeoutError`.
        page_size: ``GetQueryResults`` ``MaxResults`` per page (1..1000).
        clock: Injectable now-supplier — submission/completion timestamps
            and the timeout budget become deterministic in tests.
        sleep: Injectable sleeper — tests run without real sleeps.
    """

    database: str
    output_location: str
    workgroup: str | None = None
    region: str | None = None
    poll_interval_s: float = 1.0
    timeout_s: float = 300.0
    page_size: int = ATHENA_MAX_PAGE_SIZE
    # lambda wrappers: mypy cannot match a bare-function default_factory
    # against a Callable field (known mypy dataclass quirk, see base.py)
    clock: Callable[[], datetime] = field(default_factory=lambda: _utcnow)
    sleep: Callable[[float], None] = field(default_factory=lambda: time.sleep)

    def __post_init__(self) -> None:
        if not str(self.database).strip():
            raise CollectorConfigError(
                "database must be a non-empty Glue database name (the one holding the "
                "CloudTrail table) — check the trail's Athena configuration; got blank."
            )
        if not str(self.output_location).startswith("s3://") or len(str(self.output_location)) <= 5:
            raise CollectorConfigError(
                f"output_location must be an S3 URI like s3://bucket/prefix/ — Athena "
                f"writes its results there and refuses to run without one; got "
                f"{self.output_location!r}."
            )
        if self.workgroup is not None and not str(self.workgroup).strip():
            raise CollectorConfigError("workgroup, when set, must be a non-empty name; got blank.")
        if not 1 <= self.page_size <= ATHENA_MAX_PAGE_SIZE:
            raise CollectorConfigError(
                f"page_size must be within 1..{ATHENA_MAX_PAGE_SIZE} "
                f"(GetQueryResults MaxResults bound); got {self.page_size}."
            )
        if self.poll_interval_s <= 0:
            raise CollectorConfigError(f"poll_interval_s must be > 0 seconds; got {self.poll_interval_s}.")
        if self.timeout_s <= 0:
            raise CollectorConfigError(f"timeout_s must be > 0 seconds; got {self.timeout_s}.")


# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AthenaQueryResult:
    """Typed result of one finished Athena query.

    Attributes:
        query_id: The ``QueryExecutionId`` the run was tracked under.
        sql: The exact SQL that was submitted (never rewritten).
        columns: Column names from the result-set metadata (header row
            dropped from ``rows``).
        rows: Data rows after the header; NULL cells are ``None``.
        data_scanned_bytes: ``Statistics.DataScannedInBytes`` — what the
            query cost, as reported by Athena.
        submitted_at: ``Status.SubmissionDateTime`` as reported by Athena.
        completed_at: ``Status.CompletionDateTime`` of the finished run.
    """

    query_id: str
    sql: str
    columns: list[str]
    rows: list[list[str | None]]
    data_scanned_bytes: int | None = None
    submitted_at: datetime | None = None
    completed_at: datetime | None = None

    def rows_as_dicts(self) -> list[dict[str, str | None]]:
        """Rows keyed by column name (row order preserved, short rows padded with ``None``)."""
        return [
            {column: (row[index] if index < len(row) else None) for index, column in enumerate(self.columns)}
            for row in self.rows
        ]


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


class CloudTrailAthenaClient:
    """Athena transport for CloudTrail history: the query lifecycle only.

    Composed of three operations, each usable on its own and usable
    together through :meth:`execute_query`:

    * :meth:`start_query` — submit SQL with the database context and the
      S3 output location from the config (workgroup when set);
    * :meth:`wait_for_query` — poll to a terminal state, budget-bounded;
    * :meth:`fetch_results` — page the finished result set, header dropped,
      NULLs → ``None``.

    Error translation happens at a single API chokepoint
    (:meth:`_call_api`): access-denied-type failures become
    :class:`~permtrim.errors.AuthenticationError`, throttling becomes
    :class:`~permtrim.errors.ThrottlingError`, transport problems become
    :class:`~permtrim.errors.CollectorOperationError`, unusable
    configuration becomes :class:`~permtrim.errors.CollectorConfigError`.
    FAILED / CANCELLED queries raise :class:`AthenaQueryError` with the
    state and reason preserved, budget overruns raise
    :class:`AthenaTimeoutError`, and unrecognized states map to ``UNKNOWN``
    and fail closed. Upper layers never see a botocore type.

    Cost discipline is the caller's contract (see the module docstring):
    bound every query's date range with partition filters — the client
    refuses blank SQL but never silently rewrites queries.
    """

    def __init__(self, config: CloudTrailAthenaConfig) -> None:
        self._config = config
        self._log = logging.getLogger(f"{__name__}.{type(self).__name__}")
        self._athena: BaseClient | None = None

    # ------------------------------------------------------------- plumbing

    def _client(self) -> BaseClient:
        """Return the (cached) boto3 Athena client.

        Single creation chokepoint: tests inject a Stubber-backed client by
        seeding ``_athena`` directly, which keeps the real construction path
        (``service_name == "athena"``) separately smoke-testable.
        """
        if self._athena is None:
            try:
                self._athena = boto3.Session(region_name=self._config.region).client(
                    "athena",
                    config=BotocoreConfig(
                        retries={"max_attempts": ATHENA_MAX_ATTEMPTS, "mode": "adaptive"},
                        connect_timeout=ATHENA_REQUEST_TIMEOUT_S,
                        read_timeout=ATHENA_REQUEST_TIMEOUT_S,
                    ),
                )
            except NoRegionError as exc:
                raise CollectorConfigError(
                    "No AWS region configured for the Athena client — pass "
                    "CloudTrailAthenaConfig(region=...) or set AWS_DEFAULT_REGION."
                ) from exc
        return self._athena

    def _call_api(self, operation: str, **kwargs: Any) -> dict[str, Any]:
        """Invoke one Athena operation with uniform error translation.

        Raises:
            AuthenticationError: credentials rejected or missing permissions.
            ThrottlingError: rate-limited even after adaptive retries.
            CollectorConfigError: unusable configuration (no region).
            CollectorOperationError: any other provider-side failure.
        """
        client = self._client()
        self._log.debug("athena.%s(%s)", operation, kwargs)
        try:
            response = getattr(client, operation)(**kwargs)
        except ClientError as exc:
            raise self._translate_client_error(exc, operation) from exc
        except NoCredentialsError as exc:
            raise AuthenticationError(
                f"No AWS credentials found for athena {operation!r} — run 'aws configure', "
                "set AWS_PROFILE, or attach an instance role."
            ) from exc
        except NoRegionError as exc:
            raise CollectorConfigError(
                f"No AWS region configured for athena {operation!r} — pass "
                "CloudTrailAthenaConfig(region=...) or set AWS_DEFAULT_REGION."
            ) from exc
        except BotoCoreError as exc:
            raise CollectorOperationError(f"Athena {operation!r} transport error: {exc}") from exc
        return cast(dict[str, Any], response)

    @staticmethod
    def _translate_client_error(exc: ClientError, operation: str) -> CollectorError:
        """Map a ``ClientError`` onto the provider-neutral hierarchy.

        Uses the same code families as :mod:`permtrim.collectors.aws_collector`
        (imported, not duplicated), extended with Athena's own
        ``AccessDeniedException`` / ``TooManyRequestsException`` forms.
        """
        error = exc.response.get("Error", {})
        code = error.get("Code", "Unknown")
        message = error.get("Message", str(exc))
        detail = f"Athena API call {operation!r} failed ({code}): {message}"
        if code in ATHENA_AUTH_ERROR_CODES:
            return AuthenticationError(detail)
        if code in ATHENA_THROTTLE_CODES:
            return ThrottlingError(detail + " — adaptive retries exhausted")
        return CollectorOperationError(detail)

    # -------------------------------------------------------- query lifecycle

    def start_query(self, sql: str) -> str:
        """Submit ``sql`` for execution and return its ``QueryExecutionId``.

        The database context and the S3 output location from the config are
        sent explicitly on every call (Athena needs the output location to
        write results to); the workgroup is passed when the config sets one.

        Args:
            sql: The SQL to execute, unchanged — the client refuses blank
                SQL but never rewrites queries.

        Raises:
            CollectorConfigError: blank SQL, or unusable plumbing (no region).
            AuthenticationError: credentials rejected.
            ThrottlingError: rate-limited beyond the adaptive retries.
            CollectorOperationError: any other provider-side failure.

        Returns:
            The ``QueryExecutionId`` the run is tracked under.
        """
        if not str(sql).strip():
            raise CollectorConfigError(
                "sql must be a non-empty query string — the client refuses blank SQL "
                "rather than sending it to Athena (and never rewrites queries)."
            )
        kwargs: dict[str, Any] = {
            "QueryString": sql,
            "QueryExecutionContext": {"Database": self._config.database},
            "ResultConfiguration": {"OutputLocation": self._config.output_location},
        }
        if self._config.workgroup:
            kwargs["WorkGroup"] = self._config.workgroup
        response = self._call_api("start_query_execution", **kwargs)
        query_id = str(response.get("QueryExecutionId") or "")
        if not query_id:
            raise CollectorOperationError(
                "Malformed StartQueryExecution response: no QueryExecutionId returned."
            )
        self._log.info("Athena query %s submitted (%d chars of SQL)", query_id, len(sql))
        return query_id

    def wait_for_query(self, query_id: str) -> dict[str, Any]:
        """Poll the query to a terminal state; return the ``QueryExecution`` payload.

        ``GetQueryExecution`` is polled across ``QUEUED`` / ``RUNNING``.
        FAILED / CANCELLED (and unrecognized states, which map to ``UNKNOWN``
        and fail closed) raise :class:`AthenaQueryError` with the state and
        reason preserved. A budget overrun raises :class:`AthenaTimeoutError`
        — the query is never stopped server-side. The clock and sleeper are
        injectable via the config, so tests run with a deterministic fake
        clock and no real sleeps.

        Args:
            query_id: The ``QueryExecutionId`` returned by :meth:`start_query`.

        Raises:
            AthenaQueryError: terminal non-success state (or UNKNOWN).
            AthenaTimeoutError: ``timeout_s`` budget exhausted while still
                QUEUED/RUNNING.

        Returns:
            The final ``QueryExecution`` payload (status, statistics, ...).
        """
        started = self._config.clock()
        while True:
            response = self._call_api("get_query_execution", QueryExecutionId=query_id)
            execution = cast(dict[str, Any], response.get("QueryExecution") or {})
            status = cast(dict[str, Any], execution.get("Status") or {})
            state = _state_of(status.get("State"))
            if state is AthenaQueryState.SUCCEEDED:
                self._log.info("Athena query %s succeeded", query_id)
                return execution
            if state is not AthenaQueryState.QUEUED and state is not AthenaQueryState.RUNNING:
                reason = status.get("StateChangeReason")
                raise AthenaQueryError(
                    f"Athena query {query_id} ended in state {state.value}"
                    + (f": {reason}" if reason else " (no StateChangeReason reported)"),
                    query_id=query_id,
                    state=state,
                    reason=str(reason) if reason else None,
                )
            now = self._config.clock()
            elapsed = (now - started).total_seconds()
            if elapsed >= self._config.timeout_s:
                raise AthenaTimeoutError(
                    f"Athena query {query_id} still {state.value} after {elapsed:.0f}s "
                    f"(timeout_s={self._config.timeout_s:.0f}); the query was NOT stopped "
                    "— it keeps running server-side.",
                    query_id=query_id,
                    budget_s=self._config.timeout_s,
                )
            self._log.debug(
                "Athena query %s %s after %.0fs — sleeping %.1fs",
                query_id,
                state.value,
                elapsed,
                self._config.poll_interval_s,
            )
            self._config.sleep(self._config.poll_interval_s)

    def fetch_results(self, query_id: str) -> tuple[list[str], list[list[str | None]]]:
        """Page through the finished result set of a SUCCEEDED query.

        ``GetQueryResults`` is followed through ``NextToken`` with
        ``MaxResults = config.page_size``. Athena returns the column names
        as the first row of the first page — that header row is dropped;
        NULL cells (a ``Datum`` without ``VarCharValue``) become ``None``.

        Args:
            query_id: The ``QueryExecutionId`` of a SUCCEEDED query.

        Raises:
            CollectorOperationError: malformed result set (no column info).
            AuthenticationError / ThrottlingError / CollectorOperationError:
                translated API failures while paging.

        Returns:
            ``(columns, rows)`` — the column names from the result-set
            metadata and the data rows after the header.
        """
        columns: list[str] = []
        rows: list[list[str | None]] = []
        next_token: str | None = None
        first_page = True
        while True:
            kwargs: dict[str, Any] = {
                "QueryExecutionId": query_id,
                "MaxResults": self._config.page_size,
            }
            if next_token is not None:
                kwargs["NextToken"] = next_token
            response = self._call_api("get_query_results", **kwargs)
            result_set = cast(dict[str, Any], response.get("ResultSet") or {})
            if not columns:
                metadata = cast(dict[str, Any], result_set.get("ResultSetMetadata") or {})
                column_info = cast(list[dict[str, Any]], metadata.get("ColumnInfo") or [])
                if not column_info:
                    raise CollectorOperationError(
                        f"Athena result set for query {query_id} carries no ColumnInfo — "
                        "malformed response, not retryable."
                    )
                columns = [str(column.get("Name")) for column in column_info]
            for index, raw_row in enumerate(cast(list[dict[str, Any]], result_set.get("Rows") or [])):
                if first_page and index == 0:
                    continue  # header row (column names) — dropped
                cells = cast(list[dict[str, Any]], raw_row.get("Data") or [])
                rows.append([cast("str | None", cell.get("VarCharValue")) for cell in cells])
            first_page = False
            next_token = cast("str | None", response.get("NextToken"))
            if not next_token:
                return columns, rows

    # ------------------------------------------------------------- composed API

    def execute_query(self, sql: str) -> AthenaQueryResult:
        """Run the full lifecycle — submit, wait, fetch — and return a typed result.

        Composes :meth:`start_query`, :meth:`wait_for_query` and
        :meth:`fetch_results`, attaching the run's statistics (bytes
        scanned) and the submission/completion times Athena reported.

        Args:
            sql: The SQL to execute, unchanged (blank SQL is refused).

        Raises:
            Everything the three stages can raise: blank SQL
            (:class:`~permtrim.errors.CollectorConfigError`), auth /
            throttling / transport failures, a FAILED or CANCELLED query
            (:class:`AthenaQueryError`), or a budget overrun
            (:class:`AthenaTimeoutError`).

        Returns:
            The :class:`AthenaQueryResult` of the finished run.
        """
        query_id = self.start_query(sql)
        execution = self.wait_for_query(query_id)
        columns, rows = self.fetch_results(query_id)
        statistics = cast(dict[str, Any], execution.get("Statistics") or {})
        status = cast(dict[str, Any], execution.get("Status") or {})
        result = AthenaQueryResult(
            query_id=query_id,
            sql=sql,
            columns=columns,
            rows=rows,
            data_scanned_bytes=cast("int | None", statistics.get("DataScannedInBytes")),
            submitted_at=cast("datetime | None", status.get("SubmissionDateTime")),
            completed_at=cast("datetime | None", status.get("CompletionDateTime")),
        )
        self._log.info(
            "Athena query %s complete: %d rows, %d bytes scanned",
            query_id,
            len(result.rows),
            result.data_scanned_bytes or 0,
        )
        return result
