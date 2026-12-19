"""Athena SQL construction for CloudTrail history (Task 8.4).

Pipeline position:

    CloudTrail trail -> S3 delivery -> Athena/Glue table -> (8.2) transport
        -> (8.3) record parser -> **this module** (8.4 SQL construction
        + partition verification) -> (8.4) coverage wiring -> (8.5) decisions

Why this module exists
----------------------
Task 8.2 pinned the transport for *trusted, internally generated* SQL and
deliberately refused a "starts with SELECT" check — such a pattern match
would be a false guarantee. This module is that trusted generator, and it
earns the guarantee **by grammar, not by pattern matching**: with a
validated :class:`CloudTrailTableSpec` and an
:class:`~permtrim.models.activity.ActivityWindow` as the only inputs, the
only SQL it can ever emit is

    SELECT "<record_column>"
    FROM "<database>"."<table>"
    WHERE "<partition_column>" >= '<first day>'
      AND "<partition_column>" <= '<last day>'
    [AND "<category_column>" = '<category value>']

or

    SHOW PARTITIONS "<database>"."<table>"

Identifiers are double-quoted with embedded quotes doubled, the only
literals are day strings rendered by ``strftime`` and one category value,
and the spec validates that the partition format renders day-granular
values. There is no expression surface to smuggle a write through — no
CTAS, no ``INSERT``, no subqueries, nothing caller-controlled beyond
names and dates.

Cost discipline (the 8.2 contract, enforced here)
---------------------------------------------------
Athena bills by bytes scanned, and an unpartitioned CloudTrail table is a
full-scan bomb, so the partition column is REQUIRED: the spec refuses to
build record queries without one, and every record query carries
day-granular partition bounds derived from the window. The bounds are
inclusive on both days — day values cannot express the window edges —
and the ingestion stage
(:func:`cloudtrail_athena_ingest.ingest_athena_events`) trims events to
the exact window after parsing.

The partition scheme defaults to CloudTrail's AWS-standard Athena
layout: a single string partition column (``eventdate``) whose values
render as ``yyyy/MM/dd`` — the scheme the AWS-documented CREATE TABLE
statements and partition-projection setups use. A different single-column
day scheme is expressed via ``partition_date_format``.

The optional category filter (``event_category_column``) exists for
typed/parquet layouts: predicate pushdown prunes scanned bytes there, so
a table that exposes the record's ``eventCategory`` as a real column
should filter data events in SQL. On text/JSON-serde tables the filter
does not reduce scanned bytes (the whole file is read either way), so the
default ``None`` — category is enforced in Python after parsing.

Partition verification (fail-closed window evidence)
------------------------------------------------------
:func:`build_partition_list_query` emits ``SHOW PARTITIONS`` — a
metastore-only read (no S3 scan) that runs through the same three Athena
operations as every other query, submitted with ``header=False`` because
UTILITY statements do not prepend the SELECT header row (Task 8.2's
``fetch_results`` would otherwise drop the first partition).
:func:`parse_partition_values` extracts ``<partition_column>=<value>``
segments (tolerant of multi-column ``a=1,b=2`` rows and of a stray
header row), and :func:`partitions_cover_window` requires every day of
the window to be present: a day with no partition cannot distinguish
"no events happened" from "the partition was never loaded", so a missing
day answers ``False`` and the coverage layer keeps ``window_complete``
unset (fail-closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from ..errors import CollectorConfigError
from ..models.activity import ActivityWindow
from .cloudtrail_athena_parser import DEFAULT_RECORD_COLUMN

__all__ = [
    "CloudTrailTableSpec",
    "build_partition_list_query",
    "build_record_query",
    "day_bounds",
    "parse_partition_values",
    "partitions_cover_window",
    "window_days",
]

# Characters a partition-date format may be built from. Every strftime
# directive and literal that can appear keeps the rendered literal free of
# quote characters, so the emitted SQL literal can never break out.
_SAFE_FORMAT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/%-")

# Mid-month sample days (not a month boundary): a format that renders
# these two consecutive days identically is coarser than day-granular.
_SAMPLE_DAY = datetime(2026, 1, 2, 12, 0, 0)


def _quote_identifier(name: str) -> str:
    """Hive-identifier quoting: wrap in double quotes, double embedded quotes."""
    return '"' + name.replace('"', '""') + '"'


def _quote_literal(value: str) -> str:
    """SQL string-literal quoting: wrap in single quotes, double embedded quotes."""
    return "'" + value.replace("'", "''") + "'"


def _render_day(day: datetime, date_format: str) -> str:
    return day.strftime(date_format)


@dataclass(frozen=True)
class CloudTrailTableSpec:
    """Schema knowledge about one CloudTrail Athena table.

    Attributes:
        database: Glue database holding the table (the one the trail's
            Athena configuration points at).
        table: Table name holding the CloudTrail S3 deliveries.
        record_column: Column carrying one full CloudTrail record JSON per
            row — the 8.3 parser's row contract (default ``message``).
        partition_column: REQUIRED single-column day partition
            (AWS-standard ``eventdate``). Unpartitioned tables are
            refused: every record query must be partition-bounded
            (Task 8.2's cost discipline).
        partition_date_format: ``strftime`` format rendering one partition
            day value (AWS-standard ``%Y/%m/%d``). Must distinguish
            consecutive days; the character set is restricted so rendered
            literals can never contain quotes.
        event_category_column: Optional typed column exposing the record's
            ``eventCategory``; when set, the record query filters on it in
            SQL (predicate pushdown for parquet/ORC layouts).
        event_category_value: The category this pipeline ingests
            (``Data``) — the value the optional column filter compares.
    """

    database: str
    table: str
    record_column: str = DEFAULT_RECORD_COLUMN
    partition_column: str = "eventdate"
    partition_date_format: str = "%Y/%m/%d"
    event_category_column: str | None = None
    event_category_value: str = "Data"

    def __post_init__(self) -> None:
        for name in ("database", "table", "record_column", "partition_column"):
            value: str = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise CollectorConfigError(
                    f"{name} must be a non-empty identifier (the Athena table holding the "
                    f"CloudTrail deliveries); got blank."
                )
            if any(character in value for character in "\n\r\t\x00"):
                raise CollectorConfigError(f"{name} must not contain control characters; got {value!r}.")
        date_format = self.partition_date_format
        if not date_format or any(character not in _SAFE_FORMAT_CHARS for character in date_format):
            raise CollectorConfigError(
                "partition_date_format must be a non-empty strftime pattern built from "
                "alphanumerics, '/', '-' and '%' (so rendered partition literals can never "
                f"contain quotes); got {date_format!r}."
            )
        if _render_day(_SAMPLE_DAY, date_format) == _render_day(_SAMPLE_DAY + timedelta(days=1), date_format):
            raise CollectorConfigError(
                "partition_date_format must distinguish consecutive days (day-granular or "
                "finer) — partition bounds are how record queries stay scan-bounded; got "
                f"{date_format!r}."
            )
        if self.event_category_column is not None and not self.event_category_column.strip():
            raise CollectorConfigError(
                "event_category_column, when set, must be a non-empty column name; got blank."
            )
        if self.event_category_column and not str(self.event_category_value).strip():
            raise CollectorConfigError(
                f"event_category_value must be a non-empty category (e.g. 'Data'); got "
                f"{self.event_category_value!r}."
            )


def day_bounds(window: ActivityWindow, date_format: str) -> tuple[str, str]:
    """Render the inclusive first/last partition days covering ``window``.

    Day-granular: both bounds are whole days, so the SQL predicate may
    return events outside the window's edges — the ingestion stage trims
    to the exact window after parsing.
    """
    return _render_day(window.start, date_format), _render_day(window.end, date_format)


def window_days(window: ActivityWindow, date_format: str) -> list[str]:
    """Every partition day value the window spans (in order)."""
    days: list[str] = []
    current = window.start.date()
    last = window.end.date()
    while current <= last:
        days.append(_render_day(datetime(current.year, current.month, current.day), date_format))
        current += timedelta(days=1)
    return days


def build_record_query(spec: CloudTrailTableSpec, window: ActivityWindow) -> str:
    """Build the day-bounded SELECT that returns full CloudTrail record JSON.

    The output is the pinned 8.3 row contract: one full record per row in
    ``spec.record_column``. The grammar is closed (see the module
    docstring) — identifier-quoted names, date literals from ``strftime``
    and at most one category literal.
    """
    first_day, last_day = day_bounds(window, spec.partition_date_format)
    lines = [
        f"SELECT {_quote_identifier(spec.record_column)}",
        f"FROM {_quote_identifier(spec.database)}.{_quote_identifier(spec.table)}",
        f"WHERE {_quote_identifier(spec.partition_column)} >= {_quote_literal(first_day)}",
        f"AND {_quote_identifier(spec.partition_column)} <= {_quote_literal(last_day)}",
    ]
    if spec.event_category_column:
        lines.append(
            f"AND {_quote_identifier(spec.event_category_column)}"
            f" = {_quote_literal(spec.event_category_value)}"
        )
    return "\n".join(lines)


def build_partition_list_query(spec: CloudTrailTableSpec) -> str:
    """Build the metastore-only ``SHOW PARTITIONS`` statement for the table.

    Runs through the same three Athena API operations as every other
    query; submit with ``header=False`` (UTILITY statements carry no
    SELECT header row — see Task 8.2's ``fetch_results``).
    """
    return f"SHOW PARTITIONS {_quote_identifier(spec.database)}.{_quote_identifier(spec.table)}"


def parse_partition_values(rows: list[list[str | None]], spec: CloudTrailTableSpec) -> set[str]:
    """Extract the table's partition day values from ``SHOW PARTITIONS`` rows.

    Tolerant by design (fail-closed parsing): a row cell may carry one
    ``col=value`` segment or several comma-separated ones (multi-column
    partitions); segments naming other columns, non-string cells and
    blank values are ignored, and a stray header row yields nothing — a
    cell without a ``<partition_column>=`` prefix cannot be mistaken for
    a partition value.
    """
    prefix = f"{spec.partition_column}="
    values: set[str] = set()
    for row in rows:
        for cell in row:
            if not isinstance(cell, str):
                continue
            for segment in cell.split(","):
                value = segment.strip()
                if value.startswith(prefix):
                    value = value[len(prefix) :].strip()
                    if value:
                        values.add(value)
    return values


def partitions_cover_window(present: set[str], window: ActivityWindow, spec: CloudTrailTableSpec) -> bool:
    """Whether the table's partitions cover every day of ``window``.

    A missing day cannot distinguish "no events that day" from "partition
    never loaded", so any missing day answers ``False`` — the coverage
    layer then keeps ``window_complete`` unset (fail-closed). Extra
    partitions outside the window are irrelevant.
    """
    return all(day in present for day in window_days(window, spec.partition_date_format))
