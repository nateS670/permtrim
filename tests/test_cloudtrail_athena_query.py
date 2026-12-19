"""Unit tests for Athena SQL construction and partition verification (Task 8.4).

The generator's guarantee is grammatical, not a pattern match: with a
validated :class:`CloudTrailTableSpec` and an :class:`ActivityWindow` as
the only inputs, the only SQL it can emit is the closed-form day-bounded
SELECT (plus the metastore-only ``SHOW PARTITIONS``). These tests pin
that grammar — quoted identifiers, ``strftime``-rendered day literals,
one category literal — and the fail-closed partition verification.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from permtrim.collectors.cloudtrail_athena_query import (
    CloudTrailTableSpec,
    build_partition_list_query,
    build_record_query,
    day_bounds,
    parse_partition_values,
    partitions_cover_window,
    window_days,
)
from permtrim.errors import CollectorConfigError
from permtrim.models.activity import ActivityWindow

WINDOW = ActivityWindow(
    start=datetime(2026, 11, 5, 10, 0, tzinfo=timezone.utc),
    end=datetime(2026, 11, 7, 22, 0, tzinfo=timezone.utc),
    lookback_days=3,
)


def make_spec(**overrides: object) -> CloudTrailTableSpec:
    """A valid AWS-standard table spec; tests override single fields."""
    defaults: dict[str, object] = {"database": "default", "table": "cloudtrail_events"}
    defaults.update(overrides)
    return CloudTrailTableSpec(**defaults)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# build_record_query: the closed-form grammar
# --------------------------------------------------------------------------- #


def test_record_query_is_the_day_bounded_select() -> None:
    """Default spec: SELECT the record column, partition-bounded both sides."""
    sql = build_record_query(make_spec(), WINDOW)
    assert sql == "\n".join(
        [
            'SELECT "message"',
            'FROM "default"."cloudtrail_events"',
            "WHERE \"eventdate\" >= '2026/11/05'",
            "AND \"eventdate\" <= '2026/11/07'",
        ]
    )


def test_record_query_appends_category_filter_when_column_configured() -> None:
    """A typed category column filters in SQL (predicate pushdown layouts)."""
    sql = build_record_query(make_spec(event_category_column="eventcategory"), WINDOW)
    assert sql == "\n".join(
        [
            'SELECT "message"',
            'FROM "default"."cloudtrail_events"',
            "WHERE \"eventdate\" >= '2026/11/05'",
            "AND \"eventdate\" <= '2026/11/07'",
            "AND \"eventcategory\" = 'Data'",
        ]
    )


def test_record_query_quotes_identifiers_by_doubling_embedded_quotes() -> None:
    """Hive identifier quoting: double quotes wrapped, embedded ones doubled."""
    sql = build_record_query(
        make_spec(
            database='db"x',
            table='ta"ble',
            record_column='co"l',
            partition_column='par"t',
        ),
        WINDOW,
    )
    assert sql == "\n".join(
        [
            'SELECT "co""l"',
            'FROM "db""x"."ta""ble"',
            'WHERE "par""t" >= \'2026/11/05\'',
            'AND "par""t" <= \'2026/11/07\'',
        ]
    )


def test_record_query_doubles_hostile_category_literal() -> None:
    """A hostile category value cannot break out of the SQL string literal."""
    sql = build_record_query(
        make_spec(event_category_column="eventcategory", event_category_value="Data'; DROP TABLE t--"),
        WINDOW,
    )
    assert "AND \"eventcategory\" = 'Data''; DROP TABLE t--'" in sql


def test_record_query_honors_custom_day_format() -> None:
    """A different single-column day scheme renders through the format."""
    sql = build_record_query(make_spec(partition_date_format="%Y-%m-%d"), WINDOW)
    assert "WHERE \"eventdate\" >= '2026-11-05'" in sql
    assert "AND \"eventdate\" <= '2026-11-07'" in sql


# --------------------------------------------------------------------------- #
# day bounds and window days
# --------------------------------------------------------------------------- #


def test_day_bounds_render_whole_days_inclusively() -> None:
    assert day_bounds(WINDOW, "%Y/%m/%d") == ("2026/11/05", "2026/11/07")


def test_window_days_enumerates_every_calendar_day() -> None:
    """A window spanning three calendar days lists all three, in order."""
    assert window_days(WINDOW, "%Y/%m/%d") == ["2026/11/05", "2026/11/06", "2026/11/07"]


def test_window_days_single_day_window() -> None:
    single = ActivityWindow(
        start=datetime(2026, 11, 5, 1, 0, tzinfo=timezone.utc),
        end=datetime(2026, 11, 5, 23, 0, tzinfo=timezone.utc),
        lookback_days=1,
    )
    assert window_days(single, "%Y/%m/%d") == ["2026/11/05"]


# --------------------------------------------------------------------------- #
# build_partition_list_query
# --------------------------------------------------------------------------- #


def test_partition_list_query_is_show_partitions_with_quoted_names() -> None:
    assert build_partition_list_query(make_spec()) == 'SHOW PARTITIONS "default"."cloudtrail_events"'


def test_partition_list_query_doubles_embedded_quotes() -> None:
    sql = build_partition_list_query(make_spec(database='db"x', table='ta"ble'))
    assert sql == 'SHOW PARTITIONS "db""x"."ta""ble"'


# --------------------------------------------------------------------------- #
# spec validation: the grammar's input gate
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "field",
    ["database", "table", "record_column", "partition_column"],
)
def test_spec_rejects_blank_identifiers(field: str) -> None:
    with pytest.raises(CollectorConfigError, match=field):
        make_spec(**{field: "   "})


def test_spec_rejects_control_characters_in_identifiers() -> None:
    with pytest.raises(CollectorConfigError, match="control characters"):
        make_spec(table="cloudtrail\nevents")


def test_spec_rejects_format_with_quote_characters() -> None:
    """A strftime pattern carrying a quote could render quotable literals."""
    with pytest.raises(CollectorConfigError, match="partition_date_format"):
        make_spec(partition_date_format="%Y'; DROP--%m")


def test_spec_rejects_blank_partition_format() -> None:
    with pytest.raises(CollectorConfigError, match="partition_date_format"):
        make_spec(partition_date_format="")


def test_spec_rejects_format_coarser_than_day_granular() -> None:
    """A month-granular format renders consecutive days identically."""
    with pytest.raises(CollectorConfigError, match="consecutive days"):
        make_spec(partition_date_format="%Y")


def test_spec_rejects_blank_category_column_when_set() -> None:
    with pytest.raises(CollectorConfigError, match="event_category_column"):
        make_spec(event_category_column="   ")


def test_spec_rejects_blank_category_value_when_column_set() -> None:
    with pytest.raises(CollectorConfigError, match="event_category_value"):
        make_spec(event_category_column="eventcategory", event_category_value="   ")


# --------------------------------------------------------------------------- #
# parse_partition_values: fail-closed parsing
# --------------------------------------------------------------------------- #


def test_parse_partition_values_extracts_day_values() -> None:
    rows = [
        ["eventdate=2026/11/05"],
        ["eventdate=2026/11/06,other=x"],  # multi-column partition
        ["eventdate"],  # stray header row — no '=' segment, yields nothing
        [None],  # non-string cell
        ["eventdate="],  # blank value
        ["  eventdate=2026/11/07  "],  # surrounding whitespace
        ["other=eventdate=2026/11/08"],  # wrong column prefix
    ]
    assert parse_partition_values(rows, make_spec()) == {"2026/11/05", "2026/11/06", "2026/11/07"}


def test_parse_partition_values_honors_custom_partition_column() -> None:
    spec = make_spec(partition_column="dt")
    assert parse_partition_values([["dt=2026-11-05"]], spec) == {"2026-11-05"}


# --------------------------------------------------------------------------- #
# partitions_cover_window: fail-closed window evidence
# --------------------------------------------------------------------------- #


def test_partitions_cover_window_true_when_every_day_present() -> None:
    present = {"2026/11/05", "2026/11/06", "2026/11/07"}
    assert partitions_cover_window(present, WINDOW, make_spec()) is True


def test_partitions_cover_window_ignores_extra_partitions() -> None:
    present = {"2026/11/04", "2026/11/05", "2026/11/06", "2026/11/07", "2026/11/08"}
    assert partitions_cover_window(present, WINDOW, make_spec()) is True


def test_partitions_cover_window_false_when_one_day_missing() -> None:
    """A missing day cannot mean 'no events' — fail closed."""
    present = {"2026/11/05", "2026/11/07"}
    assert partitions_cover_window(present, WINDOW, make_spec()) is False


def test_partitions_cover_window_false_when_empty() -> None:
    assert partitions_cover_window(set(), WINDOW, make_spec()) is False


def test_partitions_cover_window_with_custom_format() -> None:
    spec = make_spec(partition_date_format="%Y-%m-%d")
    present = {"2026-11-05", "2026-11-06", "2026-11-07"}
    assert partitions_cover_window(present, WINDOW, spec) is True
