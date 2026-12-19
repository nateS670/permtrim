"""Unit tests for the AWS collector (Task 1 + Task 8.4 wiring), botocore Stubber.

No AWS account is needed: every boto3 call is replayed from canned
responses, and the frozen clock in ``conftest.FIXED_NOW`` makes the
CloudTrail lookup window deterministic. The Athena stage (8.4) runs
against a duck-typed fake transport; the trail settings are Stubber
responses on the same cloudtrail client.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from conftest import (
    ACCOUNT_ID,
    ADMIN_DOC,
    ADMIN_DOC_STRING,
    ALICE_IDENTITY,
    EC2_READ_DOC,
    FIXED_NOW,
    INLINE_S3_EXTRA,
    RAW_EVENTS,
    REGION,
    TRUST_DOC,
    WINDOW_END,
    WINDOW_START_30D,
    stub_client,
)
from permtrim.collectors.aws_collector import (
    CLOUDTRAIL_MAX_LOOKBACK_DAYS,
    AWSCollector,
    AWSCollectorConfig,
    _coerce_policy_document,
    _service_from_event_source,
)
from permtrim.collectors.cloudtrail_athena import AthenaQueryResult, CloudTrailAthenaConfig
from permtrim.collectors.cloudtrail_athena_query import CloudTrailTableSpec
from permtrim.errors import (
    AuthenticationError,
    CollectorConfigError,
    CollectorOperationError,
)
from permtrim.models.activity import CoverageStatus
from permtrim.models.iam import PolicyKind

# --------------------------------------------------------------------- IAM


def test_iam_snapshot_maps_all_permission_sources(collector, stubbed_iam):
    """Static snapshot: inline policies, attachments, boundaries, tags, trust."""
    collector._client_cache["iam"] = stubbed_iam[0]
    collector._client_cache["sts"] = stubbed_iam[2]

    snapshot = collector.collect_iam_snapshot()

    assert snapshot.account_id == ACCOUNT_ID
    assert snapshot.collected_at == FIXED_NOW
    assert snapshot.collector_identity_arn.endswith("permtrim-runner")

    (alice,) = snapshot.users
    assert alice.name == "alice"
    assert alice.groups == ["devs"]
    assert alice.inline_policies == {"s3-extra": INLINE_S3_EXTRA}
    assert alice.permission_boundary_arn.endswith("boundary-poc")
    assert alice.tags == {"team": "platform"}
    assert alice.attached_policies[0].kind is PolicyKind.AWS_MANAGED

    (deploy_ci,) = snapshot.roles
    assert deploy_ci.trust_policy == TRUST_DOC
    assert deploy_ci.max_session_duration is None  # not part of authorization details

    (devs,) = snapshot.groups
    assert devs.attached_policies[0].kind is PolicyKind.CUSTOMER_MANAGED


def test_policy_catalog_resolves_documents_and_reverse_attachments(collector, stubbed_iam):
    """AWS-managed documents are fetched on demand; attached_to is cross-referenced."""
    collector._client_cache["iam"] = stubbed_iam[0]
    collector._client_cache["sts"] = stubbed_iam[2]

    snapshot = collector.collect_iam_snapshot()

    admin = snapshot.policies["arn:aws:iam::aws:policy/AdministratorAccess"]
    assert admin.document == ADMIN_DOC  # parsed from the JSON-string form
    assert admin.attached_to == ["alice"]

    ec2_read = snapshot.policies[f"arn:aws:iam::{ACCOUNT_ID}:policy/EC2-Read"]
    assert ec2_read.document == EC2_READ_DOC  # default version, not v0
    assert ec2_read.attached_to == ["devs"]


def test_aws_managed_fetch_failure_degrades_instead_of_raising(collector, aws_config):
    """A failed get_policy leaves the attachment recorded with document=None."""
    iam_client, iam_stubber = stub_client("iam")
    sts_client, sts_stubber = stub_client("sts")
    from conftest import GET_CALLER_IDENTITY, auth_details_payload

    sts_stubber.add_response("get_caller_identity", GET_CALLER_IDENTITY, expected_params={})
    iam_stubber.add_response("get_account_authorization_details", auth_details_payload(), expected_params={})
    iam_stubber.add_client_error(
        "get_policy",
        service_error_code="AccessDenied",
        http_status_code=403,
    )
    sts_stubber.activate()
    iam_stubber.activate()
    collector._client_cache["iam"] = iam_client
    collector._client_cache["sts"] = sts_client

    snapshot = collector.collect_iam_snapshot()

    admin = snapshot.policies["arn:aws:iam::aws:policy/AdministratorAccess"]
    assert admin.document is None
    assert admin.fetch_error is not None
    assert admin.attached_to == ["alice"]  # attachment still recorded


# ---------------------------------------------------------------- activity


def test_activity_events_are_normalized_per_principal(collector, stubbed_cloudtrail):
    """Events become (principal, service:action); errors counted separately."""
    collector._client_cache["cloudtrail"] = stubbed_cloudtrail[0]

    log = collector.collect_activity(30)

    assert log.window.start == WINDOW_START_30D
    assert log.window.end == WINDOW_END
    assert log.window.lookback_days == 30
    assert log.window.truncated is False

    assert len(log.events) == 4  # the AwsServiceEvent entry is filtered out

    alice = log.usage[("user", "alice")]
    assert alice.action_counts == {"s3:GetObject": 2}
    assert alice.error_event_count == 0
    assert alice.first_seen is not None and alice.last_seen is not None

    ci = log.usage[("role", "deploy-ci")]  # assumed-role session folded onto the role
    assert ci.action_counts == {"ec2:RunInstances": 1}
    assert ci.error_action_counts == {"ec2:RunInstances": 1}
    (ci_event,) = [e for e in log.events if e.action == "ec2:RunInstances"]
    assert ci_event.is_error is True
    assert ci_event.error_code == "Client.UnauthorizedOperation"
    assert ci_event.principal.session == "gh-actions"
    assert ci_event.principal.arn.endswith("role/deploy-ci")

    root = log.usage[("root", "root")]
    assert root.action_counts == {"iam:CreateUser": 1}


def test_activity_window_rejects_over_90_days(collector):
    """lookup_events cannot look back further than 90 days."""
    with pytest.raises(CollectorConfigError, match="90"):
        collector.collect_activity(CLOUDTRAIL_MAX_LOOKBACK_DAYS + 1)


def test_activity_truncation_flag_when_cap_is_hit(aws_config):
    """max_events cuts the scan and marks the window as truncated."""
    small = AWSCollectorConfig(
        region=aws_config.region,
        clock=aws_config.clock,
        default_lookback_days=30,
        max_events=1,
        lookup_page_size=50,
    )
    small_collector = AWSCollector(small)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    ct_stubber.activate()
    small_collector._client_cache["cloudtrail"] = ct_client

    log = small_collector.collect_activity(30)

    assert log.window.truncated is True
    assert len(log.events) == 1


# ------------------------------------------------------------------ unified


def test_collect_returns_merged_unified_document(collector, stubbed_iam, stubbed_cloudtrail):
    """End-to-end: static IAM + dynamic activity merged per principal."""
    collector._client_cache["iam"] = stubbed_iam[0]
    collector._client_cache["sts"] = stubbed_iam[2]
    collector._client_cache["cloudtrail"] = stubbed_cloudtrail[0]

    document = collector.collect(lookback_days=30)

    assert document["meta"]["schema_version"] == "1.0"
    assert document["meta"]["provider"] == "aws"
    assert document["meta"]["account_id"] == ACCOUNT_ID
    assert document["meta"]["region"] == "eu-west-1"
    assert document["meta"]["lookback_days"] == 30

    principals = {p["kind"] + ":" + p["name"]: p for p in document["principals"]}
    alice = principals["user:alice"]
    assert alice["permission_sources"]["inline_policies"] == {"s3-extra": INLINE_S3_EXTRA}
    assert alice["permission_sources"]["via_groups"] == ["devs"]
    (admin_ref,) = alice["permission_sources"]["attached_managed_policies"]
    assert admin_ref["document"] == ADMIN_DOC
    assert admin_ref["document_status"] == "available"
    assert alice["observed_activity"]["action_counts"] == {"s3:GetObject": 2}

    ci = principals["role:deploy-ci"]
    assert ci["observed_activity"]["error_action_counts"] == {"ec2:RunInstances": 1}

    group = principals["group:devs"]
    assert group["permission_sources"]["members"] == ["alice"]

    # root has no IAM entity -> reported under unmatched_activity
    unmatched = {entry["kind"] + ":" + entry["name"] for entry in document["unmatched_activity"]}
    assert unmatched == {"root:root"}

    # the whole document must be JSON-serializable (datetimes already ISO strings)
    payload = json.dumps(document)
    assert '"schema_version": "1.0"' in payload


def test_unified_document_json_round_trip_via_write(collector, stubbed_iam, stubbed_cloudtrail, tmp_path):
    """write_json_document produces a file that parses back cleanly."""
    from permtrim.collectors import write_json_document

    collector._client_cache["iam"] = stubbed_iam[0]
    collector._client_cache["sts"] = stubbed_iam[2]
    collector._client_cache["cloudtrail"] = stubbed_cloudtrail[0]

    document = collector.collect()
    target = write_json_document(document, tmp_path / "snapshots" / "aws.json")

    reloaded = json.loads(target.read_text(encoding="utf-8"))
    assert reloaded["meta"]["provider"] == "aws"
    assert not target.with_suffix(".json.tmp").exists()


# -------------------------------------------------------------------- errors


def test_auth_failure_is_translated(collector):
    """ClientError AuthFailure surfaces as AuthenticationError."""
    sts_client, sts_stubber = stub_client("sts")
    sts_stubber.add_client_error(
        "get_caller_identity",
        service_error_code="AuthFailure",
        http_status_code=401,
    )
    sts_stubber.activate()
    collector._client_cache["sts"] = sts_client

    with pytest.raises(AuthenticationError, match="get_caller_identity"):
        collector.collect()


def test_config_validation_ranges():
    """Out-of-range config values fail fast with actionable messages."""
    with pytest.raises(CollectorConfigError, match="default_lookback_days"):
        AWSCollectorConfig(default_lookback_days=120)
    with pytest.raises(CollectorConfigError, match="lookup_page_size"):
        AWSCollectorConfig(lookup_page_size=500)
    with pytest.raises(CollectorConfigError, match="max_events"):
        AWSCollectorConfig(max_events=0)


# -------------------------------------------------------------------- units


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("s3.amazonaws.com", "s3"),
        ("ec2.amazonaws.com", "ec2"),
        ("signin.amazonaws.com", "signin"),
        ("s3.amazonaws.com.cn", "s3"),
    ],
)
def test_service_name_mapping(source, expected):
    assert _service_from_event_source(source) == expected


def test_coerce_policy_document_accepts_all_shapes():
    context = "unit-test"
    assert _coerce_policy_document({"Version": "2012-10-17"}, context) == {"Version": "2012-10-17"}
    assert _coerce_policy_document(ADMIN_DOC_STRING, context) == ADMIN_DOC
    assert _coerce_policy_document("%7B%22Version%22%3A%20%222012-10-17%22%7D", context) == {
        "Version": "2012-10-17"
    }
    assert _coerce_policy_document(None, context) is None
    assert _coerce_policy_document("not-json", context) is None


# ------------------------------------------------- Athena stage wiring (Task 8.4)

ATHENA_TRANSPORT = CloudTrailAthenaConfig(
    database="default", output_location="s3://permtrim-athena-results/prefix/", region=REGION
)
ATHENA_TABLE = CloudTrailTableSpec(database="default", table="cloudtrail_events")

DATA_SELECTORS = {
    "AdvancedEventSelectors": [
        {
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            ]
        }
    ]
}
MANAGEMENT_ONLY_SELECTORS = {
    "AdvancedEventSelectors": [{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]
}
TRAIL = {
    "Name": "corp-trail",
    "TrailARN": "arn:aws:cloudtrail:eu-west-1:111122223333:trail/corp-trail",
    "IsMultiRegionTrail": True,
    "HomeRegion": REGION,
    "HasCustomEventSelectors": True,
}
# get_trail_status carries what describe_trails' shape cannot: whether the
# trail is logging, and when logging began (a string on the wire — the
# coverage layer's fail-closed stand-in for a creation timestamp).
TRAIL_STATUS = {"IsLogging": True, "TimeLoggingStarted": "2025-01-01T00:00:00Z"}


def athena_config(**overrides: Any) -> AWSCollectorConfig:
    """Frozen-clock config with the Athena stage opted in."""
    config: dict[str, Any] = {
        "region": REGION,
        "clock": lambda: FIXED_NOW,
        "default_lookback_days": 30,
        "max_events": 200,
        "lookup_page_size": 50,
        "athena_transport": ATHENA_TRANSPORT,
        "athena_table": ATHENA_TABLE,
    }
    config.update(overrides)
    return AWSCollectorConfig(**config)


def partition_rows(window_start: datetime, window_end: datetime) -> list[list[str]]:
    """``SHOW PARTITIONS`` rows covering every calendar day of a window."""
    rows: list[list[str]] = []
    day = window_start.date()
    while day <= window_end.date():
        rows.append([f"eventdate={day:%Y/%m/%d}"])
        day += timedelta(days=1)
    return rows


def athena_record(event_id: str, time: str) -> str:
    """One full CloudTrail data-event record JSON (the ``message`` column)."""
    return json.dumps(
        {
            "eventVersion": "1.09",
            "eventID": event_id,
            "eventTime": time,
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutObject",
            "eventType": "AwsApiCall",
            "eventCategory": "Data",
            "readOnly": "false",
            "userIdentity": ALICE_IDENTITY,
            "resources": [{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::corp-data/report.csv"}],
        }
    )


class FakeAthenaClient:
    """Duck-typed transport stand-in: canned results, call log, failures."""

    def __init__(
        self,
        *,
        partitions: list[list[str]] | None = None,
        records: list[str] | None = None,
        record_error: Exception | None = None,
    ) -> None:
        self._partitions = partitions
        self._records = records or []
        self._record_error = record_error
        self.calls: list[tuple[str, bool]] = []

    def execute_query(self, sql: str, *, header: bool = True) -> AthenaQueryResult:
        self.calls.append((sql, header))
        if sql.startswith("SHOW PARTITIONS"):
            return AthenaQueryResult(
                query_id="qid-partitions", sql=sql, columns=["partition"], rows=self._partitions or []
            )
        if self._record_error is not None:
            raise self._record_error
        return AthenaQueryResult(
            query_id="qid-records",
            sql=sql,
            columns=["message"],
            rows=[[cell] for cell in self._records],
            data_scanned_bytes=4242,
        )


def stub_trail_settings(
    ct_stubber: Any, selectors: dict, trail: dict = TRAIL, status: dict = TRAIL_STATUS
) -> None:
    """Stub describe_trails + get_trail_status + get_event_selectors for one trail."""
    ct_stubber.add_response(
        "describe_trails", {"trailList": [trail]}, expected_params={"includeShadowTrails": False}
    )
    ct_stubber.add_response("get_trail_status", status, expected_params={"Name": trail["Name"]})
    ct_stubber.add_response(
        "get_event_selectors",
        {"TrailARN": trail["TrailARN"], **selectors},
        expected_params={"TrailName": trail["Name"]},
    )


def test_config_rejects_half_configured_athena_stage():
    """The transport queries the table: one without the other is unusable."""
    with pytest.raises(CollectorConfigError, match="together"):
        AWSCollectorConfig(athena_transport=ATHENA_TRANSPORT)
    with pytest.raises(CollectorConfigError, match="together"):
        AWSCollectorConfig(athena_table=ATHENA_TABLE)


def test_config_allows_beyond_90_days_only_with_athena_stage():
    """With the stage configured, longer windows become legal."""
    athena_config(default_lookback_days=120)  # no raise
    with pytest.raises(CollectorConfigError, match="90"):
        AWSCollectorConfig(default_lookback_days=120)  # stage off — still refused


def test_activity_log_always_carries_coverage_without_athena(collector, stubbed_cloudtrail):
    """No stage configured: data side honestly not_configured, lookup complete."""
    collector._client_cache["cloudtrail"] = stubbed_cloudtrail[0]

    log = collector.collect_activity(30)

    assert log.coverage is not None
    assert log.coverage.data_events.status is CoverageStatus.NOT_CONFIGURED
    management = log.coverage.management_events
    assert management.status is CoverageStatus.COMPLETE
    assert management.window_complete is True
    assert management.regions == [REGION]
    assert log.window.ingestion_sources == ["cloudtrail:lookup_events"]


def test_activity_truncation_makes_management_partial(aws_config):
    """The event cap cut the scan: management coverage loses completeness."""
    small = AWSCollectorConfig(
        region=aws_config.region,
        clock=aws_config.clock,
        default_lookback_days=30,
        max_events=1,
        lookup_page_size=50,
    )
    small_collector = AWSCollector(small)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    ct_stubber.activate()
    small_collector._client_cache["cloudtrail"] = ct_client

    log = small_collector.collect_activity(30)

    assert log.window.truncated is True
    assert log.coverage is not None
    assert log.coverage.management_events.status is CoverageStatus.PARTIAL
    assert log.coverage.management_events.window_complete is False


def test_athena_stage_merges_data_events_and_reports_partial_coverage():
    """Full stage run: data events merge in, coverage is partial with scope."""
    config = athena_config()
    collector = AWSCollector(config)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    stub_trail_settings(ct_stubber, DATA_SELECTORS)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client
    fake = FakeAthenaClient(
        partitions=partition_rows(WINDOW_START_30D, WINDOW_END),
        records=[athena_record("athena-1", "2026-11-06T12:00:00Z")],
    )
    collector._athena_client = fake  # type: ignore[assignment]

    log = collector.collect_activity(30)

    # the data event merged with the lookup events, same principal aggregation
    alice = log.usage[("user", "alice")]
    assert alice.action_counts == {"s3:GetObject": 2, "s3:PutObject": 1}
    (athena_event,) = [event for event in log.events if event.ingestion_source == "cloudtrail:s3-athena"]
    assert athena_event.action == "s3:PutObject"
    assert athena_event.event_category == "Data"

    # coverage: data partial with verified scope, management complete
    assert log.coverage is not None
    data = log.coverage.data_events
    assert data.status is CoverageStatus.PARTIAL
    assert data.resource_types == ["AWS::S3::Object"]
    assert data.window_complete is True
    assert (
        data.is_complete_for(
            resource_type="AWS::S3::Object",
            arn="arn:aws:s3:::corp-data/report.csv",
            event_category="Data",
        )
        is True
    )
    assert log.coverage.management_events.status is CoverageStatus.COMPLETE
    assert log.window.ingestion_sources == ["cloudtrail:lookup_events", "cloudtrail:s3-athena"]

    # submission grammar: SHOW PARTITIONS without header, SELECT with it
    assert [header for _, header in fake.calls] == [False, True]


def test_athena_failure_marks_data_unavailable_and_keeps_lookup_events():
    """A failed record query never loses the lookup events that did arrive."""
    config = athena_config()
    collector = AWSCollector(config)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    stub_trail_settings(ct_stubber, DATA_SELECTORS)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client
    collector._athena_client = FakeAthenaClient(  # type: ignore[assignment]
        record_error=CollectorOperationError("athena down")
    )

    log = collector.collect_activity(30)  # does not raise

    assert len(log.events) == 4  # the lookup events are intact
    assert log.coverage is not None
    assert log.coverage.data_events.status is CoverageStatus.UNAVAILABLE
    assert log.coverage.management_events.status is CoverageStatus.COMPLETE


def test_proven_no_data_selectors_skips_the_paid_query():
    """No trail records data events: the table cannot hold any — no Athena
    query is issued (cost discipline) and the data side says not_configured."""
    config = athena_config()
    collector = AWSCollector(config)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    stub_trail_settings(ct_stubber, MANAGEMENT_ONLY_SELECTORS)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client
    fake = FakeAthenaClient()
    collector._athena_client = fake  # type: ignore[assignment]

    log = collector.collect_activity(30)

    assert fake.calls == []  # no SHOW PARTITIONS, no record query — nothing scanned
    assert log.coverage is not None
    assert log.coverage.data_events.status is CoverageStatus.NOT_CONFIGURED
    assert len(log.events) == 4  # lookup events unaffected


def test_unreadable_trail_list_reports_unknown_but_still_ingests():
    """describe_trails failed: data events are facts and still ingested;
    the coverage cannot be reasoned about — unknown, fail-closed."""
    config = athena_config()
    collector = AWSCollector(config)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    ct_stubber.add_client_error("describe_trails", service_error_code="AccessDenied", http_status_code=403)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client
    collector._athena_client = FakeAthenaClient(  # type: ignore[assignment]
        partitions=partition_rows(WINDOW_START_30D, WINDOW_END),
        records=[athena_record("athena-1", "2026-11-06T12:00:00Z")],
    )

    log = collector.collect_activity(30)

    assert len(log.events) == 5  # 4 lookup + 1 ingested data event
    assert log.coverage is not None
    assert log.coverage.data_events.status is CoverageStatus.UNKNOWN


def test_extended_window_clips_lookup_and_keeps_management_honest():
    """120-day window with the stage: lookup reads its last 90 days only,
    management honestly partial, Athena ingests the full window."""
    window_start_120d = WINDOW_END - timedelta(days=120)
    lookup_start_90d = WINDOW_END - timedelta(days=90)
    config = athena_config(default_lookback_days=120)
    collector = AWSCollector(config)
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": lookup_start_90d, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    stub_trail_settings(ct_stubber, DATA_SELECTORS)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client
    collector._athena_client = FakeAthenaClient(  # type: ignore[assignment]
        partitions=partition_rows(window_start_120d, WINDOW_END),
        records=[athena_record("athena-1", "2026-08-20T12:00:00Z")],  # outside lookup's reach
    )

    log = collector.collect_activity(120)

    assert log.window.lookback_days == 120
    assert log.window.start == window_start_120d
    assert log.window.end == WINDOW_END
    assert log.coverage is not None
    management = log.coverage.management_events
    assert management.status is CoverageStatus.PARTIAL  # only the last 90 days were reachable
    assert management.window_complete is False
    data = log.coverage.data_events
    assert data.status is CoverageStatus.PARTIAL
    assert data.window_complete is True  # the Athena side covered every day
    assert log.window.ingestion_sources == ["cloudtrail:lookup_events", "cloudtrail:s3-athena"]


def test_extended_window_without_stage_is_still_refused():
    """The 90-day limit stands unless the Athena stage is configured."""
    collector = AWSCollector(athena_config(athena_transport=None, athena_table=None))
    with pytest.raises(CollectorConfigError, match="90"):
        collector.collect_activity(CLOUDTRAIL_MAX_LOOKBACK_DAYS + 30)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (datetime(2025, 1, 1, tzinfo=timezone.utc), datetime(2025, 1, 1, tzinfo=timezone.utc)),
        ("2025-01-01T00:00:00Z", datetime(2025, 1, 1, tzinfo=timezone.utc)),
        ("1735689600", datetime(2025, 1, 1, tzinfo=timezone.utc)),  # epoch seconds
        ("not-a-time", None),
        (None, None),
    ],
)
def test_coerce_trail_started_accepts_every_wire_shape(raw, expected):
    """get_trail_status reports the logging start as timestamp, ISO string
    or epoch string depending on the field — all three must coerce."""
    from permtrim.collectors.aws_collector import _coerce_trail_started

    assert _coerce_trail_started(raw) == expected


def test_flat_advanced_wire_form_is_normalized_to_condition_triples():
    """The API's flat form (one value-list per operator key) expands into
    the {Field, Operator, Values} pseudo-selectors the coverage layer
    parses — one per operator key, values preserved."""
    from permtrim.collectors.aws_collector import _normalize_event_selector_response

    normalized = _normalize_event_selector_response(
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "StartsWith": ["AWS::S3", "AWS::Lambda"]},
                        {"Field": "eventCategory", "NotEquals": ["Insight"]},
                    ]
                }
            ]
        }
    )

    (entry,) = normalized["AdvancedEventSelectors"]
    assert entry["FieldSelectors"] == [
        {"Field": "eventCategory", "Operator": "Equals", "Values": ["Data"]},
        {"Field": "resources.type", "Operator": "StartsWith", "Values": ["AWS::S3", "AWS::Lambda"]},
        {"Field": "eventCategory", "Operator": "NotEquals", "Values": ["Insight"]},
    ]


def test_unrecognized_field_selector_passes_through_and_fails_closed():
    """A data entry whose sibling selector uses an unknown operator form is
    recognized as selecting data events but cannot be parsed — unknown, the
    record query still runs, never not_configured."""
    from permtrim.collectors.aws_collector import _normalize_event_selector_response
    from permtrim.collectors.cloudtrail_coverage import (
        TrailSelectorEvidence,
        data_events_configured,
    )

    normalized = _normalize_event_selector_response(
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "FutureOperator": ["AWS::S3::Object"]},
                    ]
                }
            ]
        }
    )
    # the data entry is recognized, its sibling is unparseable -> data events
    # exist but cannot be reasoned about
    evidence = [TrailSelectorEvidence(trail={**TRAIL, "IsLogging": True}, selectors=normalized)]
    assert data_events_configured(evidence) is None


def test_basic_selectors_pass_through_unnormalized():
    """EventSelectors (basic) already match the coverage layer's contract."""
    from permtrim.collectors.aws_collector import _normalize_event_selector_response

    basic = {
        "EventSelectors": [
            {
                "ReadWriteType": "All",
                "IncludeManagementEvents": True,
                "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}],
            }
        ]
    }
    assert _normalize_event_selector_response(basic) == basic


def test_trail_started_from_start_logging_time_timestamp():
    """StartLoggingTime (timestamp-typed) is preferred when present."""
    collector = AWSCollector(athena_config())
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "describe_trails",
        {"trailList": [TRAIL]},
        expected_params={"includeShadowTrails": False},
    )
    ct_stubber.add_response(
        "get_trail_status",
        {"IsLogging": True, "StartLoggingTime": datetime(2025, 1, 1, tzinfo=timezone.utc)},
        expected_params={"Name": TRAIL["Name"]},
    )
    ct_stubber.add_response(
        "get_event_selectors",
        {"TrailARN": TRAIL["TrailARN"], **DATA_SELECTORS},
        expected_params={"TrailName": TRAIL["Name"]},
    )
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client

    (item,) = collector._fetch_trail_selector_evidence() or []

    assert item.trail["IsLogging"] is True
    assert item.trail["CreateTimestamp"] == datetime(2025, 1, 1, tzinfo=timezone.utc)


def test_unreadable_trail_status_counts_the_whole_trail_unreadable():
    """A failed get_trail_status must not let a possibly-logging trail be
    read as 'records nothing' — it marks the trail's evidence unreadable."""
    collector = AWSCollector(athena_config())
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "describe_trails",
        {"trailList": [TRAIL]},
        expected_params={"includeShadowTrails": False},
    )
    ct_stubber.add_client_error("get_trail_status", service_error_code="AccessDenied", http_status_code=403)
    ct_stubber.activate()
    collector._client_cache["cloudtrail"] = ct_client

    (item,) = collector._fetch_trail_selector_evidence() or []

    assert item.selectors is None  # fail-closed: 'no data events' stays unproven


def test_unified_document_carries_the_coverage_block(collector, stubbed_iam):
    """End-to-end: the snapshot schema change lands — the unified document
    gains activity.coverage and window.ingestion_sources."""
    athena_collector = AWSCollector(athena_config())
    athena_collector._client_cache["iam"] = stubbed_iam[0]
    athena_collector._client_cache["sts"] = stubbed_iam[2]
    ct_client, ct_stubber = stub_client("cloudtrail")
    ct_stubber.add_response(
        "lookup_events",
        {"Events": RAW_EVENTS},
        expected_params={"StartTime": WINDOW_START_30D, "EndTime": WINDOW_END, "MaxResults": 50},
    )
    stub_trail_settings(ct_stubber, DATA_SELECTORS)
    ct_stubber.activate()
    athena_collector._client_cache["cloudtrail"] = ct_client
    athena_collector._athena_client = FakeAthenaClient(  # type: ignore[assignment]
        partitions=partition_rows(WINDOW_START_30D, WINDOW_END),
        records=[athena_record("athena-1", "2026-11-06T12:00:00Z")],
    )

    document = athena_collector.collect(lookback_days=30)

    assert document["meta"]["window"]["ingestion_sources"] == [
        "cloudtrail:lookup_events",
        "cloudtrail:s3-athena",
    ]
    coverage = document["activity"]["coverage"]
    assert coverage["data_events"]["status"] == "partial"
    assert coverage["data_events"]["window_complete"] is True
    assert coverage["management_events"]["status"] == "complete"
    (athena_event,) = [
        event
        for event in document["activity"]["events"]
        if event.get("ingestion_source") == "cloudtrail:s3-athena"
    ]
    assert athena_event["action"] == "s3:PutObject"
    payload = json.dumps(document)  # the whole document stays JSON-serializable
    assert '"cloudtrail:s3-athena"' in payload
