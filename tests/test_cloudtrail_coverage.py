"""Unit tests for the trail-settings coverage translation (Task 8.4).

Pure translation tests: canned ``describe_trails`` / ``get_event_selectors``
payloads go in, :class:`EventCoverage` models come out. The fail-closed
rules get the most attention — "no data events" must be *proven* before
``not_configured`` is claimed, and data coverage is never ``complete``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from permtrim.collectors.cloudtrail_coverage import (
    TrailSelectorEvidence,
    data_events_configured,
    trail_is_logging,
    translate_data_event_coverage,
    translate_management_coverage,
)
from permtrim.models.activity import (
    FIELD_READ_ONLY,
    FIELD_RESOURCES_ARN,
    FIELD_RESOURCES_TYPE,
    ActivityWindow,
    CoverageStatus,
)

WINDOW = ActivityWindow(
    start=datetime(2026, 11, 5, 0, 0, tzinfo=timezone.utc),
    end=datetime(2026, 11, 7, 0, 0, tzinfo=timezone.utc),
    lookback_days=2,
)

MULTI_REGION_TRAIL = {
    "Name": "corp-trail",
    "IsLogging": True,
    "IsMultiRegionTrail": True,
    "HomeRegion": "eu-west-1",
    "CreateTimestamp": datetime(2025, 1, 1, tzinfo=timezone.utc),
}

ADVANCED_DATA_SELECTORS = {
    "AdvancedEventSelectors": [
        {
            "FieldSelectors": [
                {"Field": "eventCategory", "Operator": "Equals", "Values": ["Data"]},
                {"Field": "resources.type", "Operator": "Equals", "Values": ["AWS::S3::Object"]},
            ]
        }
    ]
}

MANAGEMENT_ONLY_ADVANCED = {
    "AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Operator": "Equals", "Values": ["Management"]}]}
    ]
}


def basic_selectors(*data_resources: dict) -> dict:
    """One basic EventSelectors entry with the given DataResources."""
    return {
        "EventSelectors": [
            {"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": list(data_resources)}
        ]
    }


def s3_objects(*values: str) -> dict:
    return {"Type": "AWS::S3::Object", "Values": list(values)}


def evidence(
    trail: dict = MULTI_REGION_TRAIL,
    selectors: dict | None = ADVANCED_DATA_SELECTORS,
) -> list[TrailSelectorEvidence]:
    """One logging trail's evidence with readable selectors."""
    return [TrailSelectorEvidence(trail=trail, selectors=selectors)]


# --------------------------------------------------------------------------- #
# trail_is_logging
# --------------------------------------------------------------------------- #


def test_trail_is_logging_true_only_when_reported() -> None:
    assert trail_is_logging({"IsLogging": True}) is True
    assert trail_is_logging({}) is False  # missing means shadow/stopped/deleted
    assert trail_is_logging({"IsLogging": False}) is False


# --------------------------------------------------------------------------- #
# basic-selector ARN translation
# --------------------------------------------------------------------------- #


def _single_group(evidence_list: list[TrailSelectorEvidence]) -> tuple:
    """(conditions of the only group, translated coverage) for one evidence."""
    coverage = translate_data_event_coverage(evidence_list, WINDOW, window_verified=True)
    assert coverage.selector_scope is not None and len(coverage.selector_scope.groups) == 1
    return coverage.selector_scope.groups[0].conditions, coverage


def test_basic_s3_all_objects_value_translates_to_no_arn_condition() -> None:
    conditions, coverage = _single_group(evidence(selectors=basic_selectors(s3_objects("arn:aws:s3"))))
    assert [(c.field, c.operator.value, c.value) for c in conditions] == [
        (FIELD_RESOURCES_TYPE, "Equals", "AWS::S3::Object")
    ]
    assert coverage.status is CoverageStatus.PARTIAL


def test_basic_s3_deprecated_all_value_is_recognized() -> None:
    _, coverage = _single_group(evidence(selectors=basic_selectors(s3_objects("arn:aws:s3:::"))))
    assert coverage.status is CoverageStatus.PARTIAL


def test_basic_s3_bare_bucket_arn_is_boundary_exact() -> None:
    """A bare bucket ARN covers every object IN that bucket — not same-prefix buckets."""
    conditions, _ = _single_group(evidence(selectors=basic_selectors(s3_objects("arn:aws:s3:::corp"))))
    assert [(c.field, c.operator.value, c.value) for c in conditions] == [
        (FIELD_RESOURCES_TYPE, "Equals", "AWS::S3::Object"),
        (FIELD_RESOURCES_ARN, "StartsWith", "arn:aws:s3:::corp/"),
    ]


def test_basic_s3_object_prefix_is_startswith() -> None:
    conditions, _ = _single_group(
        evidence(selectors=basic_selectors(s3_objects("arn:aws:s3:::corp/finance/")))
    )
    assert [(c.field, c.operator.value, c.value) for c in conditions] == [
        (FIELD_RESOURCES_TYPE, "Equals", "AWS::S3::Object"),
        (FIELD_RESOURCES_ARN, "StartsWith", "arn:aws:s3:::corp/finance/"),
    ]


def test_basic_lambda_wildcard_under_claims_the_unqualified_arn() -> None:
    """``:function:fn:*`` becomes StartsWith without the '*' — the bare ARN then fails."""
    conditions, coverage = _single_group(
        evidence(
            selectors=basic_selectors(
                {
                    "Type": "AWS::Lambda::Function",
                    "Values": ["arn:aws:lambda:eu-west-1:111122223333:function:myfn:*"],
                }
            )
        )
    )
    assert [(c.field, c.operator.value, c.value) for c in conditions] == [
        (FIELD_RESOURCES_TYPE, "Equals", "AWS::Lambda::Function"),
        (FIELD_RESOURCES_ARN, "StartsWith", "arn:aws:lambda:eu-west-1:111122223333:function:myfn:"),
    ]
    # the unqualified ARN itself must NOT certify (under-claim, never over)
    assert (
        coverage.is_complete_for(
            resource_type="AWS::Lambda::Function", arn="arn:aws:lambda:eu-west-1:111122223333:function:myfn"
        )
        is False
    )
    assert (
        coverage.is_complete_for(
            resource_type="AWS::Lambda::Function",
            arn="arn:aws:lambda:eu-west-1:111122223333:function:myfn:v2",
        )
        is True
    )


def test_basic_lambda_all_and_exact_values() -> None:
    all_conditions, _ = _single_group(
        evidence(selectors=basic_selectors({"Type": "AWS::Lambda::Function", "Values": ["arn:aws:lambda"]}))
    )
    assert [c.field for c in all_conditions] == [FIELD_RESOURCES_TYPE]  # no ARN condition

    exact_conditions, _ = _single_group(
        evidence(
            selectors=basic_selectors(
                {"Type": "AWS::Lambda::Function", "Values": ["arn:aws:lambda:eu-west-1:111:function:myfn"]}
            )
        )
    )
    assert (exact_conditions[1].operator.value, exact_conditions[1].value) == (
        "Equals",
        "arn:aws:lambda:eu-west-1:111:function:myfn",
    )


def test_basic_dynamodb_all_and_exact_stream_arns() -> None:
    all_conditions, _ = _single_group(
        evidence(selectors=basic_selectors({"Type": "AWS::DynamoDB::Stream", "Values": ["arn:aws:dynamodb"]}))
    )
    assert [c.field for c in all_conditions] == [FIELD_RESOURCES_TYPE]

    exact_conditions, _ = _single_group(
        evidence(
            selectors=basic_selectors(
                {
                    "Type": "AWS::DynamoDB::Stream",
                    "Values": ["arn:aws:dynamodb:eu-west-1:111:table/t/stream/2026"],
                }
            )
        )
    )
    assert (exact_conditions[1].operator.value, exact_conditions[1].value) == (
        "Equals",
        "arn:aws:dynamodb:eu-west-1:111:table/t/stream/2026",
    )


def test_basic_unknown_resource_type_contributes_nothing_but_notifies_unknown() -> None:
    """Unknown matching semantics: the entry certifies nothing — and 'no data
    events' must not be claimed either, because the trail DID select data events."""
    coverage = translate_data_event_coverage(
        evidence(selectors=basic_selectors({"Type": "AWS::Something::Else", "Values": ["arn:aws:x"]})),
        WINDOW,
        window_verified=True,
    )
    assert coverage.status is CoverageStatus.UNKNOWN


def test_basic_all_arn_value_ors_away_sibling_values() -> None:
    """CloudTrail ORs values: an 'all ARNs' value makes the whole entry unconditioned."""
    conditions, _ = _single_group(
        evidence(selectors=basic_selectors(s3_objects("arn:aws:s3:::corp/finance/", "arn:aws:s3")))
    )
    assert [(c.field, c.operator.value) for c in conditions] == [(FIELD_RESOURCES_TYPE, "Equals")]


def test_basic_read_write_type_adds_condition_or_rejects_unknown() -> None:
    read_only = basic_selectors(s3_objects("arn:aws:s3"))
    read_only["EventSelectors"][0]["ReadWriteType"] = "ReadOnly"
    conditions, _ = _single_group(evidence(selectors=read_only))
    assert (conditions[-1].field, conditions[-1].operator.value, conditions[-1].value) == (
        FIELD_READ_ONLY,
        "Equals",
        "true",
    )

    weird = basic_selectors(s3_objects("arn:aws:s3"))
    weird["EventSelectors"][0]["ReadWriteType"] = "Sometimes"
    coverage = translate_data_event_coverage(evidence(selectors=weird), WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.UNKNOWN  # untrusted selector: not_configured unprovable


def test_basic_malformed_data_resources_contributes_nothing() -> None:
    malformed = {"EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object", "Values": []}]}]}
    coverage = translate_data_event_coverage(evidence(selectors=malformed), WINDOW, window_verified=True)
    # tried to select data events — not_configured stays unprovable
    assert coverage.status is CoverageStatus.UNKNOWN


# --------------------------------------------------------------------------- #
# advanced-selector translation
# --------------------------------------------------------------------------- #


def test_advanced_data_entry_becomes_one_group_with_every_condition() -> None:
    conditions, coverage = _single_group(evidence())
    assert [(c.field, c.operator.value, c.value) for c in conditions] == [
        ("eventCategory", "Equals", "Data"),
        (FIELD_RESOURCES_TYPE, "Equals", "AWS::S3::Object"),
    ]
    assert coverage.resource_types == ["AWS::S3::Object"]
    assert coverage.status is CoverageStatus.PARTIAL  # never complete: type-anchored


def test_advanced_management_only_entry_is_not_a_data_selector() -> None:
    assert data_events_configured(evidence(selectors=MANAGEMENT_ONLY_ADVANCED)) is False


def test_advanced_malformed_entry_certifies_nothing_and_blocks_not_configured() -> None:
    malformed = {
        "AdvancedEventSelectors": [
            {
                "FieldSelectors": [
                    {"Field": "eventCategory", "Operator": "Equals", "Values": ["Data"]},
                    {"Field": "resources.type", "Values": ["AWS::S3::Object"]},  # no Operator
                ]
            }
        ]
    }
    assert data_events_configured(evidence(selectors=malformed)) is None
    coverage = translate_data_event_coverage(evidence(selectors=malformed), WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.UNKNOWN


# --------------------------------------------------------------------------- #
# trail state: logging, regions, creation time
# --------------------------------------------------------------------------- #


def test_non_logging_trail_records_and_proves_nothing() -> None:
    stopped = evidence(trail={**MULTI_REGION_TRAIL, "IsLogging": False})
    assert data_events_configured(stopped) is False
    coverage = translate_data_event_coverage(stopped, WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.NOT_CONFIGURED


def test_single_region_trail_anchors_its_home_region() -> None:
    single = evidence(trail={**MULTI_REGION_TRAIL, "IsMultiRegionTrail": False})
    coverage = translate_data_event_coverage(single, WINDOW, window_verified=True)
    assert coverage.regions == ["eu-west-1"]
    assert (
        coverage.is_complete_for(resource_type="AWS::S3::Object", region="eu-west-1", event_category="Data")
        is True
    )
    assert (
        coverage.is_complete_for(resource_type="AWS::S3::Object", region="us-east-1", event_category="Data")
        is False
    )


def test_single_region_trail_without_home_region_contributes_nothing() -> None:
    homeless = evidence(trail={**MULTI_REGION_TRAIL, "IsMultiRegionTrail": False, "HomeRegion": "  "})
    assert data_events_configured(homeless) is None  # data events exist — not_configured unprovable
    coverage = translate_data_event_coverage(homeless, WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.UNKNOWN


def test_multi_region_trail_adds_no_region_restriction() -> None:
    """The flat regions list cannot enumerate 'every region': it stays empty."""
    coverage = translate_data_event_coverage(evidence(), WINDOW, window_verified=True)
    assert coverage.regions == []
    # a region-less query can certify; a region-supplied one cannot (fail-closed)
    assert coverage.is_complete_for(resource_type="AWS::S3::Object", event_category="Data") is True
    assert (
        coverage.is_complete_for(resource_type="AWS::S3::Object", region="eu-west-1", event_category="Data")
        is False
    )


def test_trail_created_mid_window_never_certifies_the_window() -> None:
    young = evidence(trail={**MULTI_REGION_TRAIL, "CreateTimestamp": WINDOW.start + timedelta(days=1)})
    coverage = translate_data_event_coverage(young, WINDOW, window_verified=True)
    assert coverage.window_complete is False


def test_trail_without_create_timestamp_fails_closed() -> None:
    timeless = {k: v for k, v in MULTI_REGION_TRAIL.items() if k != "CreateTimestamp"}
    coverage = translate_data_event_coverage(evidence(trail=timeless), WINDOW, window_verified=True)
    assert coverage.window_complete is False


def test_trail_created_exactly_at_window_start_predates_it() -> None:
    boundary = evidence(trail={**MULTI_REGION_TRAIL, "CreateTimestamp": WINDOW.start})
    coverage = translate_data_event_coverage(boundary, WINDOW, window_verified=True)
    assert coverage.window_complete is True


# --------------------------------------------------------------------------- #
# data_events_configured and translate_data_event_coverage: the status lattice
# --------------------------------------------------------------------------- #


def test_data_events_configured_with_data_selectors() -> None:
    assert data_events_configured(evidence()) is True


def test_data_events_configured_when_no_selectors_anywhere() -> None:
    """All trails inspected, none select data events — 'no data events' is proven."""
    assert data_events_configured(evidence(selectors=MANAGEMENT_ONLY_ADVANCED)) is False


def test_data_events_configured_unknown_when_trail_list_unreadable() -> None:
    assert data_events_configured(None) is None


def test_data_events_configured_unknown_when_selectors_unreadable() -> None:
    assert data_events_configured(evidence(selectors=None)) is None


def test_translate_not_configured_when_no_data_events_are_proven() -> None:
    coverage = translate_data_event_coverage(
        evidence(selectors=MANAGEMENT_ONLY_ADVANCED), WINDOW, window_verified=True
    )
    assert coverage.status is CoverageStatus.NOT_CONFIGURED
    assert coverage.selector_scope is None  # never an empty scope masquerading as unrestricted
    assert coverage.window_complete is False


def test_translate_unknown_when_evidence_missing() -> None:
    coverage = translate_data_event_coverage(None, WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.UNKNOWN


def test_translate_unknown_when_any_selectors_unreadable() -> None:
    coverage = translate_data_event_coverage(evidence(selectors=None), WINDOW, window_verified=True)
    assert coverage.status is CoverageStatus.UNKNOWN


def test_translate_partial_requires_verified_window_for_completeness() -> None:
    verified = translate_data_event_coverage(evidence(), WINDOW, window_verified=True)
    assert verified.status is CoverageStatus.PARTIAL
    assert verified.window_complete is True

    unverified = translate_data_event_coverage(evidence(), WINDOW, window_verified=False)
    assert unverified.status is CoverageStatus.PARTIAL
    assert unverified.window_complete is False  # missing partition day — fail closed


# --------------------------------------------------------------------------- #
# translate_management_coverage: the lookup_events side
# --------------------------------------------------------------------------- #


def test_management_coverage_complete_only_with_full_window_and_no_truncation() -> None:
    coverage = translate_management_coverage(region="eu-west-1", truncated=False, window_complete=True)
    assert coverage.status is CoverageStatus.COMPLETE
    assert coverage.window_complete is True
    assert coverage.regions == ["eu-west-1"]
    assert coverage.selector_scope is not None and coverage.selector_scope.is_unrestricted()


def test_management_coverage_partial_when_truncated() -> None:
    coverage = translate_management_coverage(region="eu-west-1", truncated=True, window_complete=True)
    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.window_complete is False


def test_management_coverage_partial_when_window_beyond_reach() -> None:
    """An Athena-extended window: lookup only covered its last 90 days."""
    coverage = translate_management_coverage(region="eu-west-1", truncated=False, window_complete=False)
    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.window_complete is False


def test_management_coverage_without_region_certifies_no_region() -> None:
    coverage = translate_management_coverage(region=None, truncated=False, window_complete=True)
    assert coverage.regions == []
