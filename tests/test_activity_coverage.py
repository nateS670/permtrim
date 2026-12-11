"""Task 8.1 — activity provenance & coverage model contracts.

Pins the properties agreed in the Task 8 design and the PR #8 reviews:

1. **Backward compatibility** — every Task 8 field is optional with an
   "absent" default; objects built the pre-Task-8 way (the current
   collector, snapshots without a ``coverage`` block) serialize to exactly
   the same JSON as before. The whole existing suite (which runs on the
   bundled, coverage-less ``sample_snapshot.json``) re-pins this end to end.
2. **Schema** — when set, ``event_category`` / ``resources`` /
   ``ingestion_source`` and ``activity.coverage`` serialize to the agreed
   shape, with the five agreed statuses (complete / partial / unknown /
   unavailable / not_configured).
3. **Fail-closed defaults** — an absent or unverified coverage never claims
   completeness: the default status is ``unknown`` and ``window_complete``
   defaults to ``False``.
4. **Selector scope** — the trail-side narrowing is represented with
   CloudTrail's own advanced-selector vocabulary (``field``/``operator``/
   ``value`` conditions; CloudTrail's per-field combination inside a
   group, OR between groups), because record existence for a covered
   type+region does not prove a *specific* resource, action or identity
   was captured.
5. **Fail-closed verification** — contradictory status/window combinations
   raise at construction; a dimension a selector narrows but the query
   does not supply answers ``False``; conditions on fields the query
   cannot supply (``eventType``, ``userAgent``, …) never certify.
6. **Third-review fixes** — ``resources.type`` is a query dimension (real
   AWS data-event selectors require it); several values for the same
   field combine CloudTrail-style (SELECT operators OR among themselves,
   DESELECT operators AND, and the two sets AND together); an empty
   scope stays the positive "inspected, nothing filtered" claim — a
   source with nothing selected is ``not_configured``, never an empty
   scope (Task 8.4 must keep the two apart).
7. **Fourth-review fixes** — a ``partial`` coverage verified only for
   specific resource types / regions answers ``False`` unless the call
   supplies those dimensions (an unanchored usage cannot be located
   inside the verified subset); a ``SelectorGroup`` with no conditions
   is rejected at construction *and* deserialization (AWS requires at
   least one per selector, and an empty group OR-ed into a scope would
   vacuously certify every query).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from permtrim.models import (
    FIELD_AWS_REGION,
    FIELD_ERROR_MESSAGE,
    FIELD_EVENT_CATEGORY,
    FIELD_EVENT_ID,
    FIELD_EVENT_NAME,
    FIELD_EVENT_SOURCE,
    FIELD_EVENT_TYPE,
    FIELD_MANAGEMENT_EVENT,
    FIELD_READ_ONLY,
    FIELD_RECIPIENT_ACCOUNT_ID,
    FIELD_RESOURCES_ARN,
    FIELD_RESOURCES_TYPE,
    FIELD_SESSION_CREDENTIAL_FROM_CONSOLE,
    FIELD_USER_AGENT,
    FIELD_USER_IDENTITY_ARN,
    ActivityCoverage,
    ActivityEvent,
    ActivityLog,
    ActivityWindow,
    CoverageStatus,
    EventCoverage,
    PrincipalKind,
    PrincipalRef,
    SelectorCondition,
    SelectorGroup,
    SelectorOperator,
    SelectorScope,
    UsageSummary,
)

NOW = datetime(2026, 12, 9, 10, 30, 0, tzinfo=timezone.utc)


def _event(**overrides: object) -> ActivityEvent:
    """A minimal valid event the pre-Task-8 way (no provenance fields)."""
    kwargs: dict[str, object] = {
        "event_id": "example-event-id",
        "time": NOW,
        "principal": PrincipalRef(PrincipalKind.USER, "alice", "arn:aws:iam::1:user/alice"),
        "service": "s3",
        "action": "s3:GetObject",
        "event_source": "s3.amazonaws.com",
        "event_name": "GetObject",
        "is_error": False,
        "error_code": None,
    }
    kwargs.update(overrides)
    return ActivityEvent(**kwargs)  # type: ignore[arg-type]


def _group(*conditions: SelectorCondition) -> SelectorGroup:
    """One selector's terms (AND semantics inside the group)."""
    return SelectorGroup(conditions=list(conditions))


def _scope(*groups: SelectorGroup) -> SelectorScope:
    """A trail's selector list (OR semantics between groups)."""
    return SelectorScope(groups=list(groups))


def _verified(
    status: CoverageStatus = CoverageStatus.COMPLETE,
    selector_scope: SelectorScope | None = None,
) -> EventCoverage:
    """A coverage whose types, regions, window and scope are all recorded as
    verified — COMPLETE by default, PARTIAL when asked."""
    return EventCoverage(
        status=status,
        resource_types=["AWS::S3::Object"],
        regions=["eu-west-1"],
        window_complete=True,
        selector_scope=selector_scope if selector_scope is not None else SelectorScope(),
    )


# --------------------------------------------------------------------- events


class TestEventProvenance:
    def test_pre_task8_event_defaults_are_absent(self):
        event = _event()
        assert event.event_category is None
        assert event.resources == []
        assert event.ingestion_source is None

    def test_pre_task8_event_serializes_to_the_old_shape(self):
        doc = _event().to_dict()
        # no Task 8 key may appear when the fields are unset — old snapshots
        # keep producing byte-identical JSON
        assert "event_category" not in doc
        assert "resources" not in doc
        assert "ingestion_source" not in doc
        assert set(doc) == {
            "event_id",
            "time",
            "principal",
            "service",
            "action",
            "event_source",
            "event_name",
            "is_error",
            "error_code",
            "read_only",
        }

    def test_data_event_serializes_the_agreed_schema(self):
        event = _event(
            event_category="Data",
            resources=[{"type": "AWS::S3::Object", "arn": "arn:aws:s3:::example-bucket/example-file"}],
            ingestion_source="cloudtrail:s3-athena",
        )
        doc = event.to_dict()
        assert doc["event_category"] == "Data"
        assert doc["resources"] == [
            {"type": "AWS::S3::Object", "arn": "arn:aws:s3:::example-bucket/example-file"}
        ]
        assert doc["ingestion_source"] == "cloudtrail:s3-athena"

    def test_management_event_carries_category_and_lookup_source(self):
        event = _event(event_category="Management", ingestion_source="cloudtrail:lookup_events")
        doc = event.to_dict()
        assert doc["event_category"] == "Management"
        assert doc["ingestion_source"] == "cloudtrail:lookup_events"
        assert "resources" not in doc  # no resources recorded -> key absent

    def test_resources_serialize_as_plain_dicts(self):
        resource = {"type": "AWS::S3::Object", "arn": "arn:aws:s3:::bucket/key"}
        event = _event(resources=[resource])
        doc = event.to_dict()
        assert doc["resources"] == [resource]
        assert doc["resources"][0] is not resource  # copied, not aliased
        # caller-side mutation after serialization cannot corrupt the snapshot
        resource["arn"] = "mutated"
        assert doc["resources"][0]["arn"] == "arn:aws:s3:::bucket/key"
        json.dumps(doc)  # and the document stays JSON-safe


# -------------------------------------------------------------------- window


class TestWindowIngestionSources:
    def test_default_window_unchanged(self):
        window = ActivityWindow(start=NOW, end=NOW, lookback_days=30)
        assert window.source == "cloudtrail:lookup_events"
        assert window.truncated is False
        assert window.ingestion_sources == []
        assert "ingestion_sources" not in window.to_dict()

    def test_multi_source_window_is_serialized(self):
        window = ActivityWindow(
            start=NOW,
            end=NOW,
            lookback_days=30,
            ingestion_sources=["cloudtrail:lookup_events", "cloudtrail:s3-athena"],
        )
        doc = window.to_dict()
        assert doc["source"] == "cloudtrail:lookup_events"  # legacy label intact
        assert doc["ingestion_sources"] == ["cloudtrail:lookup_events", "cloudtrail:s3-athena"]


# ------------------------------------------------------------------ coverage


class TestCoverageStatuses:
    def test_the_five_agreed_statuses(self):
        assert {status.value for status in CoverageStatus} == {
            "complete",
            "partial",
            "unknown",
            "unavailable",
            "not_configured",
        }

    def test_event_coverage_defaults_fail_closed(self):
        coverage = EventCoverage()
        assert coverage.status is CoverageStatus.UNKNOWN
        assert coverage.resource_types == []
        assert coverage.regions == []
        assert coverage.window_complete is False

    def test_every_status_serializes_to_its_string(self):
        for status in CoverageStatus:
            coverage = EventCoverage(
                status=status,
                window_complete=status is CoverageStatus.COMPLETE,
            )
            assert coverage.to_dict()["status"] == status.value


class TestActivityCoverageSchema:
    def test_the_agreed_coverage_block(self):
        """The exact shape from the Task 8 design: management partial, data
        events unknown/unverified."""
        coverage = ActivityCoverage(
            management_events=EventCoverage(status=CoverageStatus.PARTIAL),
            data_events=EventCoverage(
                status=CoverageStatus.UNKNOWN,
                resource_types=[],
                regions=[],
                window_complete=False,
            ),
        )
        assert coverage.to_dict() == {
            "management_events": {
                "status": "partial",
                "resource_types": [],
                "regions": [],
                "window_complete": False,
            },
            "data_events": {
                "status": "unknown",
                "resource_types": [],
                "regions": [],
                "window_complete": False,
            },
        }

    def test_verified_data_event_coverage(self):
        coverage = ActivityCoverage(
            management_events=EventCoverage(status=CoverageStatus.COMPLETE, window_complete=True),
            data_events=EventCoverage(
                status=CoverageStatus.PARTIAL,
                resource_types=["AWS::S3::Object", "AWS::Lambda::Function"],
                regions=["eu-west-1", "us-east-1"],
                window_complete=True,
            ),
        )
        doc = coverage.to_dict()
        assert doc["management_events"]["status"] == "complete"
        assert doc["data_events"]["resource_types"] == ["AWS::S3::Object", "AWS::Lambda::Function"]
        assert doc["data_events"]["regions"] == ["eu-west-1", "us-east-1"]
        assert doc["data_events"]["window_complete"] is True


# ----------------------------------------------------------------------- log


class TestActivityLogCoverage:
    def test_log_without_coverage_serializes_unchanged(self):
        log = ActivityLog(
            window=ActivityWindow(start=NOW, end=NOW, lookback_days=30),
            events=[_event()],
            usage={("user", "alice"): UsageSummary(action_counts={"s3:GetObject": 1})},
        )
        assert "coverage" not in log.to_dict()
        assert "coverage" not in log.to_dict(include_events=False)

    def test_log_with_coverage_serializes_the_block(self):
        log = ActivityLog(
            window=ActivityWindow(start=NOW, end=NOW, lookback_days=30),
            events=[],
            usage={},
            coverage=ActivityCoverage(
                management_events=EventCoverage(status=CoverageStatus.PARTIAL),
                data_events=EventCoverage(status=CoverageStatus.NOT_CONFIGURED),
            ),
        )
        doc = log.to_dict()
        assert doc["coverage"]["management_events"]["status"] == "partial"
        assert doc["coverage"]["data_events"]["status"] == "not_configured"

    def test_log_round_trips_through_json(self):
        log = ActivityLog(
            window=ActivityWindow(
                start=NOW,
                end=NOW,
                lookback_days=30,
                ingestion_sources=["cloudtrail:lookup_events", "cloudtrail:s3-athena"],
            ),
            events=[
                _event(),
                _event(
                    event_category="Data",
                    resources=[{"type": "AWS::S3::Object", "arn": "arn:aws:s3:::b/k"}],
                    ingestion_source="cloudtrail:s3-athena",
                ),
            ],
            usage={("user", "alice"): UsageSummary(action_counts={"s3:GetObject": 2})},
            coverage=ActivityCoverage(
                management_events=EventCoverage(status=CoverageStatus.COMPLETE, window_complete=True),
                data_events=EventCoverage(status=CoverageStatus.PARTIAL, resource_types=["AWS::S3::Object"]),
            ),
        )
        payload = json.dumps(log.to_dict())
        reloaded = json.loads(payload)
        assert reloaded["coverage"] == log.coverage.to_dict()
        assert reloaded["window"]["ingestion_sources"] == ["cloudtrail:lookup_events", "cloudtrail:s3-athena"]
        (management_doc, data_doc) = (reloaded["events"][0], reloaded["events"][1])
        assert "event_category" not in management_doc
        assert data_doc["event_category"] == "Data"
        assert data_doc["resources"] == [{"type": "AWS::S3::Object", "arn": "arn:aws:s3:::b/k"}]
        assert data_doc["ingestion_source"] == "cloudtrail:s3-athena"

    def test_models_package_exports_the_new_contracts(self):
        import permtrim.models as models

        for name in (
            "ActivityCoverage",
            "CoverageStatus",
            "EventCoverage",
            "SelectorCondition",
            "SelectorGroup",
            "SelectorOperator",
            "SelectorScope",
            "FIELD_RESOURCES_ARN",
            "FIELD_USER_IDENTITY_ARN",
        ):
            assert getattr(models, name) is not None
            assert name in models.__all__


# ------------------------------------------------------------ selector scope


class TestSelectorScope:
    def test_scope_without_groups_is_unrestricted(self):
        scope = SelectorScope()
        assert scope.is_unrestricted()
        # an inspected, unrestricted selector certifies anything
        assert scope.certifies({}) is True
        assert scope.certifies({FIELD_RESOURCES_ARN: None}) is True

    def test_arn_prefix_condition_narrows_coverage(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked")
            )
        )
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked/key"}) is True
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::other/key"}) is False

    def test_exclusion_is_a_same_group_condition(self):
        # "all of this bucket, except the secret prefix": both conditions
        # must hold inside ONE selector
        scope = _scope(
            _group(
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked"),
                SelectorCondition(
                    FIELD_RESOURCES_ARN, SelectorOperator.NOT_STARTS_WITH, "arn:aws:s3:::tracked/secret"
                ),
            )
        )
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked/file"}) is True
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked/secret/key"}) is False

    def test_event_source_and_name_equality(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_EVENT_SOURCE, SelectorOperator.EQUALS, "s3.amazonaws.com"),
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
            )
        )
        query = {FIELD_EVENT_SOURCE: "s3.amazonaws.com", FIELD_EVENT_NAME: "GetObject"}
        assert scope.certifies(query) is True
        assert (
            scope.certifies({FIELD_EVENT_SOURCE: "lambda.amazonaws.com", FIELD_EVENT_NAME: "GetObject"})
            is False
        )
        assert (
            scope.certifies({FIELD_EVENT_SOURCE: "s3.amazonaws.com", FIELD_EVENT_NAME: "DeleteObject"})
            is False
        )

    def test_read_only_condition(self):
        read_only = _scope(_group(SelectorCondition(FIELD_READ_ONLY, SelectorOperator.EQUALS, True)))
        assert read_only.certifies({FIELD_READ_ONLY: True}) is True
        assert read_only.certifies({FIELD_READ_ONLY: False}) is False
        write_only = _scope(_group(SelectorCondition(FIELD_READ_ONLY, SelectorOperator.EQUALS, "false")))
        assert write_only.certifies({FIELD_READ_ONLY: False}) is True
        assert write_only.certifies({FIELD_READ_ONLY: True}) is False

    def test_operator_strings_are_coerced_case_insensitively(self):
        assert SelectorCondition(FIELD_EVENT_NAME, "startswith", "Get").operator is (
            SelectorOperator.STARTS_WITH
        )
        assert SelectorCondition(FIELD_EVENT_NAME, "EQUALS", "Get").operator is SelectorOperator.EQUALS

    def test_unknown_operator_never_certifies(self):
        # "Contains" is not a CloudTrail operator; it parses but can never
        # be evaluated (fail-closed)
        condition = SelectorCondition(FIELD_EVENT_NAME, "Contains", "Get")
        assert condition.operator == "Contains"
        scope = _scope(_group(condition))
        assert scope.certifies({FIELD_EVENT_NAME: "GetObject"}) is False

    def test_not_equals_and_ends_with_operators(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.NOT_EQUALS, "DeleteObject"),
                SelectorCondition(FIELD_USER_AGENT, SelectorOperator.ENDS_WITH, "aws-cli/2."),
            )
        )
        assert (
            scope.certifies({FIELD_EVENT_NAME: "GetObject", FIELD_USER_AGENT: "tooling/aws-cli/2."}) is True
        )
        assert (
            scope.certifies({FIELD_EVENT_NAME: "DeleteObject", FIELD_USER_AGENT: "tooling/aws-cli/2."})
            is False
        )
        assert scope.certifies({FIELD_EVENT_NAME: "GetObject", FIELD_USER_AGENT: "botocore/1.34"}) is False

    def test_condition_serializes_field_operator_value(self):
        condition = SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::b")
        assert condition.to_dict() == {
            "field": "resources.ARN",
            "operator": "StartsWith",
            "value": "arn:aws:s3:::b",
        }

    def test_bool_value_is_normalized_to_string(self):
        condition = SelectorCondition(FIELD_READ_ONLY, SelectorOperator.EQUALS, True)
        assert condition.value == "true"
        assert condition.to_dict()["value"] == "true"

    def test_condition_round_trips_from_dict(self):
        doc = {"field": "eventName", "operator": "Equals", "value": "GetObject"}
        condition = SelectorCondition.from_dict(doc)
        assert condition.operator is SelectorOperator.EQUALS
        assert condition.to_dict() == doc


# ---------------------------------------------- review 1: missing dimensions


class TestFailClosedOnMissingDimensions:
    """PR #8 review, finding 1: a selector that narrows a dimension the
    query cannot supply must answer "not complete" — never "complete"."""

    def _tracked_getobject(self) -> EventCoverage:
        """Verified coverage whose trail records only one bucket AND only
        GetObject — the review's exact example."""
        return _verified(
            selector_scope=_scope(
                _group(
                    SelectorCondition(
                        FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked-bucket/"
                    ),
                    SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
                )
            )
        )

    def test_no_dimensions_supplied_is_not_complete(self):
        coverage = self._tracked_getobject()
        assert coverage.is_complete_for(resource_type="AWS::S3::Object", region="eu-west-1") is False

    def test_arn_without_event_name_is_not_complete(self):
        coverage = self._tracked_getobject()
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::tracked-bucket/k",
            )
            is False
        )

    def test_event_name_without_arn_is_not_complete(self):
        coverage = self._tracked_getobject()
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                event_name="GetObject",
            )
            is False
        )

    def test_all_restricted_dimensions_supplied_answers_true(self):
        coverage = self._tracked_getobject()
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::tracked-bucket/k",
                event_name="GetObject",
            )
            is True
        )

    def test_event_source_restriction_without_query_value_fails_closed(self):
        coverage = _verified(
            selector_scope=_scope(
                _group(SelectorCondition(FIELD_EVENT_SOURCE, SelectorOperator.EQUALS, "s3.amazonaws.com"))
            )
        )
        assert coverage.is_complete_for(event_name="GetObject") is False
        assert coverage.is_complete_for(event_name="GetObject", event_source="s3.amazonaws.com") is True

    def test_read_only_restriction_without_query_value_fails_closed(self):
        coverage = _verified(
            selector_scope=_scope(_group(SelectorCondition(FIELD_READ_ONLY, SelectorOperator.EQUALS, True)))
        )
        assert coverage.is_complete_for(event_name="GetObject") is False
        assert coverage.is_complete_for(event_name="GetObject", read_only=True) is True
        assert coverage.is_complete_for(event_name="GetObject", read_only=False) is False


# --------------------------------------------- review 2: advanced selectors


class TestAdvancedSelectorFields:
    """PR #8 review, finding 2: the full advanced-selector vocabulary is
    representable, and fields the query cannot supply never certify."""

    def test_user_identity_arn_narrows_by_principal(self):
        """A trail recording only alice's events says nothing about bob's
        silence — or about anyone's when the principal is unknown."""
        coverage = _verified(
            selector_scope=_scope(
                _group(
                    SelectorCondition(
                        FIELD_USER_IDENTITY_ARN, SelectorOperator.EQUALS, "arn:aws:iam::1:user/alice"
                    )
                )
            )
        )
        assert coverage.is_complete_for(principal_arn="arn:aws:iam::1:user/alice") is True
        assert coverage.is_complete_for(principal_arn="arn:aws:iam::1:user/bob") is False
        assert coverage.is_complete_for() is False  # principal not supplied

    def test_unqueryable_fields_never_certify(self):
        for field in (
            FIELD_EVENT_TYPE,
            FIELD_SESSION_CREDENTIAL_FROM_CONSOLE,
            FIELD_ERROR_MESSAGE,
            FIELD_USER_AGENT,
            FIELD_RECIPIENT_ACCOUNT_ID,
            FIELD_MANAGEMENT_EVENT,
            FIELD_EVENT_ID,
        ):
            scope = _scope(_group(SelectorCondition(field, SelectorOperator.EQUALS, "anything")))
            assert scope.certifies({FIELD_EVENT_NAME: "GetObject"}) is False, field

    def test_unqueryable_field_makes_even_complete_coverage_answer_false(self):
        coverage = _verified(
            selector_scope=_scope(
                _group(SelectorCondition(FIELD_EVENT_TYPE, SelectorOperator.EQUALS, "AwsApiCall"))
            )
        )
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::b/k",
                event_name="GetObject",
                read_only=True,
                principal_arn="arn:aws:iam::1:user/alice",
                event_category="Data",
            )
            is False  # the eventType filter can never be verified -> not complete
        )

    def test_event_category_is_a_query_dimension(self):
        coverage = _verified(
            selector_scope=_scope(
                _group(SelectorCondition(FIELD_EVENT_CATEGORY, SelectorOperator.EQUALS, "Data"))
            )
        )
        assert coverage.is_complete_for(event_category="Data") is True
        assert coverage.is_complete_for(event_category="Management") is False
        assert coverage.is_complete_for() is False

    def test_aws_region_condition_uses_the_region_dimension(self):
        coverage = _verified(
            selector_scope=_scope(
                _group(SelectorCondition(FIELD_AWS_REGION, SelectorOperator.EQUALS, "eu-west-1"))
            )
        )
        assert coverage.is_complete_for(region="eu-west-1") is True
        assert coverage.is_complete_for(region="us-east-1") is False

    def test_unknown_field_is_represented_and_fails_closed(self):
        """CloudTrail may grow new fields; they parse, but never certify."""
        condition = SelectorCondition("vpcEndpointId", SelectorOperator.EQUALS, "vpce-1")
        assert condition.field == "vpcEndpointId"
        scope = _scope(_group(condition))
        assert scope.certifies({FIELD_EVENT_NAME: "GetObject"}) is False


# --------------------------------------------- review 3: selector group logic


class TestSelectorGroupLogic:
    """PR #8 review, finding 3: selectors AND within a group, OR between
    groups — cross-combinations must not certify."""

    def _two_selectors(self) -> SelectorScope:
        # selector A: bucket A + GetObject; selector B: bucket B + PutObject
        return _scope(
            _group(
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::bucket-a"),
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
            ),
            _group(
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::bucket-b"),
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "PutObject"),
            ),
        )

    def test_each_selectors_own_combination_certifies(self):
        scope = self._two_selectors()
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-a/k", FIELD_EVENT_NAME: "GetObject"})
            is True
        )
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-b/k", FIELD_EVENT_NAME: "PutObject"})
            is True
        )

    def test_cross_combination_does_not_certify(self):
        """Bucket A + PutObject matches neither selector — the flattened
        model the review rejected would have certified it."""
        scope = self._two_selectors()
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-a/k", FIELD_EVENT_NAME: "PutObject"})
            is False
        )
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-b/k", FIELD_EVENT_NAME: "GetObject"})
            is False
        )

    def test_unrelated_resource_does_not_certify(self):
        scope = self._two_selectors()
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-c/k", FIELD_EVENT_NAME: "GetObject"})
            is False
        )

    def test_cross_combination_stays_false_through_serialization(self):
        original = self._two_selectors()
        scope = SelectorScope.from_dict(json.loads(json.dumps(original.to_dict())))
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-a/k", FIELD_EVENT_NAME: "PutObject"})
            is False
        )
        assert (
            scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::bucket-a/k", FIELD_EVENT_NAME: "GetObject"})
            is True
        )

    def test_group_structure_is_preserved_in_the_document(self):
        doc = self._two_selectors().to_dict()
        assert len(doc["groups"]) == 2
        (group_a, group_b) = doc["groups"]
        assert {condition["field"] for condition in group_a["conditions"]} == {
            "resources.ARN",
            "eventName",
        }
        assert group_b["conditions"][1]["value"] == "PutObject"

    def test_is_complete_for_respects_group_logic(self):
        coverage = _verified(selector_scope=self._two_selectors())
        common = {"resource_type": "AWS::S3::Object", "region": "eu-west-1"}
        assert (
            coverage.is_complete_for(arn="arn:aws:s3:::bucket-a/k", event_name="GetObject", **common) is True
        )
        assert (
            coverage.is_complete_for(arn="arn:aws:s3:::bucket-b/k", event_name="PutObject", **common) is True
        )
        assert (
            coverage.is_complete_for(arn="arn:aws:s3:::bucket-a/k", event_name="PutObject", **common) is False
        )


# ------------------------------------------- review 4: resources.type queries


class TestResourcesTypeQueries:
    """PR #8 review, third round, finding 1: ``resources.type`` is a
    required part of real AWS data-event selectors, so the
    ``resource_type`` parameter must reach the selector query (as
    CloudTrail's ``resources.type`` field) — not only the verified
    resource-type list."""

    def _aws_s3_data_selector(self) -> SelectorScope:
        """AWS's own S3 data-event selector shape: eventCategory,
        resources.type, resources.ARN and eventName in ONE selector."""
        return _scope(
            _group(
                SelectorCondition(FIELD_EVENT_CATEGORY, SelectorOperator.EQUALS, "Data"),
                SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::S3::Object"),
                SelectorCondition(
                    FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked-bucket/"
                ),
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
            )
        )

    def test_real_s3_data_selector_certifies_the_matching_query(self):
        scope = self._aws_s3_data_selector()
        assert (
            scope.certifies(
                {
                    FIELD_EVENT_CATEGORY: "Data",
                    FIELD_RESOURCES_TYPE: "AWS::S3::Object",
                    FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked-bucket/k",
                    FIELD_EVENT_NAME: "GetObject",
                }
            )
            is True
        )

    def test_the_missing_resource_type_dimension_fails_closed(self):
        # before the fix this real AWS selector could never certify: the
        # query carried no resources.type key at all
        scope = self._aws_s3_data_selector()
        assert (
            scope.certifies(
                {
                    FIELD_EVENT_CATEGORY: "Data",
                    FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked-bucket/k",
                    FIELD_EVENT_NAME: "GetObject",
                }
            )
            is False
        )
        assert (
            scope.certifies(
                {
                    FIELD_EVENT_CATEGORY: "Data",
                    FIELD_RESOURCES_TYPE: "AWS::Lambda::Function",
                    FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked-bucket/k",
                    FIELD_EVENT_NAME: "GetObject",
                }
            )
            is False
        )

    def test_resources_type_alone_narrows(self):
        scope = _scope(
            _group(SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::S3::Object"))
        )
        assert scope.certifies({FIELD_RESOURCES_TYPE: "AWS::S3::Object"}) is True
        assert scope.certifies({FIELD_RESOURCES_TYPE: "AWS::Lambda::Function"}) is False

    def test_the_reviewers_exact_scenario_certifies_end_to_end(self):
        """The review's headline scenario: a real AWS S3 data-event
        selector, every other dimension correct — ``resources.type`` was
        the only missing piece, and with it the usage certifies."""
        coverage = _verified(
            status=CoverageStatus.PARTIAL,
            selector_scope=self._aws_s3_data_selector(),
        )
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::tracked-bucket/k",
                event_name="GetObject",
                event_category="Data",
            )
            is True
        )

    def test_end_to_end_without_resource_type_fails_closed(self):
        coverage = _verified(
            status=CoverageStatus.PARTIAL,
            selector_scope=self._aws_s3_data_selector(),
        )
        assert (
            coverage.is_complete_for(
                region="eu-west-1",
                arn="arn:aws:s3:::tracked-bucket/k",
                event_name="GetObject",
                event_category="Data",
            )
            is False
        )


# ------------------------------------ review 4: same-field multi-value logic


class TestMultiValueFieldLogic:
    """PR #8 review, third round, finding 2: several values for the same
    field combine per CloudTrail's documented rule — SELECT operators
    (Equals/StartsWith/EndsWith) OR among themselves, DESELECT operators
    (NotEquals/NotStartsWith/NotEndsWith) AND among themselves, and the
    SELECT and DESELECT sets AND together."""

    def test_multiple_selects_on_one_field_or(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::S3::Object"),
                SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::Lambda::Function"),
            )
        )
        assert scope.certifies({FIELD_RESOURCES_TYPE: "AWS::S3::Object"}) is True
        assert scope.certifies({FIELD_RESOURCES_TYPE: "AWS::Lambda::Function"}) is True
        assert scope.certifies({FIELD_RESOURCES_TYPE: "AWS::DynamoDB::Table"}) is False
        assert scope.certifies({}) is False  # type not supplied — fail closed

    def test_selects_and_deselects_on_one_field_and(self):
        # "both public buckets, minus one secret prefix": selects OR,
        # deselects AND, and the two sets AND together
        scope = _scope(
            _group(
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::a"),
                SelectorCondition(FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::b"),
                SelectorCondition(
                    FIELD_RESOURCES_ARN, SelectorOperator.NOT_STARTS_WITH, "arn:aws:s3:::a/secret"
                ),
            )
        )
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::a/file"}) is True
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::b/file"}) is True
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::a/secret/key"}) is False
        assert scope.certifies({FIELD_RESOURCES_ARN: "arn:aws:s3:::c/file"}) is False

    def test_multiple_deselects_on_one_field_and(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_EVENT_SOURCE, SelectorOperator.NOT_EQUALS, "s3.amazonaws.com"),
                SelectorCondition(FIELD_EVENT_SOURCE, SelectorOperator.NOT_STARTS_WITH, "lambda"),
            )
        )
        assert scope.certifies({FIELD_EVENT_SOURCE: "dynamodb.amazonaws.com"}) is True
        assert scope.certifies({FIELD_EVENT_SOURCE: "s3.amazonaws.com"}) is False
        assert scope.certifies({FIELD_EVENT_SOURCE: "lambda.amazonaws.com"}) is False

    def test_different_fields_still_and(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_EVENT_CATEGORY, SelectorOperator.EQUALS, "Data"),
                SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::S3::Object"),
                SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::Lambda::Function"),
            )
        )
        # the OR happens per field, never across fields
        assert (
            scope.certifies({FIELD_EVENT_CATEGORY: "Data", FIELD_RESOURCES_TYPE: "AWS::S3::Object"}) is True
        )
        assert (
            scope.certifies({FIELD_EVENT_CATEGORY: "Data", FIELD_RESOURCES_TYPE: "AWS::Lambda::Function"})
            is True
        )
        assert (
            scope.certifies({FIELD_EVENT_CATEGORY: "Management", FIELD_RESOURCES_TYPE: "AWS::S3::Object"})
            is False
        )

    def test_unknown_operator_in_a_multi_value_field_fails_closed(self):
        scope = _scope(
            _group(
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
                SelectorCondition(FIELD_EVENT_NAME, "Contains", "Put"),
            )
        )
        assert scope.certifies({FIELD_EVENT_NAME: "GetObject"}) is False

    def test_multi_value_selects_certify_end_to_end(self):
        """A trail data-event-selecting two resource types certifies a
        query for either — the all()-over-conditions reading the review
        rejected would have answered False (a false negative)."""
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object", "AWS::Lambda::Function"],
            regions=["eu-west-1"],
            window_complete=True,
            selector_scope=_scope(
                _group(
                    SelectorCondition(FIELD_EVENT_CATEGORY, SelectorOperator.EQUALS, "Data"),
                    SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::S3::Object"),
                    SelectorCondition(FIELD_RESOURCES_TYPE, SelectorOperator.EQUALS, "AWS::Lambda::Function"),
                )
            ),
        )
        common = {"region": "eu-west-1", "event_category": "Data"}
        assert coverage.is_complete_for(resource_type="AWS::S3::Object", **common) is True
        assert coverage.is_complete_for(resource_type="AWS::Lambda::Function", **common) is True
        assert coverage.is_complete_for(resource_type="AWS::DynamoDB::Table", **common) is False


# ------------------------------------------ review 4: empty scope semantics


class TestEmptyScopeMeaning:
    """PR #8 review, third round, finding 3: ``SelectorScope(groups=())``
    is a positive claim — "selectors inspected, nothing filtered" — and
    must stay distinct from a source that records *nothing* of the
    category: a trail with no data-event selector selected is
    ``not_configured``, never an empty scope (Task 8.4 must keep the
    two apart, and the model already fails closed if it doesn't)."""

    def test_not_configured_never_certifies_even_with_a_scope_attached(self):
        # even if a Task 8.4 translator wrongly attaches an (empty) scope
        # to a not-configured source, the status gate still answers first
        coverage = EventCoverage(
            status=CoverageStatus.NOT_CONFIGURED,
            selector_scope=SelectorScope(),
        )
        assert coverage.is_complete_for() is False
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::bucket/k",
                event_name="GetObject",
                event_category="Data",
            )
            is False
        )

    def test_not_configured_cannot_claim_a_complete_window(self):
        with pytest.raises(ValueError, match="complete' or 'partial'"):
            EventCoverage(status=CoverageStatus.NOT_CONFIGURED, window_complete=True)

    def test_no_data_event_selectors_is_carried_by_the_status_not_a_scope(self):
        """The distinction the docstring pins: an empty scope certifies
        everything *for a verified source* and must only ever be built
        from inspected, unrestricted selectors; the nothing-selected state
        itself carries no scope at all — ``not_configured`` status is the
        information."""
        assert SelectorScope().is_unrestricted() is True
        assert SelectorScope().certifies({FIELD_RESOURCES_TYPE: "AWS::S3::Object"}) is True
        assert EventCoverage(status=CoverageStatus.NOT_CONFIGURED).selector_scope is None


# ------------------------------ review 5: partial coverage's own dimensions


class TestPartialCoverageRestrictedDimensions:
    """PR #8 review, fourth round, finding 1: a PARTIAL coverage is
    verified only for its recorded resource types and regions — a call
    that does not supply a restricted dimension cannot be located inside
    the verified subset, so the answer must be False (fail-closed), even
    when the selector scope itself is unrestricted."""

    def test_the_reviewers_exact_scenario_fails_closed(self):
        # before the fix, the unrestricted scope certified the ARN while
        # the verified resource-type/region lists were never consulted
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=True,
            selector_scope=SelectorScope(),
        )
        assert coverage.is_complete_for(arn="arn:aws:s3:::bucket/key", event_name="GetObject") is False

    def test_missing_resource_type_fails_closed(self):
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object"],
            regions=[],
            window_complete=True,
            selector_scope=SelectorScope(),
        )
        assert coverage.is_complete_for(arn="arn:aws:s3:::bucket/k", event_name="GetObject") is False
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object", arn="arn:aws:s3:::bucket/k", event_name="GetObject"
            )
            is True
        )

    def test_missing_region_fails_closed(self):
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=True,
            selector_scope=SelectorScope(),
        )
        # the type is supplied and verified, but the region — restricted by
        # the coverage — is not: nothing locates the usage in eu-west-1
        assert coverage.is_complete_for(resource_type="AWS::S3::Object", arn="arn:aws:s3:::b/k") is False
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object", region="eu-west-1", arn="arn:aws:s3:::b/k"
            )
            is True
        )

    def test_supplying_both_restricted_dimensions_answers_true(self):
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=True,
            selector_scope=SelectorScope(),
        )
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::bucket/key",
                event_name="GetObject",
            )
            is True
        )

    def test_complete_coverage_stays_complete_without_dimensions(self):
        """The deliberate contrast: COMPLETE means the whole requested
        scope was collected and verified, so an unanchored usage still
        answers True; only PARTIAL is anchored to its verified subset."""
        coverage = EventCoverage(
            status=CoverageStatus.COMPLETE,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=True,
            selector_scope=SelectorScope(),
        )
        assert coverage.is_complete_for() is True


# ------------------------------------ review 5: empty selector groups


class TestEmptyGroupRejection:
    """PR #8 review, fourth round, finding 2: an empty ``SelectorGroup``
    is invalid — AWS's advanced-selector API requires every FieldSelector
    to carry at least one Field condition, and an empty group OR-ed into
    a scope (whose groups are OR-ed) would certify every query,
    neutralizing the restrictive groups next to it."""

    def test_empty_group_is_rejected_at_construction(self):
        with pytest.raises(ValueError, match="at least one condition"):
            SelectorGroup(conditions=())
        with pytest.raises(ValueError, match="at least one condition"):
            SelectorGroup()

    def test_empty_group_is_rejected_at_deserialization(self):
        with pytest.raises(ValueError, match="at least one condition"):
            SelectorGroup.from_dict({"conditions": []})
        with pytest.raises(ValueError, match="at least one condition"):
            SelectorGroup.from_dict({})
        with pytest.raises(ValueError, match="at least one condition"):
            SelectorScope.from_dict({"groups": [{"conditions": []}]})

    def test_an_empty_group_cannot_neutralize_restricted_groups(self):
        # the review's scope — an empty group OR-ed next to an eventName
        # selector used to certify PutObject too; it can no longer be
        # built at all
        with pytest.raises(ValueError):
            SelectorScope(
                groups=(
                    SelectorGroup(conditions=()),
                    SelectorGroup(
                        conditions=(
                            SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
                        )
                    ),
                )
            )

    def test_only_a_scope_with_no_groups_at_all_is_unrestricted(self):
        # the positive claim survives where it belongs: on the scope
        scope = SelectorScope()
        assert scope.is_unrestricted() is True
        assert scope.to_dict() == {"groups": []}
        restricted = _scope(_group(SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject")))
        assert restricted.is_unrestricted() is False


# --------------------------------------------------------------- consistency


class TestCoverageConsistency:
    def test_complete_status_requires_a_complete_window(self):
        with pytest.raises(ValueError, match="window_complete"):
            EventCoverage(status=CoverageStatus.COMPLETE, window_complete=False)

    def test_unverified_statuses_cannot_claim_a_complete_window(self):
        unverified = (CoverageStatus.UNKNOWN, CoverageStatus.UNAVAILABLE, CoverageStatus.NOT_CONFIGURED)
        for status in unverified:
            with pytest.raises(ValueError, match="complete' or 'partial'"):
                EventCoverage(status=status, window_complete=True)

    def test_partial_may_carry_either_window_state(self):
        open_partial = EventCoverage(status=CoverageStatus.PARTIAL, window_complete=False)
        windowed_partial = EventCoverage(status=CoverageStatus.PARTIAL, window_complete=True)
        assert open_partial.window_complete is False
        assert windowed_partial.window_complete is True

    def test_complete_with_complete_window_is_valid(self):
        coverage = EventCoverage(status=CoverageStatus.COMPLETE, window_complete=True)
        assert coverage.window_complete is True


# -------------------------------------------------------------- is_complete_for


class TestIsCompleteFor:
    def test_defaults_fail_closed(self):
        assert EventCoverage().is_complete_for() is False

    def test_missing_selector_scope_fails_closed_even_when_complete(self):
        coverage = EventCoverage(
            status=CoverageStatus.COMPLETE,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=True,
        )
        assert coverage.selector_scope is None
        assert coverage.is_complete_for(resource_type="AWS::S3::Object", region="eu-west-1") is False

    def test_verified_unrestricted_coverage_answers_complete(self):
        coverage = _verified()
        assert coverage.is_complete_for() is True
        assert (
            coverage.is_complete_for(
                resource_type="AWS::S3::Object",
                region="eu-west-1",
                arn="arn:aws:s3:::any-bucket/key",
                event_source="s3.amazonaws.com",
                event_name="GetObject",
                read_only=True,
            )
            is True
        )

    def test_partial_coverage_is_complete_only_inside_its_scope(self):
        """The first review's scenario: same region and resource type, but
        the trail's selector records only one bucket — the other bucket's
        silence proves nothing."""
        coverage = _verified(
            status=CoverageStatus.PARTIAL,
            selector_scope=_scope(
                _group(
                    SelectorCondition(
                        FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked-bucket"
                    )
                )
            ),
        )
        common = {"resource_type": "AWS::S3::Object", "region": "eu-west-1"}
        assert coverage.is_complete_for(arn="arn:aws:s3:::tracked-bucket/key", **common) is True
        assert coverage.is_complete_for(arn="arn:aws:s3:::untracked-bucket/key", **common) is False

    def test_uncovered_dimensions_answer_false(self):
        coverage = _verified()
        assert coverage.is_complete_for(resource_type="AWS::Lambda::Function") is False
        assert coverage.is_complete_for(region="us-east-1") is False
        write_only = _verified(
            selector_scope=_scope(
                _group(SelectorCondition(FIELD_READ_ONLY, SelectorOperator.EQUALS, "false"))
            )
        )
        assert write_only.is_complete_for(read_only=False) is True
        assert write_only.is_complete_for(read_only=True) is False

    def test_incomplete_window_answers_false(self):
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            resource_types=["AWS::S3::Object"],
            regions=["eu-west-1"],
            window_complete=False,
            selector_scope=SelectorScope(),
        )
        assert coverage.is_complete_for(resource_type="AWS::S3::Object", region="eu-west-1") is False

    def test_whole_partial_coverage_is_not_complete(self):
        coverage = _verified(status=CoverageStatus.PARTIAL)
        assert coverage.is_complete_for() is False


# --------------------------------------------------- selector scope serialization


class TestSelectorScopeSerialization:
    def test_coverage_block_serializes_the_scope_when_present(self):
        coverage = EventCoverage(
            status=CoverageStatus.PARTIAL,
            selector_scope=_scope(
                _group(
                    SelectorCondition(
                        FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked-bucket"
                    ),
                    SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
                )
            ),
        )
        assert coverage.to_dict()["selector_scope"] == {
            "groups": [
                {
                    "conditions": [
                        {
                            "field": "resources.ARN",
                            "operator": "StartsWith",
                            "value": "arn:aws:s3:::tracked-bucket",
                        },
                        {"field": "eventName", "operator": "Equals", "value": "GetObject"},
                    ]
                }
            ]
        }

    def test_absent_scope_leaves_the_agreed_block_unchanged(self):
        assert "selector_scope" not in EventCoverage(status=CoverageStatus.PARTIAL).to_dict()

    def test_unrestricted_scope_serializes_as_empty_groups(self):
        # "inspected, nothing filtered" stays distinguishable from None
        # ("never inspected"), which serializes to no key at all
        doc = EventCoverage(status=CoverageStatus.PARTIAL, selector_scope=SelectorScope()).to_dict()
        assert doc["selector_scope"] == {"groups": []}

    def test_log_coverage_with_selector_scope_round_trips(self):
        scope = _scope(
            _group(
                SelectorCondition(
                    FIELD_RESOURCES_ARN, SelectorOperator.STARTS_WITH, "arn:aws:s3:::tracked-bucket"
                ),
                SelectorCondition(FIELD_EVENT_NAME, SelectorOperator.EQUALS, "GetObject"),
            )
        )
        log = ActivityLog(
            window=ActivityWindow(start=NOW, end=NOW, lookback_days=30),
            events=[],
            usage={},
            coverage=ActivityCoverage(
                data_events=EventCoverage(
                    status=CoverageStatus.PARTIAL,
                    resource_types=["AWS::S3::Object"],
                    regions=["eu-west-1"],
                    window_complete=True,
                    selector_scope=scope,
                ),
            ),
        )
        reloaded = json.loads(json.dumps(log.to_dict()))
        scope_doc = reloaded["coverage"]["data_events"]["selector_scope"]
        assert scope_doc["groups"][0]["conditions"][0]["field"] == "resources.ARN"
        rebuilt = SelectorScope.from_dict(scope_doc)
        assert (
            rebuilt.certifies(
                {FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked-bucket/k", FIELD_EVENT_NAME: "GetObject"}
            )
            is True
        )
        assert (
            rebuilt.certifies(
                {FIELD_RESOURCES_ARN: "arn:aws:s3:::tracked-bucket/k", FIELD_EVENT_NAME: "PutObject"}
            )
            is False
        )
