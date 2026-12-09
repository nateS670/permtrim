"""Task 8.1 — activity provenance & coverage model contracts.

Pins the properties agreed in the Task 8 design (and the PR #8 review):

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
4. **Selector scope** — the trail-side narrowing (ARN prefixes,
   eventSource/eventName, read/write, and their negations) is represented,
   because record existence for a covered type+region does not prove a
   *specific* resource was captured.
5. **Consistency** — contradictory status/window combinations raise at
   construction, and ``is_complete_for`` answers per-usage completeness
   fail-closed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from permtrim.models import (
    ActivityCoverage,
    ActivityEvent,
    ActivityLog,
    ActivityWindow,
    CoverageStatus,
    EventCoverage,
    PrincipalKind,
    PrincipalRef,
    ReadWriteType,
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

        for name in ("ActivityCoverage", "CoverageStatus", "EventCoverage", "ReadWriteType", "SelectorScope"):
            assert getattr(models, name) is not None
            assert name in models.__all__


# ------------------------------------------------------------ selector scope


class TestSelectorScope:
    def test_default_scope_is_unrestricted(self):
        scope = SelectorScope()
        assert scope.is_unrestricted()
        assert scope.covers_arn("arn:aws:s3:::any-bucket/key")
        assert scope.covers_event(event_source="s3.amazonaws.com", event_name="GetObject", read_only=True)
        assert scope.covers_event(event_source="lambda.amazonaws.com", event_name="Invoke", read_only=False)

    def test_resource_arn_prefixes_narrow_coverage(self):
        scope = SelectorScope(resource_arns=["arn:aws:s3:::tracked-bucket"])
        assert scope.covers_arn("arn:aws:s3:::tracked-bucket/prefix/key")
        assert not scope.covers_arn("arn:aws:s3:::other-bucket/key")

    def test_excluded_prefixes_always_win(self):
        scope = SelectorScope(exclude_resource_arns=["arn:aws:s3:::audits"])
        assert not scope.covers_arn("arn:aws:s3:::audits/2026/log.json")
        assert scope.covers_arn("arn:aws:s3:::normal-bucket/key")
        assert not scope.is_unrestricted()

    def test_included_and_excluded_prefixes_combine(self):
        scope = SelectorScope(
            resource_arns=["arn:aws:s3:::tracked"],
            exclude_resource_arns=["arn:aws:s3:::tracked/secret"],
        )
        assert scope.covers_arn("arn:aws:s3:::tracked/file")
        assert not scope.covers_arn("arn:aws:s3:::tracked/secret/key")

    def test_event_source_and_event_name_filters(self):
        scope = SelectorScope(event_sources=["s3.amazonaws.com"], event_names=["GetObject", "PutObject"])
        assert scope.covers_event(event_source="s3.amazonaws.com", event_name="GetObject")
        assert not scope.covers_event(event_source="lambda.amazonaws.com", event_name="GetObject")
        assert not scope.covers_event(event_source="s3.amazonaws.com", event_name="DeleteObject")
        assert scope.covers_event()  # no dimension given -> nothing to check

    def test_excluded_event_sources_and_names(self):
        scope = SelectorScope(
            exclude_event_sources=["cloudtrail.amazonaws.com"],
            exclude_event_names=["PutObject"],
        )
        assert not scope.covers_event(event_source="cloudtrail.amazonaws.com")
        assert not scope.covers_event(event_name="PutObject")
        assert scope.covers_event(event_source="s3.amazonaws.com", event_name="GetObject")

    def test_read_write_narrowing(self):
        read_only_scope = SelectorScope(read_write=ReadWriteType.READ_ONLY)
        assert read_only_scope.covers_event(read_only=True)
        assert not read_only_scope.covers_event(read_only=False)
        write_only_scope = SelectorScope(read_write=ReadWriteType.WRITE_ONLY)
        assert write_only_scope.covers_event(read_only=False)
        assert not write_only_scope.covers_event(read_only=True)

    def test_raw_cloudtrail_read_write_strings_are_coerced(self):
        assert SelectorScope(read_write="ReadOnly").read_write is ReadWriteType.READ_ONLY
        with pytest.raises(ValueError):
            SelectorScope(read_write="Sometimes")  # type: ignore[arg-type]

    def test_scope_serializes_all_seven_terms(self):
        scope = SelectorScope(
            read_write=ReadWriteType.READ_ONLY,
            resource_arns=["arn:aws:s3:::tracked-bucket"],
            event_sources=["s3.amazonaws.com"],
            event_names=["GetObject"],
            exclude_resource_arns=["arn:aws:s3:::tracked-bucket/secret"],
            exclude_event_sources=["kms.amazonaws.com"],
            exclude_event_names=["DeleteObject"],
        )
        assert scope.to_dict() == {
            "read_write": "ReadOnly",
            "resource_arns": ["arn:aws:s3:::tracked-bucket"],
            "event_sources": ["s3.amazonaws.com"],
            "event_names": ["GetObject"],
            "exclude_resource_arns": ["arn:aws:s3:::tracked-bucket/secret"],
            "exclude_event_sources": ["kms.amazonaws.com"],
            "exclude_event_names": ["DeleteObject"],
        }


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
        """The review's exact scenario: same region and resource type, but the
        trail's selector records only one bucket — the other bucket's silence
        proves nothing."""
        coverage = _verified(
            status=CoverageStatus.PARTIAL,
            selector_scope=SelectorScope(resource_arns=["arn:aws:s3:::tracked-bucket"]),
        )
        common = {"resource_type": "AWS::S3::Object", "region": "eu-west-1"}
        assert coverage.is_complete_for(arn="arn:aws:s3:::tracked-bucket/key", **common) is True
        assert coverage.is_complete_for(arn="arn:aws:s3:::untracked-bucket/key", **common) is False

    def test_uncovered_dimensions_answer_false(self):
        coverage = _verified()
        assert coverage.is_complete_for(resource_type="AWS::Lambda::Function") is False
        assert coverage.is_complete_for(region="us-east-1") is False
        write_only = _verified(selector_scope=SelectorScope(read_write=ReadWriteType.WRITE_ONLY))
        assert write_only.is_complete_for(read_only=True) is False
        assert write_only.is_complete_for(read_only=False) is True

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
            selector_scope=SelectorScope(resource_arns=["arn:aws:s3:::tracked-bucket"]),
        )
        doc = coverage.to_dict()
        assert doc["selector_scope"]["resource_arns"] == ["arn:aws:s3:::tracked-bucket"]
        assert doc["selector_scope"]["read_write"] == "All"

    def test_absent_scope_leaves_the_agreed_block_unchanged(self):
        assert "selector_scope" not in EventCoverage(status=CoverageStatus.PARTIAL).to_dict()

    def test_log_coverage_with_selector_scope_round_trips(self):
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
                    selector_scope=SelectorScope(resource_arns=["arn:aws:s3:::tracked-bucket"]),
                ),
            ),
        )
        reloaded = json.loads(json.dumps(log.to_dict()))
        scope = reloaded["coverage"]["data_events"]["selector_scope"]
        assert scope["resource_arns"] == ["arn:aws:s3:::tracked-bucket"]
        assert scope["read_write"] == "All"
