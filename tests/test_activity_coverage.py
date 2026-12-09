"""Task 8.1 — activity provenance & coverage model contracts.

Pins the three properties agreed in the Task 8 design:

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
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from permtrim.models import (
    ActivityCoverage,
    ActivityEvent,
    ActivityLog,
    ActivityWindow,
    CoverageStatus,
    EventCoverage,
    PrincipalKind,
    PrincipalRef,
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
            doc = EventCoverage(status=status).to_dict()
            assert doc["status"] == status.value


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

        for name in ("ActivityCoverage", "CoverageStatus", "EventCoverage"):
            assert getattr(models, name) is not None
            assert name in models.__all__
