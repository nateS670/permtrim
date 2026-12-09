"""Tests for the live AWS IAM Policy Simulator layer (Task 7).

Everything runs offline: a scripted fake boto3 session stands in for AWS.

1. Decision extraction — ``denied_actions`` applies the most restrictive rule
   (an action is allowed only on EVERY evaluated resource) and fails closed
   on anything it cannot read.
2. Scope grouping — each used action is simulated against probe ARNs of its
   own original resource scopes.
3. Client — request construction, action batching, Marker pagination and the
   translation of every SDK failure into ``SimulationUnavailableError``.
4. Guardrail — passed / denied / unavailable verdicts: an unreachable
   simulator never crashes the pipeline and never hides an earlier denial.
5. Tightener + CLI — outcome statuses, the ``--simulate`` flag, and no
   rendered policy when AWS denies the deterministic fallback.
"""

from __future__ import annotations

import json
import logging
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    NoRegionError,
    ProfileNotFound,
)

from permtrim import cli
from permtrim.analyzer.action_registry import load_default_registry
from permtrim.analyzer.azure_registry import build_azure_registry
from permtrim.analyzer.findings import AnalysisReport, GrantedAction, PrincipalFinding
from permtrim.errors import SimulationUnavailableError
from permtrim.llm import (
    DeterministicProposer,
    Guardrail,
    IAMPolicySimulatorClient,
    PolicySimulator,
    Tightener,
    denied_actions,
    probe_arn,
    simulation_groups,
)
from permtrim.llm import simulator as simulator_module

DATA_DIR = Path(__file__).resolve().parent.parent / "src" / "permtrim" / "data"
SAMPLE = DATA_DIR / "sample_snapshot.json"
AZURE_SAMPLE = DATA_DIR / "sample_azure_snapshot.json"

ACCOUNT = "123456789012"


@pytest.fixture(scope="module")
def registry():
    return load_default_registry()


# ------------------------------------------------------------------ test data


def result(
    action: str, decision: str = "allowed", resources: list[tuple[str, str]] | None = None, **extra: Any
) -> dict[str, Any]:
    """One ``EvaluationResult``; ``resources`` is a list of ``(arn, decision)`` pairs."""
    row: dict[str, Any] = {"EvalActionName": action, "EvalDecision": decision}
    row.update(extra)
    if resources is not None:
        row["ResourceSpecificResults"] = [
            {
                "EvalResourceName": arn,
                "EvalResourceDecision": resource_decision,
                "MissingContextValues": [],
            }
            for arn, resource_decision in resources
        ]
    return row


def make_wildcard_finding() -> PrincipalFinding:
    """alice: used s3:GetObject, which was originally granted on ``*``."""
    return PrincipalFinding(
        kind="user",
        name="alice",
        arn=f"arn:aws:iam::{ACCOUNT}:user/alice",
        used_actions=["s3:getobject"],
        granted_actions=[GrantedAction("s3:getobject", ["managed:Admin@user/alice"], True, False, "Read")],
        unused_actions=[
            GrantedAction("s3:putobject", ["managed:Admin@user/alice"], False, False, "Write"),
        ],
        used_action_resources={"s3:getobject": ["*"]},
    )


def make_scoped_finding() -> PrincipalFinding:
    """onal: uses s3:GetObject (granted on a bucket prefix and one exact bucket)
    and iam:ListRoles (granted on a role-name prefix); s3:PutObject is unused."""
    grants = {
        "s3:getobject": GrantedAction("s3:getobject", ["inline:s3@user/onal"], True, False, "Read"),
        "s3:putobject": GrantedAction("s3:putobject", ["inline:s3@user/onal"], False, False, "Write"),
        "iam:listroles": GrantedAction("iam:listroles", ["inline:iam@user/onal"], True, False, "Read"),
    }
    return PrincipalFinding(
        kind="user",
        name="onal",
        arn=f"arn:aws:iam::{ACCOUNT}:user/onal",
        used_actions=["iam:listroles", "s3:getobject"],
        granted_actions=sorted(grants.values(), key=lambda grant: grant.action),
        unused_actions=[grants["s3:putobject"]],
        used_action_resources={
            "s3:getobject": ["arn:aws:s3:::audits", "arn:aws:s3:::corp-data/*"],
            "iam:listroles": [f"arn:aws:iam::{ACCOUNT}:role/Team*"],
        },
    )


WILDCARD_DRAFT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}],
}
# Keeps every original scope of both used actions.
SCOPED_DRAFT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": ["arn:aws:s3:::audits", "arn:aws:s3:::corp-data/*"],
        },
        {"Effect": "Allow", "Action": ["iam:ListRoles"], "Resource": [f"arn:aws:iam::{ACCOUNT}:role/Team*"]},
    ],
}
# Drops the exact ``audits`` bucket: nothing is widened, so every static check
# passes — only the simulator, evaluating the ORIGINAL scopes, catches it.
NARROWED_DRAFT = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::corp-data/*"]},
        {"Effect": "Allow", "Action": ["iam:ListRoles"], "Resource": [f"arn:aws:iam::{ACCOUNT}:role/Team*"]},
    ],
}
S3_PROBES = ["arn:aws:s3:::audits", "arn:aws:s3:::corp-data/permtrim-wildcard"]
IAM_PROBES = [f"arn:aws:iam::{ACCOUNT}:role/Teampermtrim-wildcard"]


class FakeIAMClient:
    """Scripted ``iam`` client: each call consumes the next queued step.

    A step is a response dict or an exception to raise. ``responder``
    (``(operation, kwargs) -> response``) replaces the queue when a test needs
    computed responses.
    """

    def __init__(self, steps: list[Any] | None = None, responder: Any = None) -> None:
        self.steps = list(steps or [])
        self.responder = responder
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _handle(self, operation: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((operation, dict(kwargs)))
        if self.responder is not None:
            return self.responder(operation, kwargs)
        assert self.steps, f"unexpected {operation} call"
        step = self.steps.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step

    def simulate_custom_policy(self, **kwargs: Any) -> dict[str, Any]:
        return self._handle("simulate_custom_policy", kwargs)

    def simulate_principal_policy(self, **kwargs: Any) -> dict[str, Any]:
        return self._handle("simulate_principal_policy", kwargs)


class FakeSession:
    def __init__(self, client: FakeIAMClient | None = None, error: Exception | None = None) -> None:
        self._client = client
        self._error = error
        self.service_names: list[str] = []

    def client(self, service_name: str) -> FakeIAMClient:
        self.service_names.append(service_name)
        if self._error is not None:
            raise self._error
        assert self._client is not None
        return self._client


class RecordingSimulator:
    """Hook stand-in: records every call, answers ``[]`` / every action /
    raises, depending on ``answer``."""

    def __init__(self, answer: Any = None) -> None:
        self.answer = answer
        self.calls: list[tuple[dict[str, Any], list[str], list[str] | None]] = []

    def __call__(
        self, draft: dict[str, Any], actions: list[str], resource_arns: list[str] | None = None
    ) -> list[str]:
        self.calls.append((draft, list(actions), resource_arns))
        if callable(self.answer):
            return self.answer(draft, actions, resource_arns)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return list(actions) if self.answer == "all" else []


class ScriptedProposer:
    """Proposer that returns queued drafts and records the feedback it got."""

    name = "scripted"

    def __init__(self, drafts: list[dict[str, Any]]) -> None:
        self.drafts = list(drafts)
        self.feedbacks: list[str | None] = []

    def propose(self, finding: PrincipalFinding, feedback: str | None = None) -> dict[str, Any] | None:
        self.feedbacks.append(feedback)
        return self.drafts.pop(0) if self.drafts else None


def fake_aws(operation: str, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Answer like the simulator API for one draft policy.

    An action is allowed on a resource when an Allow statement lists it and
    one of that statement's Resource patterns matches the resource. Each
    decision is reported at the action level (most restrictive) and per
    resource, the way the API documents it.
    """
    draft = json.loads(kwargs["PolicyInputList"][0])
    rows = []
    for action in kwargs["ActionNames"]:
        specifics = []
        for arn in kwargs.get("ResourceArns") or ["*"]:
            allowed = any(
                statement.get("Effect") == "Allow"
                and action.lower() in [str(name).lower() for name in statement.get("Action", [])]
                and any(fnmatchcase(arn, str(resource)) for resource in statement.get("Resource", []))
                for statement in draft.get("Statement", [])
            )
            specifics.append(
                {
                    "EvalResourceName": arn,
                    "EvalResourceDecision": "allowed" if allowed else "implicitDeny",
                    "MissingContextValues": [],
                }
            )
        decision = (
            "allowed" if all(s["EvalResourceDecision"] == "allowed" for s in specifics) else "implicitDeny"
        )
        rows.append(
            {"EvalActionName": action, "EvalDecision": decision, "ResourceSpecificResults": specifics}
        )
    return {"EvaluationResults": rows}


def _report(finding: PrincipalFinding) -> AnalysisReport:
    return AnalysisReport(
        account_id=ACCOUNT, lookback_days=30, window_truncated=False, dataset={}, findings=[finding]
    )


# ------------------------------------------------- decision extraction (pure)


class TestDeniedActions:
    def test_allowed_on_every_resource_passes(self):
        rows = [result("s3:GetObject", "allowed", [("arn:a", "allowed"), ("arn:b", "allowed")])]
        assert denied_actions(rows) == []

    def test_one_denied_resource_rejects_the_action(self):
        """Regression (PR #7 review): the first version reported an action as
        denied only when it was allowed on NO resource, so a draft that broke
        one of the principal's resources passed whenever another one still
        worked."""
        rows = [result("s3:GetObject", "implicitDeny", [("arn:a", "allowed"), ("arn:b", "implicitDeny")])]
        assert denied_actions(rows) == ["s3:getobject"]

    def test_action_level_allowed_does_not_hide_a_denied_resource(self):
        """The per-resource rows are read; the aggregate alone is not trusted."""
        rows = [result("s3:GetObject", "allowed", [("arn:a", "allowed"), ("arn:b", "explicitDeny")])]
        assert denied_actions(rows) == ["s3:getobject"]

    def test_action_level_deny_is_kept_when_resource_rows_allow(self):
        rows = [result("s3:GetObject", "explicitDeny", [("arn:a", "allowed")])]
        assert denied_actions(rows) == ["s3:getobject"]

    def test_per_resource_decision_is_read_from_its_own_field(self):
        """``ResourceSpecificResults`` carries ``EvalResourceDecision``. A row
        that only has the action-level key name (``EvalDecision``) has no
        readable per-resource decision and must not count as an allow."""
        rows = [
            {
                "EvalActionName": "s3:GetObject",
                "EvalDecision": "allowed",
                "ResourceSpecificResults": [{"EvalResourceName": "arn:a", "EvalDecision": "allowed"}],
            }
        ]
        assert denied_actions(rows) == ["s3:getobject"]

    @pytest.mark.parametrize("decision", [None, "", "allowed ", "Permitted", "unknown", 1, True])
    def test_unrecognised_decision_is_a_denial(self, decision):
        assert denied_actions([result("s3:GetObject", decision)]) == ["s3:getobject"]
        rows = [result("s3:GetObject", "allowed", [("arn:a", decision)])]
        assert denied_actions(rows) == ["s3:getobject"]

    def test_decision_matching_is_case_insensitive(self):
        rows = [result("s3:GetObject", "Allowed", [("arn:a", "ALLOWED")])]
        assert denied_actions(rows) == []

    @pytest.mark.parametrize(
        "row",
        [
            "not a dict",
            {"EvalDecision": "allowed"},
            {"EvalActionName": "s3:GetObject"},
            {
                "EvalActionName": "s3:GetObject",
                "EvalDecision": "allowed",
                "ResourceSpecificResults": "garbage",
            },
            {"EvalActionName": "s3:GetObject", "EvalDecision": "allowed", "ResourceSpecificResults": ["x"]},
            {
                "EvalActionName": "s3:GetObject",
                "EvalDecision": "allowed",
                "ResourceSpecificResults": [{"EvalResourceName": "arn:a"}],
            },
        ],
        ids=[
            "not-a-dict",
            "no-action-name",
            "no-decision",
            "unreadable-specifics",
            "unreadable-entry",
            "entry-without-decision",
        ],
    )
    def test_unreadable_rows_prove_nothing(self, row):
        """What cannot be read as an allow is a denial for the action it names;
        rows without an action name are skipped."""
        if isinstance(row, dict) and "EvalActionName" in row:
            assert denied_actions([row]) == ["s3:getobject"]
        else:
            assert denied_actions([row]) == []

    def test_requested_action_without_a_result_row_is_denied(self):
        """Fail-closed: a response that silently dropped an action proves
        nothing about it."""
        rows = [result("s3:GetObject", "allowed")]
        assert denied_actions(rows, requested=["s3:getobject", "iam:ListRoles"]) == ["iam:listroles"]
        assert denied_actions(rows) == []  # nothing was requested -> nothing is claimed

    def test_empty_response_denies_everything_that_was_requested(self):
        asked = ["S3:GetObject", "iam:ListRoles"]
        assert denied_actions([], requested=asked) == ["iam:listroles", "s3:getobject"]
        assert denied_actions([], requested=[]) == []

    def test_several_rows_for_one_action_must_all_allow(self):
        """Older response shapes repeated an action across rows."""
        rows = [
            result("s3:GetObject", "allowed"),
            result("s3:GetObject", "allowed", [("arn:a", "implicitDeny")]),
        ]
        assert denied_actions(rows) == ["s3:getobject"]
        assert denied_actions([result("s3:GetObject", "allowed"), result("s3:GetObject", "allowed")]) == []

    def test_output_is_lowercase_sorted_and_deduplicated(self):
        rows = [
            result("iam:ListRoles", "explicitDeny"),
            result("s3:GetObject", "implicitDeny"),
            result("IAM:ListRoles", "explicitDeny"),
        ]
        assert denied_actions(rows) == ["iam:listroles", "s3:getobject"]


# ---------------------------------------------------- scope grouping (pure)


class TestSimulationGroups:
    def test_probe_arn_fills_wildcards(self):
        assert probe_arn("arn:aws:s3:::corp-data/*") == "arn:aws:s3:::corp-data/permtrim-wildcard"
        assert probe_arn(f"arn:aws:iam::{ACCOUNT}:role/Team?") == f"arn:aws:iam::{ACCOUNT}:role/Teamx"
        assert probe_arn("arn:aws:s3:::audits") == "arn:aws:s3:::audits"
        probe = probe_arn("arn:aws:s3:::b/*/*/f?*")
        assert probe == "arn:aws:s3:::b/permtrim-wildcard/permtrim-wildcard/fxpermtrim-wildcard"

    def test_actions_are_grouped_by_their_own_original_scopes(self):
        """An action must never be judged against another action's resources:
        that would test grants the principal never had."""
        groups = simulation_groups(
            ["s3:getobject", "s3:putobject", "iam:listroles"],
            {
                "s3:getobject": ["arn:aws:s3:::corp-data/*"],
                "s3:putobject": ["arn:aws:s3:::corp-data/*"],
                "iam:listroles": [f"arn:aws:iam::{ACCOUNT}:role/Team*"],
            },
        )
        assert groups == [
            (["iam:listroles"], IAM_PROBES),
            (["s3:getobject", "s3:putobject"], ["arn:aws:s3:::corp-data/permtrim-wildcard"]),
        ]

    def test_every_original_scope_of_an_action_is_probed_once(self):
        groups = simulation_groups(
            ["s3:getobject"],
            {"s3:getobject": ["arn:aws:s3:::corp-data/*", "arn:aws:s3:::audits", "arn:aws:s3:::audits"]},
        )
        assert groups == [(["s3:getobject"], S3_PROBES)]

    def test_scopes_that_instantiate_alike_share_one_probe(self):
        groups = simulation_groups(
            ["s3:getobject"],
            {"s3:getobject": ["arn:aws:s3:::b/*", "arn:aws:s3:::b/permtrim-wildcard"]},
        )
        assert groups == [(["s3:getobject"], ["arn:aws:s3:::b/permtrim-wildcard"])]

    @pytest.mark.parametrize(
        "scopes",
        [["*"], ["*", "arn:aws:s3:::corp-data/*"], [], [""], [None, 7]],
        ids=["star", "star-and-concrete", "empty", "blank", "not-strings"],
    )
    def test_unbounded_or_missing_scopes_use_the_generic_resource(self, scopes):
        """No concrete probe can stand in for "any resource"; the API's default
        (``*``) is used instead."""
        assert simulation_groups(["s3:getobject"], {"s3:getobject": scopes}) == [(["s3:getobject"], None)]

    def test_action_without_provenance_uses_the_generic_resource(self):
        assert simulation_groups(["s3:getobject"], {}) == [(["s3:getobject"], None)]
        assert simulation_groups(["s3:getobject"], None) == [(["s3:getobject"], None)]

    def test_nothing_to_simulate_means_no_groups(self):
        assert simulation_groups([], {"s3:getobject": ["*"]}) == []
        assert simulation_groups(["", "  "], {}) == []


# -------------------------------------------------------------------- client


class TestIAMPolicySimulatorClient:
    def test_custom_policy_request_shape(self):
        client = FakeIAMClient(steps=[{"EvaluationResults": [result("s3:GetObject")]}])
        wrapper = IAMPolicySimulatorClient(FakeSession(client))

        out = wrapper.simulate_custom_policy([WILDCARD_DRAFT], ["s3:getobject"])

        assert [row["EvalActionName"] for row in out] == ["s3:GetObject"]
        operation, kwargs = client.calls[0]
        assert operation == "simulate_custom_policy"
        assert json.loads(kwargs["PolicyInputList"][0]) == WILDCARD_DRAFT
        assert kwargs["ActionNames"] == ["s3:getobject"]
        assert kwargs["MaxItems"] == 100
        assert "ResourceArns" not in kwargs  # generic "*" resource

    def test_resource_arns_are_forwarded_only_when_given(self):
        client = FakeIAMClient(steps=[{"EvaluationResults": []}, {"EvaluationResults": []}])
        wrapper = IAMPolicySimulatorClient(FakeSession(client))

        wrapper.simulate_custom_policy([WILDCARD_DRAFT], ["s3:getobject"], ["arn:aws:s3:::audits"])
        wrapper.simulate_custom_policy([WILDCARD_DRAFT], ["s3:getobject"], [])

        assert client.calls[0][1]["ResourceArns"] == ["arn:aws:s3:::audits"]
        assert "ResourceArns" not in client.calls[1][1]

    def test_actions_are_batched_and_results_merged(self):
        actions = [f"svc:action{index}" for index in range(250)]

        def respond(operation: str, kwargs: dict[str, Any]) -> dict[str, Any]:
            return {"EvaluationResults": [result(action) for action in kwargs["ActionNames"]]}

        client = FakeIAMClient(responder=respond)
        out = IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy([WILDCARD_DRAFT], actions)

        assert [len(kwargs["ActionNames"]) for _, kwargs in client.calls] == [100, 100, 50]
        assert [row["EvalActionName"] for row in out] == actions

    def test_follows_marker_pagination(self):
        client = FakeIAMClient(
            steps=[
                {"EvaluationResults": [result("a:One")], "IsTruncated": True, "Marker": "page-2"},
                {"EvaluationResults": [result("a:Two")], "IsTruncated": False},
            ]
        )
        out = IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy(
            [WILDCARD_DRAFT], ["a:one", "a:two"]
        )

        assert [row["EvalActionName"] for row in out] == ["a:One", "a:Two"]
        assert "Marker" not in client.calls[0][1]
        assert client.calls[1][1]["Marker"] == "page-2"

    @pytest.mark.parametrize(
        "second_page",
        [
            {"EvaluationResults": [], "IsTruncated": True},
            {"EvaluationResults": [], "IsTruncated": True, "Marker": ""},
            {"EvaluationResults": [result("a:Two")], "IsTruncated": True, "Marker": "page-2"},
        ],
        ids=["no-marker", "empty-marker", "repeated-marker"],
    )
    def test_truncated_page_without_a_new_marker_is_unavailable(self, second_page):
        """Looping forever or passing off a partial answer as complete would
        both leave actions unevaluated."""
        client = FakeIAMClient(
            steps=[
                {"EvaluationResults": [result("a:One")], "IsTruncated": True, "Marker": "page-2"},
                second_page,
            ]
        )
        with pytest.raises(SimulationUnavailableError, match="Marker"):
            IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy(
                [WILDCARD_DRAFT], ["a:one", "a:two"]
            )
        assert len(client.calls) == 2

    @pytest.mark.parametrize(
        "failure",
        [
            NoCredentialsError(),
            NoRegionError(),
            ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "SimulateCustomPolicy"
            ),
            ClientError(
                {"Error": {"Code": "Throttling", "Message": "rate exceeded"}}, "SimulateCustomPolicy"
            ),
            ClientError({}, "SimulateCustomPolicy"),
            EndpointConnectionError(endpoint_url="https://iam.amazonaws.com"),
        ],
        ids=[
            "no-credentials",
            "no-region",
            "access-denied",
            "throttling",
            "client-error-no-detail",
            "transport",
        ],
    )
    def test_every_sdk_failure_becomes_simulation_unavailable(self, failure):
        """No botocore type ever escapes the client: the guardrail only has to
        know one error."""
        client = FakeIAMClient(steps=[failure])
        with pytest.raises(SimulationUnavailableError) as excinfo:
            IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy(
                [WILDCARD_DRAFT], ["s3:getobject"]
            )
        message = str(excinfo.value)
        assert "live simulation skipped" in message
        assert "simulate_custom_policy" in message
        assert "botocore" not in message.lower()

    def test_credentials_and_region_failures_say_how_to_fix_them(self):
        for failure, hint in ((NoCredentialsError(), "AWS_PROFILE"), (NoRegionError(), "AWS_DEFAULT_REGION")):
            client = FakeIAMClient(steps=[failure])
            with pytest.raises(SimulationUnavailableError, match=hint):
                IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy(
                    [WILDCARD_DRAFT], ["s3:getobject"]
                )

    def test_client_setup_failure_is_unavailable(self):
        """A broken AWS_PROFILE fails while the client is built, before any call."""
        session = FakeSession(error=ProfileNotFound(profile="broken"))
        with pytest.raises(SimulationUnavailableError, match="client setup"):
            IAMPolicySimulatorClient(session).simulate_custom_policy([WILDCARD_DRAFT], ["s3:getobject"])

    def test_failure_on_a_later_page_discards_the_partial_result(self):
        client = FakeIAMClient(
            steps=[
                {"EvaluationResults": [result("a:One")], "IsTruncated": True, "Marker": "page-2"},
                ClientError(
                    {"Error": {"Code": "Throttling", "Message": "rate exceeded"}}, "SimulateCustomPolicy"
                ),
            ]
        )
        with pytest.raises(SimulationUnavailableError):
            IAMPolicySimulatorClient(FakeSession(client)).simulate_custom_policy(
                [WILDCARD_DRAFT], ["a:one", "a:two"]
            )

    def test_empty_input_never_calls_aws(self):
        client = FakeIAMClient()
        wrapper = IAMPolicySimulatorClient(FakeSession(client))

        assert wrapper.simulate_custom_policy([WILDCARD_DRAFT], []) == []
        assert wrapper.simulate_custom_policy([], ["s3:getobject"]) == []
        assert wrapper.simulate_principal_policy(f"arn:aws:iam::{ACCOUNT}:user/alice", []) == []
        assert client.calls == []

    def test_principal_policy_evaluates_the_policies_attached_to_a_real_principal(self):
        source = f"arn:aws:iam::{ACCOUNT}:user/alice"
        client = FakeIAMClient(steps=[{"EvaluationResults": [result("s3:GetObject")]}])
        wrapper = IAMPolicySimulatorClient(FakeSession(client))

        wrapper.simulate_principal_policy(source, ["s3:getobject"], ["arn:aws:s3:::audits"])

        operation, kwargs = client.calls[0]
        assert operation == "simulate_principal_policy"
        assert kwargs["PolicySourceArn"] == source
        assert kwargs["ActionNames"] == ["s3:getobject"]
        assert kwargs["ResourceArns"] == ["arn:aws:s3:::audits"]
        assert kwargs["MaxItems"] == 100
        assert "PolicyInputList" not in kwargs

    def test_ambient_session_is_used_when_none_is_injected(self, monkeypatch):
        client = FakeIAMClient(steps=[{"EvaluationResults": [result("s3:GetObject")]}])
        session = FakeSession(client)
        monkeypatch.setattr(simulator_module.boto3, "Session", lambda: session)

        out = IAMPolicySimulatorClient().simulate_custom_policy([WILDCARD_DRAFT], ["s3:getobject"])

        assert [row["EvalActionName"] for row in out] == ["s3:GetObject"]
        assert session.service_names == ["iam"]


# ----------------------------------------------------------------- the hook


class TestPolicySimulatorHook:
    def test_reports_only_denied_actions_that_were_asked_for(self, caplog):
        caplog.set_level(logging.WARNING, logger="permtrim.llm.simulator")
        rows = [
            result(
                "s3:GetObject",
                "implicitDeny",
                [("arn:aws:s3:::audits", "implicitDeny")],
                MissingContextValues=["aws:SourceIp"],
            ),
            result("iam:ListRoles", "allowed"),
            result("ec2:StartInstances", "explicitDeny"),  # never asked for
        ]
        hook = PolicySimulator(
            IAMPolicySimulatorClient(FakeSession(FakeIAMClient(steps=[{"EvaluationResults": rows}])))
        )

        assert hook(WILDCARD_DRAFT, ["S3:GetObject", "iam:ListRoles"], ["arn:aws:s3:::audits"]) == [
            "s3:getobject"
        ]
        # The reviewer gets the resource and the context keys AWS complained about.
        assert "s3:getobject -> implicitdeny on arn:aws:s3:::audits" in caplog.text
        assert "missing context keys: aws:SourceIp" in caplog.text

    def test_missing_result_row_counts_as_denied(self):
        rows = [result("s3:GetObject", "allowed")]
        hook = PolicySimulator(
            IAMPolicySimulatorClient(FakeSession(FakeIAMClient(steps=[{"EvaluationResults": rows}])))
        )

        assert hook(WILDCARD_DRAFT, ["s3:getobject", "iam:listroles"]) == ["iam:listroles"]

    def test_no_actions_means_no_aws_call(self):
        client = FakeIAMClient()
        assert PolicySimulator(IAMPolicySimulatorClient(FakeSession(client)))(WILDCARD_DRAFT, []) == []
        assert client.calls == []

    def test_infrastructure_failure_propagates_for_the_guardrail_to_handle(self):
        hook = PolicySimulator(
            IAMPolicySimulatorClient(FakeSession(FakeIAMClient(steps=[NoCredentialsError()])))
        )
        with pytest.raises(SimulationUnavailableError):
            hook(WILDCARD_DRAFT, ["s3:getobject"])


# ----------------------------------------------------------------- guardrail


class TestGuardrailSimulation:
    def test_passing_simulation_is_recorded(self, registry):
        hook = RecordingSimulator()
        verdict = Guardrail(registry, simulator=hook).validate(make_wildcard_finding(), WILDCARD_DRAFT)

        assert verdict.ok, verdict.reasons
        assert verdict.simulation == "passed"
        assert verdict.denied_actions == []
        # "*" provenance -> one call against the API's generic resource
        assert hook.calls == [(WILDCARD_DRAFT, ["s3:getobject"], None)]

    def test_without_a_hook_nothing_is_claimed(self, registry):
        verdict = Guardrail(registry).validate(make_wildcard_finding(), WILDCARD_DRAFT)
        assert verdict.ok, verdict.reasons
        assert verdict.simulation is None

    def test_denied_action_rejects_the_draft(self, registry):
        hook = RecordingSimulator("all")
        verdict = Guardrail(registry, simulator=hook).validate(make_wildcard_finding(), WILDCARD_DRAFT)

        assert not verdict.ok
        assert verdict.simulation == "denied"
        assert verdict.denied_actions == ["s3:getobject"]
        assert verdict.reasons == ["policy simulator would DENY these used actions: s3:getobject"]

    def test_unavailable_simulator_keeps_the_static_result(self, registry, caplog):
        """Regression (PR #7 review): the guardrail never caught
        ``SimulationUnavailableError``, so a missing credential or an API
        error aborted the whole tighten run."""
        caplog.set_level(logging.WARNING, logger="permtrim.llm.guardrails")
        hook = RecordingSimulator(SimulationUnavailableError("No AWS credentials (live simulation skipped)."))
        verdict = Guardrail(registry, simulator=hook).validate(make_wildcard_finding(), WILDCARD_DRAFT)

        assert verdict.ok, verdict.reasons
        assert verdict.simulation == "unavailable"
        assert "live policy simulation skipped" in caplog.text

    def test_unexpected_hook_error_is_not_swallowed(self, registry):
        hook = RecordingSimulator(RuntimeError("bug in the simulator adapter"))
        with pytest.raises(RuntimeError, match="bug in the simulator adapter"):
            Guardrail(registry, simulator=hook).validate(make_wildcard_finding(), WILDCARD_DRAFT)

    def test_draft_that_failed_a_static_check_never_reaches_the_simulator(self, registry):
        hook = RecordingSimulator("all")
        bogus = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObjekt"], "Resource": "*"}],
        }
        verdict = Guardrail(registry, simulator=hook).validate(make_wildcard_finding(), bogus)

        assert not verdict.ok
        assert verdict.simulation is None
        assert hook.calls == []

    def test_azure_drafts_are_not_sent_to_the_aws_simulator(self):
        document = json.loads(AZURE_SAMPLE.read_text(encoding="utf-8"))
        azure_registry = build_azure_registry(document)
        finding = PrincipalFinding(
            kind="user",
            name="zeynep@contoso.com",
            arn=None,
            provider="azure",
            used_actions=["microsoft.storage/blob/containers/read", "microsoft.storage/storageaccounts/read"],
            granted_actions=[
                GrantedAction(
                    "microsoft.storage/blob/containers/read", ["m"], True, False, "Read", data_plane=True
                ),
                GrantedAction(
                    "microsoft.storage/storageaccounts/read", ["m"], True, False, "Read", data_plane=False
                ),
            ],
            used_action_resources={},
            unknown_usage_actions=[],
        )
        draft = DeterministicProposer(azure_registry, azure_subscription="sub-1").propose(finding)
        hook = RecordingSimulator("all")

        verdict = Guardrail(azure_registry, simulator=hook).validate(finding, draft)

        assert verdict.ok, verdict.reasons
        assert verdict.simulation is None
        assert hook.calls == []

    def test_each_group_is_simulated_against_its_own_original_scopes(self, registry):
        """Resource ARN integration: the hook receives concrete probe ARNs of
        the scopes each action was originally granted on — not just the
        action names."""
        hook = RecordingSimulator()
        verdict = Guardrail(registry, simulator=hook).validate(make_scoped_finding(), SCOPED_DRAFT)

        assert verdict.ok, verdict.reasons
        assert verdict.simulation == "passed"
        assert hook.calls == [
            (SCOPED_DRAFT, ["iam:listroles"], IAM_PROBES),
            (SCOPED_DRAFT, ["s3:getobject"], S3_PROBES),
        ]

    def test_draft_dropping_an_original_scope_is_caught_on_that_resource(self, registry):
        """End to end through the real client and hook, with a fake IAM API.

        ``NARROWED_DRAFT`` keeps ``corp-data/*`` but drops the exact
        ``audits`` bucket. Nothing is widened, so every static check passes;
        only AWS's own evaluation on the ORIGINAL scopes shows that the draft
        would break reads on ``arn:aws:s3:::audits``.
        """
        session = FakeSession(FakeIAMClient(responder=fake_aws))
        guardrail = Guardrail(registry, simulator=PolicySimulator(IAMPolicySimulatorClient(session)))

        assert guardrail.validate(make_scoped_finding(), SCOPED_DRAFT).simulation == "passed"

        verdict = guardrail.validate(make_scoped_finding(), NARROWED_DRAFT)
        assert not verdict.ok
        assert verdict.simulation == "denied"
        assert verdict.denied_actions == ["s3:getobject"]

    def test_denial_seen_before_an_outage_is_not_washed_away(self, registry):
        """First group denied, second group cannot be evaluated: the draft
        stays rejected."""
        answers: list[Any] = [
            ["iam:listroles"],
            SimulationUnavailableError("throttled (live simulation skipped)."),
        ]

        def hook(draft: dict[str, Any], actions: list[str], resource_arns: list[str] | None) -> list[str]:
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        verdict = Guardrail(registry, simulator=hook).validate(make_scoped_finding(), SCOPED_DRAFT)

        assert not verdict.ok
        assert verdict.simulation == "denied"
        assert verdict.denied_actions == ["iam:listroles"]

    def test_outage_after_a_passing_group_is_only_marked_unavailable(self, registry):
        answers: list[Any] = [[], SimulationUnavailableError("throttled (live simulation skipped).")]

        def hook(draft: dict[str, Any], actions: list[str], resource_arns: list[str] | None) -> list[str]:
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        verdict = Guardrail(registry, simulator=hook).validate(make_scoped_finding(), SCOPED_DRAFT)

        assert verdict.ok, verdict.reasons
        assert verdict.simulation == "unavailable"

    def test_nothing_simulated_means_nothing_claimed(self, registry):
        """``"passed"`` is reserved for drafts AWS actually evaluated."""
        hook = RecordingSimulator("all")
        idle = PrincipalFinding(kind="user", name="x", arn=None)
        verdict = Guardrail(registry, simulator=hook)._validate_live(idle, {}, hook)

        assert verdict.ok
        assert verdict.simulation is None
        assert hook.calls == []


# ----------------------------------------------------------- tightener + CLI


class TestTightenerWithSimulator:
    def test_offline_run_records_no_simulation(self, registry):
        result = Tightener(DeterministicProposer(registry), registry).tighten(_report(make_scoped_finding()))

        outcome = result.outcomes[0]
        assert outcome.status == "verified"
        assert outcome.simulation is None
        entry = result.to_dict()["outcomes"][0]
        assert entry["simulation"] is None
        assert entry["simulation_denied"] == []

    def test_simulated_acceptance_is_written_to_the_result_json(self, registry):
        guardrail = Guardrail(registry, simulator=RecordingSimulator())
        result = Tightener(DeterministicProposer(registry), registry, guardrail=guardrail).tighten(
            _report(make_scoped_finding())
        )

        outcome = result.outcomes[0]
        assert outcome.status == "verified"
        assert outcome.simulation == "passed"
        assert outcome.policy is not None
        entry = result.to_dict()["outcomes"][0]
        assert entry["simulation"] == "passed"
        assert entry["simulation_denied"] == []

    def test_simulation_denied_fallback_ends_in_manual_review_without_policy(self, registry):
        """AWS denies a used action under the deterministic fallback too: no
        policy may be rendered, and the reviewer sees which actions."""
        guardrail = Guardrail(registry, simulator=RecordingSimulator("all"))
        result = Tightener(DeterministicProposer(registry), registry, guardrail=guardrail).tighten(
            _report(make_scoped_finding())
        )

        outcome = result.outcomes[0]
        assert outcome.status == "manual_review"
        assert outcome.review_reason == "simulation_denied"
        assert outcome.simulation == "denied"
        assert outcome.simulation_denied == ["iam:listroles", "s3:getobject"]
        assert outcome.policy is None
        assert result.validated == []
        assert outcome.attempts[-1].startswith("fallback rejected by the live policy simulator")

    def test_unavailable_simulator_still_produces_a_policy(self, registry):
        hook = RecordingSimulator(SimulationUnavailableError("throttled (live simulation skipped)."))
        guardrail = Guardrail(registry, simulator=hook)
        result = Tightener(DeterministicProposer(registry), registry, guardrail=guardrail).tighten(
            _report(make_scoped_finding())
        )

        outcome = result.outcomes[0]
        assert outcome.status == "verified"
        assert outcome.simulation == "unavailable"
        assert outcome.policy is not None

    def test_a_denied_draft_is_retried_with_the_denial_as_feedback(self, registry):
        def deny_reads_when_the_audits_bucket_is_missing(draft, actions, resource_arns=None):
            if "s3:getobject" in actions and "audits" not in json.dumps(draft):
                return ["s3:getobject"]
            return []

        proposer = ScriptedProposer([NARROWED_DRAFT, SCOPED_DRAFT])
        guardrail = Guardrail(registry, simulator=deny_reads_when_the_audits_bucket_is_missing)

        outcome = (
            Tightener(proposer, registry, guardrail=guardrail)
            .tighten(_report(make_scoped_finding()))
            .outcomes[0]
        )

        assert outcome.status == "verified"
        assert outcome.policy == SCOPED_DRAFT
        assert outcome.simulation == "passed"
        assert outcome.attempts[0].startswith("attempt 1: rejected")
        assert "policy simulator would DENY these used actions: s3:getobject" in outcome.attempts[0]
        assert proposer.feedbacks[1] is not None and "s3:getobject" in proposer.feedbacks[1]


class TestCliSimulateFlag:
    def test_simulate_is_off_by_default(self):
        parser = cli.build_parser()
        assert parser.parse_args(["tighten", "snapshot.json"]).simulate is False
        assert parser.parse_args(["tighten", "snapshot.json", "--simulate"]).simulate is True

    @staticmethod
    def _outcome(doc: dict[str, Any], principal: str) -> dict[str, Any]:
        return next(entry for entry in doc["outcomes"] if entry["principal"] == principal)

    def test_tighten_simulate_reports_the_simulator_result(self, tmp_path, monkeypatch, capsys):
        hook = RecordingSimulator()
        monkeypatch.setattr(cli, "_build_live_simulator", lambda: hook)
        output = tmp_path / "tightened"

        code = cli.main(
            [
                "tighten",
                str(SAMPLE),
                "--proposer",
                "deterministic",
                "--allow-unknown-data-plane-usage",  # the sample's s3:* grants
                "--output",
                str(output),
                "--simulate",
            ]
        )

        assert code == 0
        out = capsys.readouterr().out
        assert "[policy simulator: passed]" in out
        assert hook.calls == [(hook.calls[0][0], ["s3:getobject"], None)]
        assert (
            self._outcome(json.loads((output / "tightening_result.json").read_text()), "user:alice")[
                "simulation"
            ]
            == "passed"
        )
        assert (output / "tightened_policies.tf").exists()

    def test_tighten_simulate_denied_fallback_writes_no_policy(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(cli, "_build_live_simulator", lambda: RecordingSimulator("all"))
        output = tmp_path / "tightened"

        code = cli.main(
            [
                "tighten",
                str(SAMPLE),
                "--proposer",
                "deterministic",
                "--allow-unknown-data-plane-usage",
                "--output",
                str(output),
                "--simulate",
            ]
        )

        assert code == 0
        out = capsys.readouterr().out
        assert "manual_review" in out
        assert "DENIES used actions under every draft (s3:getobject)" in out
        assert not (output / "tightened_policies.tf").exists()
        entry = self._outcome(json.loads((output / "tightening_result.json").read_text()), "user:alice")
        assert entry["status"] == "manual_review"
        assert entry["review_reason"] == "simulation_denied"
        assert entry["simulation_denied"] == ["s3:getobject"]

    def test_tighten_simulate_unavailable_still_writes_terraform(self, tmp_path, monkeypatch, capsys):
        hook = RecordingSimulator(SimulationUnavailableError("No AWS credentials (live simulation skipped)."))
        monkeypatch.setattr(cli, "_build_live_simulator", lambda: hook)
        output = tmp_path / "tightened"

        code = cli.main(
            [
                "tighten",
                str(SAMPLE),
                "--proposer",
                "deterministic",
                "--allow-unknown-data-plane-usage",
                "--output",
                str(output),
                "--simulate",
            ]
        )

        assert code == 0
        assert "[policy simulator: unavailable]" in capsys.readouterr().out
        assert (output / "tightened_policies.tf").exists()

    def test_tighten_without_simulate_never_builds_a_simulator(self, tmp_path, monkeypatch):
        def must_not_be_called():
            raise AssertionError("--simulate was not given")

        monkeypatch.setattr(cli, "_build_live_simulator", must_not_be_called)
        output = tmp_path / "tightened"

        code = cli.main(["tighten", str(SAMPLE), "--proposer", "deterministic", "--output", str(output)])

        assert code == 0
        doc = json.loads((output / "tightening_result.json").read_text())
        assert all(entry["simulation"] is None for entry in doc["outcomes"])

    def test_tighten_simulate_is_ignored_for_azure(self, tmp_path, monkeypatch, caplog):
        caplog.set_level(logging.WARNING, logger="permtrim.cli")
        hook = RecordingSimulator()
        monkeypatch.setattr(cli, "_build_live_simulator", lambda: hook)
        output = tmp_path / "azure"

        code = cli.main(["tighten", str(AZURE_SAMPLE), "--output", str(output), "--simulate"])

        assert code == 0
        assert "the live policy simulator is AWS-only (--simulate ignored)" in caplog.text
        assert hook.calls == []
        doc = json.loads((output / "tightening_result.json").read_text())
        assert doc["outcomes"]
        assert all(entry["simulation"] is None for entry in doc["outcomes"])
