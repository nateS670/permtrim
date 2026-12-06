"""Live AWS IAM Policy Simulator verification (Task 7).

Pipeline position:

    Existing IAM Findings -> LLM Policy Generation -> Static Guardrail
        -> **AWS IAM Policy Simulator** -> Verified / Manual Review

After a draft passes every static guardrail check, AWS's own authorization
engine gets the final say: :meth:`IAMPolicySimulatorClient.simulate_custom_policy`
(``iam:SimulateCustomPolicy``) evaluates the *not-yet-attached* draft, and
:meth:`IAMPolicySimulatorClient.simulate_principal_policy`
(``iam:SimulatePrincipalPolicy``) evaluates the policies already attached to
a real user/group/role (used for comparisons and future drift tracking).
The simulation is read-only — it never performs the API operations it
evaluates.

Honesty rules (per the AWS caveats: results can differ from the live
environment because context keys, resource policies and SCPs may not be
fully represented):

* A used action AWS would DENY under the draft blocks acceptance — the
  draft goes back to the proposer with the denial as feedback; a stubborn
  deterministic fallback ends in ``manual_review`` (never a rendered
  policy).
* Any infrastructure failure (no credentials, throttling, API error) is
  translated into :class:`~permtrim.errors.SimulationUnavailableError`;
  the guardrail records ``simulator: "unavailable"`` and the outcome stays
  statically validated. The live layer is an ADDITIONAL verification
  layer, never a hard runtime dependency — and never a production
  guarantee by itself.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, NoRegionError

from ..errors import SimulationUnavailableError

__all__ = ["IAMPolicySimulatorClient", "PolicySimulator", "denied_actions"]

LOGGER = logging.getLogger(__name__)

# Defensive batching: the API documents no explicit ActionNames item cap,
# but huge batches are unwieldy and one oversized request would fail as a
# whole. Each chunk is evaluated independently (per-action evaluations do
# not interact), so batching is semantically safe.
_MAX_ACTIONS_PER_CALL = 100
# EvaluationResults page size (MaxItems; API default 100, valid 1..1000).
_PAGE_SIZE = 100
_ALLOWED = "allowed"


def denied_actions(evaluation_results: list[dict[str, Any]]) -> list[str]:
    """Extract the actions AWS would NOT allow, from raw EvaluationResults.

    The response shape varies with the request: one EvaluationResult per
    action (generic resource), or one per action x resource pair (explicit
    ``ResourceArns``), each optionally carrying per-resource
    ``ResourceSpecificResults``. The rule is the same in every shape: an
    action counts as DENIED only when the caller can perform it on NONE of
    the evaluated resources — matching the tightener's contract that a
    denial must mean "this draft would break observed usage".

    Returns:
        Lowercase action names, sorted and deduplicated.
    """
    verdicts: dict[str, list[str]] = {}
    for row in evaluation_results:
        if not isinstance(row, dict):
            continue
        action = str(row.get("EvalActionName", "")).lower()
        if not action:
            continue
        verdicts.setdefault(action, []).append(str(row.get("EvalDecision", "")).lower())
        for specific in row.get("ResourceSpecificResults") or []:
            if isinstance(specific, dict) and specific.get("EvalDecision"):
                verdicts[action].append(str(specific["EvalDecision"]).lower())
    return sorted(action for action, decisions in verdicts.items() if all(d != _ALLOWED for d in decisions))


class IAMPolicySimulatorClient:
    """Thin boto3 wrapper over the two IAM Policy Simulator API calls.

    Follows the collector conventions: a boto3 session is injectable for
    tests, and every SDK failure is translated into the provider-neutral
    hierarchy — here specifically :class:`SimulationUnavailableError`,
    because the verification layer degrades gracefully instead of crashing
    the tighten pipeline.

    Note: IAM is a global service; boto3's default endpoint resolution
    applies (no region-specific configuration needed).
    """

    def __init__(self, session: Any | None = None) -> None:
        """Create the wrapper.

        Args:
            session: Optional ``boto3.Session`` (tests inject a fake;
                production builds one from the ambient credentials).
        """
        self._session = session
        self._client: Any | None = None

    def _iam(self) -> Any:
        if self._client is None:
            session = self._session or boto3.Session()
            self._client = session.client("iam")
        return self._client

    def simulate_custom_policy(
        self,
        policy_documents: list[dict[str, Any]],
        action_names: list[str],
        resource_arns: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """``iam:SimulateCustomPolicy``: evaluate policies that are NOT attached.

        Args:
            policy_documents: IAM policy documents (dicts) to evaluate.
            action_names: API actions to simulate (lowercase is fine — IAM
                action matching is case-insensitive).
            resource_arns: Resource ARNs to evaluate against. When ``None``
                or empty, the API evaluates against a generic ``*`` resource
                (documented equivalent of passing ``["*"]``).

        Returns:
            Raw ``EvaluationResults`` (paginated, batched).
        """
        if not action_names or not policy_documents:
            return []
        documents = [json.dumps(document) for document in policy_documents]
        results: list[dict[str, Any]] = []
        for start in range(0, len(action_names), _MAX_ACTIONS_PER_CALL):
            batch = action_names[start : start + _MAX_ACTIONS_PER_CALL]
            kwargs: dict[str, Any] = {"PolicyInputList": documents, "ActionNames": batch}
            if resource_arns:
                kwargs["ResourceArns"] = list(resource_arns)
            results.extend(self._simulate("simulate_custom_policy", kwargs))
        return results

    def simulate_principal_policy(
        self,
        policy_source_arn: str,
        action_names: list[str],
        resource_arns: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """``iam:SimulatePrincipalPolicy``: evaluate a REAL principal's policies.

        Evaluates every policy currently attached to / inline on the user,
        group or role identified by ``policy_source_arn`` — useful for
        comparing a principal's current effective permissions against
        findings, and the foundation for the upcoming drift-tracking layer.
        """
        if not action_names:
            return []
        results: list[dict[str, Any]] = []
        for start in range(0, len(action_names), _MAX_ACTIONS_PER_CALL):
            batch = action_names[start : start + _MAX_ACTIONS_PER_CALL]
            kwargs: dict[str, Any] = {"PolicySourceArn": policy_source_arn, "ActionNames": batch}
            if resource_arns:
                kwargs["ResourceArns"] = list(resource_arns)
            results.extend(self._simulate("simulate_principal_policy", kwargs))
        return results

    # ------------------------------------------------------------- internals

    def _simulate(self, operation: str, base_kwargs: dict[str, Any]) -> list[dict[str, Any]]:
        """Run one simulator operation with Marker pagination and error translation."""
        try:
            client = self._iam()
        except BotoCoreError as exc:
            # e.g. ProfileNotFound for a broken AWS_PROFILE — client setup, not a call
            raise SimulationUnavailableError(
                f"AWS IAM client unavailable for {operation!r}: {exc} (live simulation skipped)"
            ) from exc
        LOGGER.debug("iam.%s(%s)", operation, base_kwargs)
        kwargs = dict(base_kwargs)
        kwargs["MaxItems"] = _PAGE_SIZE
        results: list[dict[str, Any]] = []
        while True:
            try:
                response = getattr(client, operation)(**kwargs)
            except NoCredentialsError as exc:
                raise SimulationUnavailableError(
                    f"No AWS credentials for {operation!r} — run 'aws configure', set "
                    "AWS_PROFILE, or attach an instance role (live simulation skipped)."
                ) from exc
            except NoRegionError as exc:
                raise SimulationUnavailableError(
                    f"No AWS region configured for {operation!r} — set AWS_DEFAULT_REGION "
                    "(live simulation skipped)."
                ) from exc
            except ClientError as exc:
                error = exc.response.get("Error", {})
                code = error.get("Code", "Unknown")
                message = error.get("Message", str(exc))
                raise SimulationUnavailableError(
                    f"AWS API call {operation!r} failed ({code}): {message} (live simulation skipped)"
                ) from exc
            except BotoCoreError as exc:
                raise SimulationUnavailableError(
                    f"AWS {operation!r} transport error: {exc} (live simulation skipped)"
                ) from exc
            results.extend(response.get("EvaluationResults") or [])
            if not response.get("IsTruncated"):
                return results
            kwargs["Marker"] = response["Marker"]


class PolicySimulator:
    """The Guardrail's live-simulator hook (:data:`SimulatorCallable`).

    Signature: ``(draft, used_actions, resource_arns) -> actions AWS would
    DENY``. A draft with every used action allowed returns ``[]``; any
    infrastructure failure raises
    :class:`~permtrim.errors.SimulationUnavailableError` (the guardrail
    handles it by recording ``simulator: "unavailable"``); anything else is
    a bug and propagates.
    """

    def __init__(self, client: IAMPolicySimulatorClient) -> None:
        self._client = client

    def __call__(
        self,
        draft: dict[str, Any],
        used_actions: list[str],
        resource_arns: list[str] | None = None,
    ) -> list[str]:
        if not used_actions:
            return []
        results = self._client.simulate_custom_policy([draft], list(used_actions), resource_arns)
        denied = set(denied_actions(results))
        # Sanity: only report actions the caller actually asked about.
        wanted = {action.lower() for action in used_actions}
        return sorted(denied & wanted)
