"""Live AWS IAM Policy Simulator verification (Task 7).

Pipeline position:

    Existing IAM Findings -> LLM Policy Generation -> Static Guardrail
        -> **AWS IAM Policy Simulator** -> Verified / Manual Review

After a draft passes every static guardrail check, AWS's own authorization
engine gets the final say: :meth:`IAMPolicySimulatorClient.simulate_custom_policy`
(``iam:SimulateCustomPolicy``) evaluates the *not-yet-attached* draft, and
:meth:`IAMPolicySimulatorClient.simulate_principal_policy`
(``iam:SimulatePrincipalPolicy``) evaluates the policies already attached to
a real user/group/role (exposed for comparisons and future drift tracking).
The simulation is read-only — it never performs the API operations it
evaluates.

What a draft has to prove
-------------------------
The used actions are simulated in groups that share one set of original
resource scopes (:func:`simulation_groups`), each group against one concrete
probe ARN per recorded scope (``arn:...:bucket/*`` becomes
``arn:...:bucket/permtrim-wildcard``). For every action the draft must be
allowed on EVERY probed resource: the API answers with one
``EvaluationResult`` per action, whose top-level ``EvalDecision`` is the most
restrictive decision across all requested resources, with the per-resource
detail nested under ``ResourceSpecificResults``. A single denied resource is
enough to reject the draft, so :func:`denied_actions` requires ``allowed`` on
the action-level decision AND on every per-resource decision.

Honesty rules (AWS: simulation results can differ from the live environment —
permtrim supplies only the draft, no context keys, permission boundaries,
resource policies or SCPs):

* A used action AWS would DENY under the draft blocks acceptance — the
  draft goes back to the proposer with the denial as feedback; a stubborn
  deterministic fallback ends in ``manual_review`` (never a rendered
  policy).
* Any infrastructure failure (no credentials, region errors, throttling,
  API or transport errors) is translated into
  :class:`~permtrim.errors.SimulationUnavailableError`; the guardrail
  records ``simulation="unavailable"`` and keeps the statically validated
  outcome. The live layer is an ADDITIONAL verification layer, never a hard
  runtime dependency — and never a production guarantee by itself.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, NoRegionError

from ..errors import SimulationUnavailableError

__all__ = [
    "IAMPolicySimulatorClient",
    "PolicySimulator",
    "denied_actions",
    "probe_arn",
    "simulation_groups",
]

LOGGER = logging.getLogger(__name__)

# Defensive batching: the API documents no explicit ActionNames item cap,
# but huge batches are unwieldy and one oversized request would fail as a
# whole. Each chunk is evaluated independently (per-action evaluations do
# not interact), so batching is semantically safe.
_MAX_ACTIONS_PER_CALL = 100
# EvaluationResults page size (MaxItems; API default 100, valid 1..1000).
_PAGE_SIZE = 100
_ALLOWED = "allowed"

# Filler that replaces the IAM wildcards when a concrete probe ARN is built
# from a recorded scope. It contains no ``*`` or ``?`` itself, so the probe
# matches the pattern it was derived from.
_WILDCARD_FILL = "permtrim-wildcard"
_SINGLE_CHAR_FILL = "x"


# --------------------------------------------------------------------------- #
# Decision extraction (pure functions)
# --------------------------------------------------------------------------- #


def _text(value: Any) -> str:
    """Lowercase ``value`` when it is a string, else ``""``."""
    return value.lower() if isinstance(value, str) else ""


def _action_name(value: Any) -> str:
    """Lowercase, stripped action name — ``""`` for anything that is not one."""
    return value.strip().lower() if isinstance(value, str) else ""


def _missing_context(row: Mapping[str, Any]) -> tuple[str, ...]:
    values = row.get("MissingContextValues")
    if not isinstance(values, list):
        return ()
    # Kept as AWS wrote them: context key names are case-insensitive, the
    # reviewer should see the documented spelling.
    return tuple(value for value in values if isinstance(value, str) and value)


def _iter_decisions(
    evaluation_results: Iterable[Any],
) -> Iterator[tuple[str, str | None, str, tuple[str, ...]]]:
    """Yield ``(action, resource, decision, missing_context_keys)`` per decision.

    ``resource`` is ``None`` for the action-level decision of an
    ``EvaluationResult`` and the probed ARN for the per-resource decisions
    under ``ResourceSpecificResults``. A missing or malformed decision is
    yielded as ``""`` — never as ``"allowed"``.
    """
    for row in evaluation_results:
        if not isinstance(row, dict):
            continue
        name = row.get("EvalActionName")
        if not isinstance(name, str) or not name:
            continue
        action = name.lower()
        yield action, None, _text(row.get("EvalDecision")), _missing_context(row)
        specifics = row.get("ResourceSpecificResults")
        if specifics is None:
            continue
        if not isinstance(specifics, list):
            # Present but unreadable: it proves nothing, so it must not
            # count as an allow.
            yield action, None, "", ()
            continue
        for specific in specifics:
            if not isinstance(specific, dict):
                # Unreadable per-resource entry: it proves nothing, so it
                # must not count as an allow.
                yield action, None, "", ()
                continue
            resource = specific.get("EvalResourceName")
            yield (
                action,
                resource if isinstance(resource, str) else None,
                _text(specific.get("EvalResourceDecision")),
                _missing_context(specific),
            )


def denied_actions(evaluation_results: Iterable[Any], requested: Iterable[str] | None = None) -> list[str]:
    """Actions the simulator did not allow on EVERY resource it evaluated.

    AWS answers with one ``EvaluationResult`` per action. Its top-level
    ``EvalDecision`` is documented as the most restrictive decision across
    all requested resources, and ``ResourceSpecificResults[]`` carries the
    per-resource decisions (``EvalResourceDecision``). This function does
    not rely on the aggregate alone: an action counts as allowed only when
    its action-level decision AND every per-resource decision are
    ``allowed``. Anything else — ``explicitDeny``, ``implicitDeny``, a
    missing or unrecognised decision, an unreadable row — is a denial. If an
    older response shape carries several rows for one action, all of them
    must allow it.

    Fail-closed on purpose: for a draft that must keep working wherever the
    principal was originally allowed, one denied resource is a regression,
    and in a security tool a wrongly reported ALLOW is worse than a draft
    sent back for review.

    Args:
        evaluation_results: Raw ``EvaluationResults`` (batching and
            pagination already merged by the caller).
        requested: The action names that were asked for. Any requested
            action without a result row is reported as denied — a response
            that silently dropped an action proves nothing about it.

    Returns:
        Lowercase action names, sorted and deduplicated.
    """
    allowed_everywhere: dict[str, bool] = {}
    for action, _resource, decision, _missing in _iter_decisions(evaluation_results):
        allowed_everywhere[action] = allowed_everywhere.get(action, True) and decision == _ALLOWED
    denied = {action for action, allowed in allowed_everywhere.items() if not allowed}
    if requested is not None:
        asked = {name for action in requested if (name := _action_name(action))}
        denied |= asked - allowed_everywhere.keys()
    return sorted(denied)


def probe_arn(scope: str) -> str:
    """A concrete ARN that lies inside a recorded resource scope pattern.

    The IAM wildcards ``*`` (any sequence) and ``?`` (one character) are
    replaced by filler text, so the probe matches the scope it was derived
    from and contains no wildcard of its own. Scopes without wildcards are
    returned unchanged. The resource does not need to exist in the account.
    """
    return scope.replace("*", _WILDCARD_FILL).replace("?", _SINGLE_CHAR_FILL)


def simulation_groups(
    used_actions: Iterable[str], used_action_resources: Mapping[str, Sequence[str]] | None
) -> list[tuple[list[str], list[str] | None]]:
    """Split the used actions into ``(actions, resource_arns)`` simulation groups.

    Actions are grouped by the resource scopes they were originally granted
    on, and each group is simulated only against its own scopes. Evaluating
    an action against another action's resources would test grants the
    principal never had and report false denials.

    ``resource_arns`` is ``None`` when the API's documented default (the
    generic ``*`` resource) should be used: for actions with no recorded
    provenance and for actions whose scopes include ``*`` — no concrete
    probe can stand in for "any resource". Every other scope contributes one
    concrete probe ARN (:func:`probe_arn`).

    Groups come back in a stable order (generic group first, then by probe
    list) so the API calls are reproducible.
    """
    grouped: dict[tuple[str, ...] | None, list[str]] = {}
    for action in used_actions:
        name = _action_name(action)
        if not name:
            continue
        scopes = [
            scope for scope in (used_action_resources or {}).get(name, ()) if isinstance(scope, str) and scope
        ]
        key: tuple[str, ...] | None = None
        if scopes and "*" not in scopes:
            key = tuple(sorted({probe_arn(scope) for scope in scopes}))
        grouped.setdefault(key, []).append(name)
    ordered = sorted(grouped, key=lambda key: (key is not None, key or ()))
    return [(grouped[key], list(key) if key is not None else None) for key in ordered]


# --------------------------------------------------------------------------- #
# boto3 client
# --------------------------------------------------------------------------- #


def _unavailable(exc: Exception, operation: str) -> SimulationUnavailableError:
    """Translate one SDK failure into the provider-neutral error."""
    if isinstance(exc, NoCredentialsError):
        return SimulationUnavailableError(
            f"No AWS credentials for {operation!r} — run 'aws configure', set AWS_PROFILE, "
            "or attach an instance role (live simulation skipped)."
        )
    if isinstance(exc, NoRegionError):
        return SimulationUnavailableError(
            f"No AWS region configured for {operation!r} — set AWS_DEFAULT_REGION (live simulation skipped)."
        )
    if isinstance(exc, ClientError):
        response = exc.response if isinstance(exc.response, dict) else {}
        error = response.get("Error")
        if not isinstance(error, dict):
            error = {}
        return SimulationUnavailableError(
            f"AWS API call {operation!r} failed ({error.get('Code', 'Unknown')}): "
            f"{error.get('Message', str(exc))} (live simulation skipped)"
        )
    return SimulationUnavailableError(f"AWS {operation!r} unavailable: {exc} (live simulation skipped)")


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
            raise _unavailable(exc, f"{operation} (client setup)") from exc
        LOGGER.debug("iam.%s(%s)", operation, base_kwargs)
        kwargs = dict(base_kwargs)
        kwargs["MaxItems"] = _PAGE_SIZE
        results: list[dict[str, Any]] = []
        seen_markers: set[str] = set()
        while True:
            try:
                response = getattr(client, operation)(**kwargs)
            except (BotoCoreError, ClientError) as exc:
                raise _unavailable(exc, operation) from exc
            page = response.get("EvaluationResults")
            if isinstance(page, list):
                results.extend(page)
            if not response.get("IsTruncated"):
                return results
            # A truncated page without a fresh Marker would loop forever or
            # pass off a partial answer as complete; either way actions
            # would silently go unevaluated.
            marker = response.get("Marker")
            if not isinstance(marker, str) or not marker or marker in seen_markers:
                raise SimulationUnavailableError(
                    f"AWS {operation!r} returned a truncated page without a new Marker — "
                    "results would be incomplete (live simulation skipped)"
                )
            seen_markers.add(marker)
            kwargs["Marker"] = marker


class PolicySimulator:
    """The Guardrail's live-simulator hook (:data:`SimulatorCallable`).

    Signature: ``(draft, actions, resource_arns) -> actions AWS would not
    allow on every evaluated resource``. A draft that allows every action on
    every probed resource returns ``[]``; an infrastructure failure raises
    :class:`~permtrim.errors.SimulationUnavailableError`, which the guardrail
    turns into ``simulation="unavailable"``. Any other exception is a bug
    and propagates.
    """

    def __init__(self, client: IAMPolicySimulatorClient) -> None:
        self._client = client

    def __call__(
        self,
        draft: dict[str, Any],
        actions: list[str],
        resource_arns: list[str] | None = None,
    ) -> list[str]:
        wanted = {name for action in actions if (name := _action_name(action))}
        if not wanted:
            return []
        results = self._client.simulate_custom_policy([draft], sorted(wanted), resource_arns)
        # Sanity: only report actions the caller actually asked about.
        denied = {action for action in denied_actions(results, requested=wanted) if action in wanted}
        for action, resource, decision, missing in _iter_decisions(results):
            if action in denied and decision != _ALLOWED:
                LOGGER.warning(
                    "policy simulator: %s -> %s%s%s",
                    action,
                    decision or "no decision",
                    f" on {resource}" if resource else "",
                    f" (missing context keys: {', '.join(missing)})" if missing else "",
                )
        return sorted(denied)
