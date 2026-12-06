"""LLM remediation (Task 4) + live AWS verification (Task 7).

Public surface:
    PolicyProposer / OllamaProposer / DeterministicProposer  — draft generators
    Guardrail / GuardrailVerdict                              — validation
    Tightener / TightenerResult                               — orchestration
    policy_to_hcl                                             — Terraform rendering
    IAMPolicySimulatorClient / PolicySimulator                — live AWS IAM Policy Simulator
    denied_actions / simulation_groups / probe_arn            — simulator decision + scope logic
"""

from .guardrails import Guardrail, GuardrailVerdict, SimulatorCallable
from .proposer import DeterministicProposer, OllamaProposer, PolicyProposer
from .simulator import IAMPolicySimulatorClient, PolicySimulator, denied_actions, probe_arn, simulation_groups
from .terraform import policy_to_hcl, terraform_sanitize_name
from .tightener import PrincipalOutcome, Tightener, TightenerConfig, TightenResult

__all__ = [
    "PolicyProposer",
    "OllamaProposer",
    "DeterministicProposer",
    "Guardrail",
    "GuardrailVerdict",
    "SimulatorCallable",
    "Tightener",
    "TightenerConfig",
    "TightenResult",
    "PrincipalOutcome",
    "policy_to_hcl",
    "terraform_sanitize_name",
    "IAMPolicySimulatorClient",
    "PolicySimulator",
    "denied_actions",
    "simulation_groups",
    "probe_arn",
]
