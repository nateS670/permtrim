# permtrim — Roadmap

As of v1.0.0 the chain runs end to end on two providers: Tasks 1–5 are
complete — Collector → Analyzer → Graph → LLM Tightener + Guardrail for
AWS **and** Azure. The items below are independent stages that operate on
the unified snapshot schema.

## Status summary

| Task | Module | Status |
| --- | --- | --- |
| 1 | AWS IAM + CloudTrail collection (`collectors/aws_collector.py`) | ✅ Complete (0.1.0) |
| 2 | Least-privilege analyzer | ✅ Complete (0.2.0) |
| 3 | Graph database processing (Neo4j) | ✅ Complete (0.5.0) |
| 4 | Terraform generation with LLM + guardrail (Ollama / Llama-3) | ✅ Complete (0.2.0) |
| 5 | Azure integration (`collectors/azure_collector.py`) | ✅ Complete (1.0.0) |
| 7 | Live AWS IAM Policy Simulator verification (`llm/simulator.py`) | ✅ Complete (post-1.0.0) |
| 8 | CloudTrail data-event intelligence via Athena | 🚧 In progress (8.1–8.3 ✅, 8.4 in review) |

## Post-v1.0.0 ideas

- A third provider (GCP IAM) — follow the "adding a new provider" guide in
  `CONTRIBUTING.md`.
- A comparison mode that tracks permission bloat (drift) over time; the
  `iam:SimulatePrincipalPolicy` client for it is in place (see Task 7) but
  not wired to the CLI.

## Task 2 — Least-privilege analyzer (`analyzer/`) — ✅ COMPLETE

Input: the unified snapshot (`principals[]`). Output: `findings[]` — per
principal, the sets of "granted but unused" permissions.

- Parse policy documents statement by statement (Effect, Action,
  NotAction, Resource, Condition, wildcard expansion of `s3:Get*`).
- Fold permissions arriving through groups into the member; intersect with
  the permission boundary.
- Classify unused permissions: never used / error-only (`error_action_counts`
  > 0 and `action_counts` == 0 → the permission never actually works) /
  ambitious wildcards.
- Risk score: wildcard ratio × usage frequency.

## Task 3 — Graph database (`graph/`) — ✅ COMPLETE

The model as implemented (builder, `graph/builder.py`):
`(:Principal:User|Role)`, `(:Group)`, `(:Policy:Managed|Inline)`,
`(:Action {service, access_level, wildcard, expansion_size})`;
edges `MEMBER_OF`, `GRANTED {via_group}`, `ALLOWS {pattern}`,
`CAN_USE {used, access_level, via_policies}` (effective permission from the
analyzer), `INVOKED {count}`, `ATTEMPTED {count, error_count}` (attempts
where every call got AccessDenied).

Paths:
- **ingest**: official neo4j driver, UNWIND bulk loading, idempotent MERGE
  (key constraints), `--clear` (4,010 nodes live in < 10 s);
- **export**: driver-free literal `permtrim_graph.cypher` (can be pasted
  into the Browser with `:source`) + `queries.cypher` (6 queries);
- **render**: database-free PNG (the README image).

Ready-made queries (`graph/queries.py`): hidden permission paths via
groups, cross-policy intersection, weighted excess-permission ranking,
unused permissions-management, denied attempts, wildcard blast radius.
One command with Docker: `docker compose up -d` + `permtrim graph
<snapshot> --mode ingest`.

## Task 4 — Terraform generation with an LLM (`llm/`) — ✅ COMPLETE

Local inference (Ollama, default `llama3.2`; data never leaves the machine).
Flow: findings → LLM draft → **guardrail** (hallucination check, coverage,
no-new-permissions, structure) → on rejection the error is fed back
(3 attempts) → deterministic fallback if still failing. Accepted drafts are
converted into `aws_iam_policy` HCL (heredoc JSON). Tested scenarios:
an LLM that hallucinates gets rejected and fixes itself with feedback; an
LLM that tries to "fix" coverage with `Action: "*"` gets rejected;
deterministic fallback for a stubborn LLM.

## Task 7 — Live AWS IAM Policy Simulator (`llm/simulator.py`) — ✅ COMPLETE

An optional, additional verification layer on top of the static guardrails:
`permtrim tighten <snapshot> --simulate` (AWS only; needs AWS credentials and
`iam:SimulateCustomPolicy` on the calling identity). The simulation performs
no real API operations.

- `IAMPolicySimulatorClient` wraps `iam:SimulateCustomPolicy` (a policy that
  is not attached yet) and `iam:SimulatePrincipalPolicy` (the policies
  attached to a real user, group or role — exposed for comparisons, not
  wired to the CLI). Actions are batched, pages are followed through
  `Marker`, and every SDK failure — no credentials, no region, access
  denied, throttling, transport errors, a truncated page without a new
  marker — becomes `SimulationUnavailableError`.
- Each used action is simulated against its own original resource scopes
  (`simulation_groups`): one concrete probe ARN per recorded scope
  (`probe_arn`), and the API's generic `*` resource for `*` scopes or
  missing provenance.
- `denied_actions` applies the most restrictive rule: an action counts as
  allowed only when AWS allows it on every evaluated resource. A missing or
  unreadable decision is a denial, and so is a requested action that is
  absent from the response.
- The guardrail skips the live layer for Azure drafts and for drafts that
  already failed a static check, and records what happened on the verdict
  and the outcome (`simulation`: `passed` / `denied` / `unavailable` /
  `None`).
- A denial rejects the draft and is fed back to the proposer. A denied
  deterministic fallback ends in `manual_review` with
  `review_reason: "simulation_denied"` and no policy generated.

Not a guarantee: AWS documents that simulation results can differ from the
live environment, and permtrim supplies no context keys, permission
boundaries, resource policies or SCPs. `tests/test_simulator.py` runs against
a scripted fake boto3 session; CI has no AWS credentials, so the live API
itself is not exercised there.

## Task 5 — Azure RBAC (`collectors/azure_collector.py`) — ✅ COMPLETE

Concept mapping: User→`user`, Service Principal/Managed Identity→`role`,
Group→`group`; role definitions land in the managed-policy catalog
(`builtin`/`custom`). Clients are injectable through the constructor (in
tests, fake clients built from the real `azure-mgmt` model classes — no
account needed); AAD resolution goes through the `PrincipalResolver`
protocol.

Analyzer: `PolicySet` reads both formats (AWS `Statement` + Azure
`permissions`/`notActions`/`dataActions`); `AzureActionRegistry` builds the
snapshot universe; in the risk score, `Microsoft.Authorization/*` operations
count as permissions-management. The guardrail verifies Azure drafts too;
DeterministicProposer produces custom role JSON (applied with
`az role definition create`).

Sample data: `data/sample_azure_snapshot.json` (generated from the mock SDK
chain: `scripts/make_azure_sample.py`).

## Task 6 — CI & quality pipeline — ✅ COMPLETE (first slice)

`.github/workflows/ci.yml`: a lint job (ruff check + format check + mypy,
0 errors), a Python 3.10–3.12 test matrix (pytest + `permtrim demo` smoke),
and an integration job with a Neo4j service container
(`tests/test_neo4j_integration.py` — clean skip without `NEO4J_URI`). The
local quality pipeline uses the same commands: `ruff check`,
`ruff format --check`, `mypy`, `pytest`.

Also in this slice: `permtrim report` — a single-file standalone HTML audit
report (summary cards, embedded graph, sortable risk table, principal
details, guardrail-verified policy blocks; AWS Terraform / Azure custom
role JSON).

## Task 6 remaining candidates (per feedback)

- CI: GitHub Actions — pytest + ruff + mypy; Neo4j with testcontainers.
- `permtrim report` command: HTML report generation.

## Task 8 — CloudTrail data-event intelligence (Athena) — 🚧 IN PROGRESS

`cloudtrail:lookup_events` (Task 1) is bounded by two hard AWS limits: 90
days of history and management events only. Task 8 reads the trail's
S3 → Athena deliveries instead — as far back as the trail keeps its S3
objects, and including the recorded data events (`s3:GetObject`, Lambda
invokes, DynamoDB item ops). Sliced into independently reviewable stages:

- **8.1 — Coverage models (`models/activity.py`) — ✅ COMPLETE (PR #8,
  merged 2026-12-12).** The permission-coverage vocabulary: which
  CloudTrail query dimensions an event can answer (`eventSource`,
  `eventName`, `resources.type`, ...), which values are certifiable vs.
  must stay wildcards, and the rules that anchor partial coverage to its
  restricted dimensions.
- **8.2 — Athena transport client (`collectors/cloudtrail_athena.py`) —
  ✅ COMPLETE (PR #9, merged 2026-12-12).** The query lifecycle only:
  start → poll → page results, provider-neutral error translation, a
  read-only three-operation API surface (no `StopQueryExecution` on
  timeout) for trusted internally generated SQL — explicitly NOT a
  SELECT-only guarantee (the full configuration-dependent IAM permission
  list lives in the module docstring); deliberately NOT registered in
  the collector factory.
- **8.3 — Result parser (`collectors/cloudtrail_athena_parser.py`) — ✅
  COMPLETE (PR #10, merged 2026-12-12).** Turns `AthenaQueryResult` rows
  into the 8.1 activity models: each row carries one full CloudTrail record
  JSON in a single column (default `message`, overridable — full records
  because `GetQueryResults` renders STRUCT/ARRAY columns as lossy Hive
  text). A pure module-level function, no API calls; principal resolution
  and field coercion reused via `cloudtrail_shared` (imported, not
  duplicated); skip rules mirror the `lookup_events` parser
  (non-`AwsApiCall`, missing source/action/timestamp, corrupt/NULL
  records); every event carries `eventCategory`, normalized `resources`
  and `ingestion_source: cloudtrail:s3-athena`.
- **8.4 — Athena pipeline + coverage wiring (`cloudtrail_athena_query.py`,
  `cloudtrail_coverage.py`, `cloudtrail_athena_ingest.py`, `cloudtrail_shared.py`,
  `aws_collector.py`) — in review.** Connects transport (8.2) and parser
  (8.3) to real CloudTrail data, in five pieces: (1) **SQL construction by
  grammar** — the closed-form day-bounded SELECT returning full record JSON
  plus the metastore-only `SHOW PARTITIONS` (identifiers quoted, literals
  only strftime-rendered days and one category value — a real guarantee, not
  a starts-with-SELECT check); the partition column is required, so every
  query is scan-bounded (8.2's cost discipline enforced by the generator).
  (2) **Partition verification** — `window_complete` requires every day of
  the window to exist as a partition (a missing day cannot distinguish
  "no events" from "not loaded"; fail-closed), with `SHOW PARTITIONS`
  submitted `header=False` because UTILITY statements carry no SELECT
  header row (Task 8.2's `fetch_results`/`execute_query` gained the opt-in
  `header` flag for that). (3) **Coverage translation** — trail settings
  (`describe_trails` + `get_event_selectors`) become the 8.1 coverage
  models: advanced `eventCategory=Data` entries and basic `DataResources`
  translate to selector groups (S3 bucket ARNs boundary-exact via
  `StartsWith(bucket + "/")`, Lambda exact, DDB streams exact, all-ARN
  values unconstrained), single-region trails anchor their home region,
  trails must predate the window, and data coverage is never `complete`
  (type-anchored by AWS's own selector requirements). (4) **Snapshot
  wiring** — `AWSCollectorConfig.athena_transport` + `athena_table` opt the
  collector into the stage: data events are ingested over the same window
  (category-filtered, window-trimmed, deduplicated by `eventID`), the
  `ActivityLog` always carries an `ActivityCoverage` block (the schema
  change lands here, as planned), and windows beyond 90 days become legal
  (lookup reads its last 90 days, Athena the full window, management
  coverage honestly reports `partial`). (5) **Fail-closed validation** — no
  data-event selectors anywhere means `not_configured` (never an empty
  scope masquerading as unrestricted); unreadable selectors mean `unknown`;
  an Athena failure means `unavailable` with the lookup events intact.
  Shared CloudTrail primitives moved from `aws_collector` into
  `cloudtrail_shared` (the wiring would otherwise create an import cycle;
  imported, still not duplicated).
- **8.5 — Analyzer decisions (upcoming).** Coverage-aware unknown-usage
  semantics for data-plane actions.
