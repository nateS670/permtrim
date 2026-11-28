#!/usr/bin/env python3
"""Check the local IAM inventory for freshness against the live AWS reference.

Usage:
    python scripts/check_iam_freshness.py [prefix_file]

Exit codes (fail-closed by design):
    0 - the local inventory matches the live reference
    1 - the check could not run (reference unreachable or unparsable);
        the failure is reported loudly and never masked
    2 - drift detected: new service prefixes exist in the live reference;
        a GitHub issue is opened when a token is available
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_CHECK_FAILED = 1
EXIT_DRIFT = 2

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PREFIX_FILE = REPO_ROOT / "data" / "iam_dataset_prefixes.txt"

REFERENCE_URLS = (
    # Verified live path (2026-11): the iam-dataset repository keeps the AWS
    # definition under the aws/ directory; the previous root-level paths 404.
    "https://raw.githubusercontent.com/iann0036/iam-dataset/main/aws/iam_definition.json",
)

USER_AGENT = "permtrim-freshness-check/1.0"
HTTP_TIMEOUT_SECONDS = 30
DRIFT_ISSUE_TITLE = "IAM inventory drift detected"


class ReferenceUnavailableError(Exception):
    """Raised when no live reference source could be fetched or parsed."""


def _headers(token: str | None = None) -> dict[str, str]:
    """Build HTTP headers, adding auth headers when a token is given."""
    headers = {"User-Agent": USER_AGENT}
    if token:
        headers["Accept"] = "application/vnd.github+json"
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _http_get(url: str, token: str | None = None) -> str:
    """GET a URL and return the response body as text."""
    request = urllib.request.Request(url, headers=_headers(token))
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
        return response.read().decode("utf-8")


def _http_post(url: str, token: str, payload: dict[str, Any]) -> None:
    """POST a JSON payload to a URL."""
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers=_headers(token),
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
        response.read()


def load_inventory_prefixes(path: Path) -> set[str]:
    """Load local inventory service prefixes from the snapshot file.

    Accepts one prefix per line, comma-separated values, blank lines,
    and comments marked with '#'. Values are normalized to lowercase.
    """
    prefixes: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.split("#", 1)[0].strip().lower()
        if not cleaned:
            continue
        for token in cleaned.replace(",", " ").split():
            prefixes.add(token)
    if not prefixes:
        raise ValueError(f"inventory prefix file is empty: {path}")
    return prefixes


def _extract_service_items(payload: Any) -> list[Any]:
    """Find the service item list inside a reference JSON payload."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("data", "services", "service_list", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        if payload and all(isinstance(value, (dict, list)) for value in payload.values()):
            return [{"service": key} for key in payload]
    return []


def parse_reference_prefixes(payload: Any) -> set[str]:
    """Extract service prefixes from a parsed reference payload.

    Raises ValueError when no prefixes can be extracted, so that an
    unusable reference always fails the check instead of passing it.
    """
    prefixes: set[str] = set()
    for item in _extract_service_items(payload):
        if isinstance(item, str):
            prefixes.add(item.strip().lower())
            continue
        if not isinstance(item, dict):
            continue
        for key in ("service", "service_prefix", "prefix"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                prefixes.add(value.strip().lower())
                break
    if not prefixes:
        raise ValueError("reference contains no service prefixes")
    return prefixes


def fetch_reference() -> set[str]:
    """Fetch the live reference and return its service prefix set.

    Tries each known reference URL in order and raises
    ReferenceUnavailableError when none can be fetched or parsed.
    """
    errors: list[str] = []
    for url in REFERENCE_URLS:
        try:
            payload = json.loads(_http_get(url))
            prefixes = parse_reference_prefixes(payload)
        except (urllib.error.URLError, ValueError, TimeoutError) as exc:
            errors.append(f"{url} ({exc})")
            continue
        print(f"Reference source: {url}")
        print(f"Reference prefixes: {len(prefixes)}")
        return prefixes
    details = "; ".join(errors)
    raise ReferenceUnavailableError(f"AWS reference unreachable: {details}")


def compute_drift(inventory: set[str], reference: set[str]) -> tuple[list[str], list[str]]:
    """Return (new_prefixes, removed_prefixes) between the two sets."""
    return sorted(reference - inventory), sorted(inventory - reference)


def build_drift_report(new: list[str], removed: list[str]) -> str:
    """Build the English markdown report for a drift detection."""
    lines = ["# IAM inventory drift", ""]
    lines.append(
        "New service prefixes found in the live AWS reference that are missing from the local inventory:"
    )
    lines.append("")
    for prefix in new:
        lines.append(f"- {prefix}")
    lines.append("")
    if removed:
        lines.append(f"Service prefixes no longer in the reference (informational): {', '.join(removed)}")
        lines.append("")
    lines.append("Next steps:")
    lines.append("1. Add the new prefixes to data/iam_dataset_prefixes.txt.")
    lines.append("2. Classify their actions following the inventory maintenance guide in the docs.")
    return "\n".join(lines).strip()


def build_fresh_report(inventory_count: int, reference_count: int, removed: list[str]) -> str:
    """Build the English markdown report for a passing freshness check."""
    lines = [
        "# IAM inventory freshness check",
        "",
        f"Local inventory prefixes: {inventory_count}",
        f"Live reference prefixes: {reference_count}",
    ]
    if removed:
        lines.append(f"Service prefixes no longer in the reference (informational): {', '.join(removed)}")
    lines.append("")
    lines.append("PASS: no new AWS service prefixes since the snapshot.")
    return "\n".join(lines)


def _write_step_summary(text: str) -> None:
    """Append the report to the GitHub Actions step summary when set."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text + "\n")


def _post_new_drift_issue(api: str, token: str, report: str) -> None:
    """Create the drift issue, degrading gracefully if labels are rejected.

    A missing or rejected label must never cost the drift signal itself, so
    a 400/422 on the labeled request is retried once without labels.
    """
    payload: dict[str, Any] = {
        "title": DRIFT_ISSUE_TITLE,
        "body": report,
        "labels": ["iam-inventory-drift"],
    }
    try:
        _http_post(api, token, payload)
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 422):
            raise
        retry: dict[str, Any] = {"title": DRIFT_ISSUE_TITLE, "body": report}
        _http_post(api, token, retry)


def open_drift_issue(report: str) -> bool:
    """Open or update the drift issue when GitHub credentials exist.

    Returns True when an issue action was performed. Without a token
    (for example in unit tests or local runs) nothing is posted. Issue
    creation is best-effort: a posting failure is reported as a warning
    and never changes the check's exit code, because the red run and the
    report already carry the drift signal.
    """
    token = os.environ.get("GITHUB_TOKEN")
    repository = os.environ.get("GITHUB_REPOSITORY")
    if not token or not repository:
        return False
    api = f"https://api.github.com/repos/{repository}/issues"
    try:
        existing = json.loads(_http_get(f"{api}?state=open&per_page=100", token))
        if isinstance(existing, list):
            for issue in existing:
                if issue.get("title") == DRIFT_ISSUE_TITLE:
                    issue_number = issue.get("number")
                    if isinstance(issue_number, int):
                        _http_post(f"{api}/{issue_number}/comments", token, {"body": report})
                        return True
        _post_new_drift_issue(api, token, report)
        return True
    except (OSError, ValueError) as exc:
        print(f"WARNING: could not open the drift issue: {exc}", file=sys.stderr)
        return False


def main() -> int:
    """Run the freshness check and return the process exit code."""
    prefix_file = DEFAULT_PREFIX_FILE
    if len(sys.argv) > 1:
        prefix_file = Path(sys.argv[1])
    try:
        inventory = load_inventory_prefixes(prefix_file)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read inventory prefixes: {exc}", file=sys.stderr)
        return EXIT_CHECK_FAILED
    try:
        reference = fetch_reference()
    except ReferenceUnavailableError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print(
            "The check failed loudly; the failure is not masked.",
            file=sys.stderr,
        )
        return EXIT_CHECK_FAILED
    new, removed = compute_drift(inventory, reference)
    if new:
        report = build_drift_report(new, removed)
        print(report)
        _write_step_summary(report)
        if open_drift_issue(report):
            print("A drift issue was opened or updated on GitHub.")
        print(f"RESULT: DRIFT ({len(new)} new prefix(es))", file=sys.stderr)
        return EXIT_DRIFT
    report = build_fresh_report(len(inventory), len(reference), removed)
    print(report)
    _write_step_summary(report)
    print("RESULT: PASS")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
