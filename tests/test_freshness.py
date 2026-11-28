"""Tests for the scheduled IAM inventory freshness check."""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "check_iam_freshness.py"
_SPEC = importlib.util.spec_from_file_location("check_iam_freshness", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
check: Any = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)


def _write_prefix_file(tmp_path: Path, prefixes: list[str]) -> Path:
    path = tmp_path / "prefixes.txt"
    path.write_text("\n".join(prefixes) + "\n", encoding="utf-8")
    return path


def _reference_payload(prefixes: list[str]) -> str:
    services = [{"service": prefix} for prefix in prefixes]
    return json.dumps(services)


def test_fresh_inventory_passes(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2", "s3", "lambda"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def fake_get(url: str, token: str | None = None) -> str:
        return _reference_payload(["ec2", "s3", "lambda"])

    monkeypatch.setattr(check, "_http_get", fake_get)
    exit_code = check.main()
    assert exit_code == check.EXIT_OK
    output = capsys.readouterr().out
    assert "PASS" in output


def test_new_reference_prefix_is_drift(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2", "s3"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def fake_get(url: str, token: str | None = None) -> str:
        return _reference_payload(["ec2", "s3", "brand-new-service"])

    monkeypatch.setattr(check, "_http_get", fake_get)
    exit_code = check.main()
    assert exit_code == check.EXIT_DRIFT
    captured = capsys.readouterr()
    assert "brand-new-service" in captured.out
    assert "DRIFT" in captured.err


def test_drift_opens_github_issue_with_token(tmp_path: Path, monkeypatch: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "nateS670/permtrim")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    posts: list[tuple[str, dict[str, Any]]] = []

    def fake_get(url: str, token: str | None = None) -> str:
        if "api.github.com" in url:
            return "[]"
        return _reference_payload(["ec2", "new-service"])

    def fake_post(url: str, token: str, payload: dict[str, Any]) -> None:
        posts.append((url, payload))

    monkeypatch.setattr(check, "_http_get", fake_get)
    monkeypatch.setattr(check, "_http_post", fake_post)
    exit_code = check.main()
    assert exit_code == check.EXIT_DRIFT
    assert len(posts) == 1
    url, payload = posts[0]
    assert url == "https://api.github.com/repos/nateS670/permtrim/issues"
    assert payload["title"] == "IAM inventory drift detected"
    assert "new-service" in payload["body"]


def test_drift_exit_code_survives_issue_post_failure(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "nateS670/permtrim")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def fake_get(url: str, token: str | None = None) -> str:
        if "api.github.com" in url:
            return "[]"
        return _reference_payload(["ec2", "new-service"])

    def fake_post(url: str, token: str, payload: dict[str, Any]) -> None:
        raise urllib.error.HTTPError(url, 500, "server error", None, None)

    monkeypatch.setattr(check, "_http_get", fake_get)
    monkeypatch.setattr(check, "_http_post", fake_post)
    exit_code = check.main()
    assert exit_code == check.EXIT_DRIFT
    err = capsys.readouterr().err
    assert "WARNING" in err
    assert "RESULT: DRIFT" in err


def test_issue_post_retries_without_labels_on_rejection(tmp_path: Path, monkeypatch: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "nateS670/permtrim")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    posts: list[tuple[str, dict[str, Any]]] = []

    def fake_get(url: str, token: str | None = None) -> str:
        if "api.github.com" in url:
            return "[]"
        return _reference_payload(["ec2", "new-service"])

    def fake_post(url: str, token: str, payload: dict[str, Any]) -> None:
        posts.append((url, payload))
        if "labels" in payload:
            raise urllib.error.HTTPError(url, 422, "Validation Failed", None, None)

    monkeypatch.setattr(check, "_http_get", fake_get)
    monkeypatch.setattr(check, "_http_post", fake_post)
    exit_code = check.main()
    assert exit_code == check.EXIT_DRIFT
    assert len(posts) == 2
    assert posts[0][1]["labels"] == ["iam-inventory-drift"]
    assert "labels" not in posts[1][1]


def test_unreachable_reference_fails_loudly(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])

    def fake_get(url: str, token: str | None = None) -> str:
        raise urllib.error.URLError("network is down")

    monkeypatch.setattr(check, "_http_get", fake_get)
    exit_code = check.main()
    assert exit_code == check.EXIT_CHECK_FAILED
    captured = capsys.readouterr()
    assert "unreachable" in captured.err
    assert "network is down" in captured.err


def test_malformed_reference_fails_closed(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])

    def fake_get(url: str, token: str | None = None) -> str:
        return "{not valid json"

    monkeypatch.setattr(check, "_http_get", fake_get)
    exit_code = check.main()
    assert exit_code == check.EXIT_CHECK_FAILED
    assert "unreachable" in capsys.readouterr().err


def test_empty_reference_fails_closed(tmp_path: Path, monkeypatch: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])

    def fake_get(url: str, token: str | None = None) -> str:
        return "[]"

    monkeypatch.setattr(check, "_http_get", fake_get)
    assert check.main() == check.EXIT_CHECK_FAILED


def test_removed_prefix_is_informational_only(tmp_path: Path, monkeypatch: Any, capsys: Any) -> None:
    prefix_file = _write_prefix_file(tmp_path, ["ec2", "ghost-service"])
    monkeypatch.setattr(check, "DEFAULT_PREFIX_FILE", prefix_file)
    monkeypatch.setattr(sys, "argv", ["check_iam_freshness.py"])
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def fake_get(url: str, token: str | None = None) -> str:
        return _reference_payload(["ec2"])

    monkeypatch.setattr(check, "_http_get", fake_get)
    exit_code = check.main()
    assert exit_code == check.EXIT_OK
    output = capsys.readouterr().out
    assert "ghost-service" in output


def test_load_inventory_prefixes_parses_comments(tmp_path: Path) -> None:
    path = tmp_path / "prefixes.txt"
    path.write_text(
        "# AWS service prefixes\n\nec2, s3\nLambda\n",
        encoding="utf-8",
    )
    prefixes = check.load_inventory_prefixes(path)
    assert prefixes == {"ec2", "s3", "lambda"}


def test_reports_are_plain_english() -> None:
    drift = check.build_drift_report(["new-service"], ["old-service"])
    fresh = check.build_fresh_report(120, 120, [])
    for report in (drift, fresh):
        assert report.isascii()
    assert "missing from the local inventory" in drift
    assert "PASS" in fresh
