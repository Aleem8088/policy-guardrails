"""Tests for scripts/guardrails.py.

Unit tests cover file classification, result parsing and the report formats.
The integration tests run the real Conftest/OPA binaries against examples/
and are skipped when those binaries are not available.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("guardrails", REPO / "scripts" / "guardrails.py")
guardrails = importlib.util.module_from_spec(_spec)
sys.modules["guardrails"] = guardrails
_spec.loader.exec_module(guardrails)


def _tool(name: str) -> str | None:
    local = REPO / ".tools" / (name + (".exe" if os.name == "nt" else ""))
    if local.exists():
        return str(local)
    return shutil.which(name)


CONFTEST = _tool("conftest")
OPA = _tool("opa")
needs_conftest = pytest.mark.skipif(CONFTEST is None, reason="conftest not installed")
needs_opa = pytest.mark.skipif(OPA is None, reason="opa not installed")


# --------------------------------------------------------------------------
# classify / discover
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("Dockerfile", "FROM alpine:3.21\n", "docker"),
        ("api.Dockerfile", "FROM alpine:3.21\n", "docker"),
        ("Dockerfile.dev", "FROM alpine:3.21\n", "docker"),
        ("Containerfile", "FROM alpine:3.21\n", "docker"),
        ("ci.yml", "name: ci\non:\n  push:\njobs:\n  a:\n    runs-on: x\n", "github-actions"),
        ("quoted.yml", "'on': push\njobs: {}\n", "github-actions"),
        ("action.yml", "name: a\nruns:\n  using: composite\n  steps: []\n", "github-actions"),
        ("node-action.yml", "name: a\nruns:\n  using: node20\n  main: index.js\n", None),
        ("deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n", "kubernetes"),
        ("values.yaml", "replicaCount: 2\nimage:\n  tag: 1.0\n", None),
        ("plan.json", '{"format_version": "1.2", "resource_changes": []}', "terraform"),
        ("package.json", '{"name": "x"}', None),
        ("README.md", "# hi", None),
    ],
)
def test_classify(tmp_path: Path, name: str, content: str, expected: str | None) -> None:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    assert guardrails.classify(path) == expected


def test_classify_ignores_binary_files(tmp_path: Path) -> None:
    path = tmp_path / "blob.yaml"
    path.write_bytes(b"\xff\xfe\x00binary")
    assert guardrails.classify(path) is None


def test_discover_groups_and_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "app.yaml").write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.21\n", encoding="utf-8")
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "plan.json").write_text('{"resource_changes": []}', encoding="utf-8")
    groups, skipped = guardrails.discover(["."], {"kubernetes", "docker", "terraform"})
    assert groups["kubernetes"] == ["k8s/app.yaml"]
    assert groups["docker"] == ["Dockerfile"]
    assert groups["terraform"] == []  # .terraform is skipped
    assert skipped == []

    groups, _ = guardrails.discover(["."], {"docker"})
    assert groups["kubernetes"] == []


def test_discover_reports_unrecognised_explicit_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    _, skipped = guardrails.discover(["notes.txt"], set(guardrails.POLICY_SETS))
    assert skipped == ["notes.txt"]


def test_discover_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(guardrails.GuardrailsError):
        guardrails.discover([str(tmp_path / "nope")], {"docker"})


def test_parse_policies() -> None:
    assert guardrails._parse_policies("all") == set(guardrails.POLICY_SETS)
    assert guardrails._parse_policies("docker, kubernetes") == {"docker", "kubernetes"}
    with pytest.raises(Exception, match="unknown policy set"):
        guardrails._parse_policies("helm")


# --------------------------------------------------------------------------
# parse_results and renderers
# --------------------------------------------------------------------------


def _meta(rule_id: str, severity: str, **extra: object) -> dict:
    meta = {
        "id": rule_id,
        "title": f"Title {rule_id}",
        "severity": severity,
        "remediation": "Fix | it",
        "resource": "Deployment/shop/web",
        "detail": f"detail {rule_id}",
        "query": "data.kubernetes.deny",
    }
    meta.update(extra)
    return meta


CONFTEST_OUTPUT = [
    {
        "filename": "k8s\\bad.yaml",
        "namespace": "kubernetes",
        "successes": 3,
        "failures": [
            {"msg": "[K8S-004] r: detail K8S-004", "metadata": _meta("K8S-004", "medium")},
            {"msg": "[K8S-001] r: detail K8S-001", "metadata": _meta("K8S-001", "critical")},
            {"msg": "[K8S-001] r: detail K8S-001", "metadata": _meta("K8S-001", "critical")},
        ],
        "warnings": [
            {"msg": "[K8S-010] r: detail K8S-010", "metadata": _meta("K8S-010", "low")},
            {
                "msg": "[K8S-006] r: waived until 2027-02-28",
                "metadata": _meta("K8S-006", "medium", waived=True, waiver_owner="team-orders", waiver_expires="2027-02-28"),
            },
        ],
    },
    {"filename": "k8s/good.yaml", "namespace": "kubernetes", "successes": 9},
]


def _report() -> guardrails.Report:
    findings = guardrails.parse_results("kubernetes", CONFTEST_OUTPUT)
    return guardrails.Report(files={"kubernetes": ["k8s/bad.yaml", "k8s/good.yaml"]}, findings=findings)


def test_parse_results_dedupes_and_sorts_by_severity() -> None:
    report = _report()
    assert [f.rule_id for f in report.failures] == ["K8S-001", "K8S-004"]
    assert [f.rule_id for f in report.warnings] == ["K8S-010"]
    assert [f.rule_id for f in report.waived] == ["K8S-006"]
    assert all(f.file == "k8s/bad.yaml" for f in report.findings)


def test_render_text_summary() -> None:
    text = guardrails.render_text(_report())
    assert "FAIL   k8s/bad.yaml  [K8S-001]" in text
    assert "WAIVED k8s/bad.yaml" in text
    assert text.strip().endswith("2 file(s) checked: 2 failure(s), 1 warning(s), 1 waived")


def test_render_json_round_trips() -> None:
    payload = json.loads(guardrails.render_json(_report()))
    assert payload["summary"] == {"files": 2, "failures": 2, "warnings": 1, "waived": 1}
    assert payload["findings"][0]["rule_id"] == "K8S-001"


def test_render_markdown_escapes_pipes_and_lists_waivers() -> None:
    md = guardrails.render_markdown(_report())
    assert md.startswith("## Policy guardrails: failed")
    assert "| kubernetes | 2 | 2 | 1 | 1 |" in md
    assert "Fix \\| it" in md
    assert "| K8S-006 | `k8s/bad.yaml` | `Deployment/shop/web` | team-orders | 2027-02-28 |" in md


def test_render_markdown_passing_run() -> None:
    md = guardrails.render_markdown(guardrails.Report(files={"docker": ["Dockerfile"]}))
    assert md.startswith("## Policy guardrails: passed")
    assert "### Failures" not in md


def test_render_sarif_structure() -> None:
    sarif = json.loads(guardrails.render_sarif(_report()))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(rule_ids) == ["K8S-001", "K8S-004", "K8S-006", "K8S-010"]
    for result in run["results"]:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "k8s/bad.yaml"
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels == {"K8S-001": "error", "K8S-004": "error", "K8S-010": "warning", "K8S-006": "warning"}
    waived = next(r for r in run["results"] if r["ruleId"] == "K8S-006")
    assert waived["suppressions"][0]["justification"] == "waived until 2027-02-28 by team-orders"
    critical = run["tool"]["driver"]["rules"][0]
    assert critical["properties"]["security-severity"] == "9.5"


# --------------------------------------------------------------------------
# catalog
# --------------------------------------------------------------------------


def _ann(path: list[str], **annotations: object) -> dict:
    return {
        "annotations": annotations,
        "path": [{"type": "var", "value": "data"}] + [{"type": "string", "value": p} for p in path],
    }


def test_build_catalog_orders_rules_numerically() -> None:
    annotations = [
        _ann(["docker"], scope="package", title="Dockerfile guardrails", description="Checks\nDockerfiles."),
        _ann(["docker", "findings"], title="Ten", custom={"id": "DOCKER-010", "severity": "low", "remediation": "r10"}),
        _ann(["docker", "findings"], title="Two", custom={"id": "DOCKER-002", "severity": "high", "remediation": "r2"}),
        _ann(["docker", "deny"], description="Findings that fail the run.", entrypoint=True),
        _ann(["lib", "waivers"], scope="package", title="Waivers"),
    ]
    catalog = guardrails.build_catalog(annotations)
    assert "2 rules across 1 policy sets." in catalog
    assert "Checks Dockerfiles." in catalog
    assert catalog.index("### DOCKER-002") < catalog.index("### DOCKER-010")
    assert "| [DOCKER-002](#docker-002) | high | Two |" in catalog
    assert "Waivers" not in catalog


@needs_opa
def test_committed_catalog_is_current() -> None:
    annotations = guardrails.load_annotations(OPA, REPO / "policy")
    expected = guardrails.build_catalog(annotations)
    current = (REPO / "docs" / "catalog.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert current == expected, "run `make catalog`"


@needs_opa
def test_every_rule_has_complete_metadata() -> None:
    annotations = guardrails.load_annotations(OPA, REPO / "policy")
    rules = [a["annotations"] for a in annotations if "id" in (a["annotations"].get("custom") or {})]
    ids = [r["custom"]["id"] for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule IDs"
    for rule in rules:
        assert rule.get("title")
        assert rule.get("description")
        assert rule["custom"].get("severity") in guardrails.SEVERITY_ORDER
        assert rule["custom"].get("remediation")


# --------------------------------------------------------------------------
# integration: real conftest against examples/
# --------------------------------------------------------------------------

EXPECTED_BAD = {
    "kubernetes": {"K8S-001", "K8S-002", "K8S-003", "K8S-004", "K8S-005", "K8S-006", "K8S-007", "K8S-008", "K8S-009", "K8S-010"},
    "terraform": {
        "TF-001",
        "TF-AWS-001",
        "TF-AWS-002",
        "TF-AWS-003",
        "TF-AWS-004",
        "TF-AZ-001",
        "TF-AZ-002",
        "TF-AZ-003",
        "TF-AZ-004",
        "TF-AZ-005",
    },
    "docker": {"DOCKER-001", "DOCKER-002", "DOCKER-003", "DOCKER-004", "DOCKER-005"},
    "github-actions": {"GHA-001", "GHA-002", "GHA-003", "GHA-004"},
}
EXAMPLE_DIRS = {"kubernetes": "kubernetes", "terraform": "terraform", "docker": "docker", "github-actions": "github-actions"}


@needs_conftest
@pytest.mark.parametrize("policy", sorted(EXPECTED_BAD))
def test_bad_examples_trigger_every_rule(policy: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO)
    report, _ = guardrails.check(
        [f"examples/{EXAMPLE_DIRS[policy]}/bad"],
        {policy},
        CONFTEST,
        REPO / "policy",
        [guardrails.DEFAULT_CONFIG, guardrails.DEFAULT_WAIVERS],
    )
    assert report.failures
    assert {f.rule_id for f in report.findings} == EXPECTED_BAD[policy]


@needs_conftest
def test_good_examples_are_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO)
    paths = [f"examples/{d}/good" for d in EXAMPLE_DIRS.values()]
    report, _ = guardrails.check(
        paths, set(guardrails.POLICY_SETS), CONFTEST, REPO / "policy", [guardrails.DEFAULT_CONFIG, guardrails.DEFAULT_WAIVERS]
    )
    assert set(report.files) == set(guardrails.POLICY_SETS)
    assert report.findings == []


@needs_conftest
def test_cli_waiver_file_moves_finding_to_waived(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timedelta, timezone

    # Waivers are evaluated against UTC; stay two days clear of the boundary.
    today = datetime.now(timezone.utc).date()

    monkeypatch.chdir(REPO)
    future = (today + timedelta(days=30)).isoformat()
    past = (today - timedelta(days=2)).isoformat()
    waivers = tmp_path / "waivers.yaml"
    waivers.write_text(
        "waivers:\n"
        f"  - {{rule: DOCKER-002, owner: team-a, reason: vendor tarball, expires: '{future}'}}\n"
        f"  - {{rule: DOCKER-003, owner: team-a, reason: expired one, expires: '{past}'}}\n",
        encoding="utf-8",
    )
    out = tmp_path / "report.json"
    code = guardrails.main(["check", "examples/docker/bad", "--waivers", str(waivers), "--json", str(out), "--format", "json"])
    assert code == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    by_rule = {(f["rule_id"], f["waived"]) for f in findings}
    assert ("DOCKER-002", True) in by_rule
    assert ("DOCKER-002", False) not in by_rule
    assert ("DOCKER-003", False) in by_rule  # expired waiver does not apply


@needs_conftest
def test_cli_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.chdir(REPO)
    assert guardrails.main(["check", "examples/kubernetes/good"]) == 0
    assert guardrails.main(["check", "examples/kubernetes/bad", "--sarif", str(tmp_path / "r.sarif")]) == 1
    assert json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert guardrails.main(["check", "examples/kubernetes/good", "--policies", "docker", "--require-files"]) == 2
    assert guardrails.main(["check", "does-not-exist"]) == 2
    capsys.readouterr()


@needs_opa
def test_waiver_audit(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    waivers = tmp_path / "waivers.yaml"
    waivers.write_text(
        "waivers:\n"
        "  - {rule: K8S-006, owner: team-a, reason: r, expires: '2001-01-01'}\n"
        "  - {rule: K8S-005, reason: missing owner, expires: '2001-01-01'}\n",
        encoding="utf-8",
    )
    code = guardrails.main(["waivers", "--waivers", str(waivers), "--opa", OPA])
    out = capsys.readouterr().out
    assert code == 1
    assert "EXPIRED  K8S-006" in out
    assert 'INVALID  K8S-005 *: missing or empty field "owner"' in out
    assert "0 active, 1 expired, 1 invalid" in out


@needs_opa
def test_repo_waiver_file_is_valid(capsys: pytest.CaptureFixture) -> None:
    assert guardrails.main(["waivers", "--strict", "--opa", OPA]) == 0
    capsys.readouterr()
