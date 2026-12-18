#!/usr/bin/env python3
"""Wrapper CLI around Conftest and OPA for the policy-guardrails library.

Subcommands:
  check    find Kubernetes manifests, Terraform plan JSON, Dockerfiles and
           GitHub Actions workflows under the given paths, run the matching
           policy package with Conftest, and write text / JSON / SARIF /
           markdown reports. Exit code 1 when any finding fails the run.
  catalog  build docs/catalog.md from the METADATA annotations on each rule
           (via `opa inspect`). With --check, fail if the file is stale.
  waivers  audit a waiver file: list active, expired and invalid waivers.

Only the standard library is used so the composite GitHub Action can run it
on a stock runner without installing anything.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_DIR = REPO_ROOT / "policy"
DEFAULT_CONFIG = REPO_ROOT / "data" / "guardrails.yaml"
DEFAULT_WAIVERS = REPO_ROOT / "data" / "waivers.yaml"
TOOL_NAME = "policy-guardrails"
INFO_URI = "https://github.com/Aleem8088/policy-guardrails"


@dataclass(frozen=True)
class PolicySet:
    name: str  # name used on the command line and in reports
    namespace: str  # Rego package
    parser: str  # Conftest parser


POLICY_SETS = {
    p.name: p
    for p in (
        PolicySet("kubernetes", "kubernetes", "yaml"),
        PolicySet("terraform", "terraform", "json"),
        PolicySet("docker", "docker", "dockerfile"),
        PolicySet("github-actions", "github_actions", "yaml"),
    )
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# Used by GitHub code scanning to bucket alerts (CVSS-like 0-10 scale).
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
SKIP_DIRS = {".git", ".tools", ".venv", "venv", "node_modules", ".terraform", "__pycache__"}

_WORKFLOW_ON = re.compile(r"^[\"']?on[\"']?\s*:", re.MULTILINE)
_WORKFLOW_JOBS = re.compile(r"^jobs\s*:", re.MULTILINE)
_COMPOSITE = re.compile(r"^runs\s*:\s*\n(?:[ \t]+.*\n)*?[ \t]+using\s*:\s*[\"']?composite", re.MULTILINE)
_K8S_API = re.compile(r"^apiVersion\s*:", re.MULTILINE)
_K8S_KIND = re.compile(r"^kind\s*:", re.MULTILINE)


class GuardrailsError(Exception):
    """A problem running the tools (not a policy failure)."""


# --------------------------------------------------------------------------
# File discovery
# --------------------------------------------------------------------------


def classify(path: Path) -> str | None:
    """Return the policy set a file belongs to, or None if it is not checked."""
    name = path.name
    lower = name.lower()
    if lower in {"dockerfile", "containerfile"} or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return "docker"
    suffix = path.suffix.lower()
    if suffix not in {".yml", ".yaml", ".json"}:
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if suffix == ".json":
        return "terraform" if '"resource_changes"' in text else None
    if (_WORKFLOW_ON.search(text) and _WORKFLOW_JOBS.search(text)) or _COMPOSITE.search(text):
        return "github-actions"
    if _K8S_API.search(text) and _K8S_KIND.search(text):
        return "kubernetes"
    return None


def discover(paths: list[str], selected: set[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Group files under `paths` by policy set. Returns (groups, skipped explicit files)."""
    groups: dict[str, list[str]] = {name: [] for name in POLICY_SETS}
    skipped: list[str] = []
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            raise GuardrailsError(f"path does not exist: {raw}")
        if root.is_file():
            kind = classify(root)
            if kind is None:
                skipped.append(raw)
            elif kind in selected:
                groups[kind].append(_display(root))
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for filename in sorted(filenames):
                candidate = Path(dirpath) / filename
                kind = classify(candidate)
                if kind in selected:
                    groups[kind].append(_display(candidate))
    for name in groups:
        groups[name] = sorted(set(groups[name]))
    return groups, skipped


def _display(path: Path) -> str:
    """Forward-slash path, relative to the working directory when possible."""
    try:
        path = path.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        path = path.resolve()
    return path.as_posix()


# --------------------------------------------------------------------------
# Running Conftest
# --------------------------------------------------------------------------


@dataclass
class Finding:
    file: str
    policy: str
    level: str  # "failure" or "warning"
    rule_id: str
    title: str
    severity: str
    resource: str
    detail: str
    remediation: str
    message: str
    waived: bool = False
    waiver_owner: str = ""
    waiver_expires: str = ""


@dataclass
class Report:
    files: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def failures(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "failure"]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == "warning" and not f.waived]

    @property
    def waived(self) -> list[Finding]:
        return [f for f in self.findings if f.waived]

    @property
    def file_count(self) -> int:
        return sum(len(v) for v in self.files.values())


def find_tool(name: str, explicit: str | None) -> str:
    if explicit:
        return explicit
    local = REPO_ROOT / ".tools" / (name + (".exe" if os.name == "nt" else ""))
    if local.exists():
        return str(local)
    found = shutil.which(name)
    if not found:
        raise GuardrailsError(f"{name} not found; install it or pass --{name} PATH")
    return found


def run_conftest(
    conftest: str,
    policy_set: PolicySet,
    files: list[str],
    policy_dir: Path,
    data_files: list[Path],
) -> list[dict]:
    cmd = [
        conftest,
        "test",
        "--policy",
        str(policy_dir),
        "--namespace",
        policy_set.namespace,
        "--parser",
        policy_set.parser,
        "--output",
        "json",
        "--no-fail",
        "--no-color",
    ]
    for data_file in data_files:
        cmd += ["--data", str(data_file)]
    cmd += files
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise GuardrailsError(f"conftest failed for {policy_set.name} (exit {proc.returncode}):\n{proc.stderr.strip()}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GuardrailsError(f"conftest returned invalid JSON for {policy_set.name}: {exc}") from exc


def parse_results(policy: str, results: list[dict]) -> list[Finding]:
    """Turn Conftest JSON output into Findings. De-duplicates identical results
    from multi-document YAML files."""
    findings: dict[tuple, Finding] = {}
    for result in results:
        # Conftest on Windows reports backslash paths; SARIF and reports want "/".
        filename = result["filename"].replace("\\", "/")
        for level, key in (("failure", "failures"), ("warning", "warnings")):
            for item in result.get(key) or []:
                meta = item.get("metadata") or {}
                finding = Finding(
                    file=filename,
                    policy=policy,
                    level=level,
                    rule_id=meta.get("id", "UNKNOWN"),
                    title=meta.get("title", ""),
                    severity=meta.get("severity", "medium"),
                    resource=meta.get("resource", ""),
                    detail=meta.get("detail", item.get("msg", "")),
                    remediation=meta.get("remediation", ""),
                    message=item.get("msg", ""),
                    waived=bool(meta.get("waived", False)),
                    waiver_owner=meta.get("waiver_owner", ""),
                    waiver_expires=meta.get("waiver_expires", ""),
                )
                findings[(finding.file, finding.level, finding.message)] = finding
    return sorted(
        findings.values(),
        key=lambda f: (f.file, SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.resource, f.detail),
    )


def check(
    paths: list[str],
    selected: set[str],
    conftest: str,
    policy_dir: Path,
    data_files: list[Path],
) -> tuple[Report, list[str]]:
    groups, skipped = discover(paths, selected)
    report = Report(files={k: v for k, v in groups.items() if v})
    for name, files in report.files.items():
        results = run_conftest(conftest, POLICY_SETS[name], files, policy_dir, data_files)
        report.findings.extend(parse_results(name, results))
    return report, skipped


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


def render_text(report: Report) -> str:
    lines = []
    for f in report.findings:
        tag = "WAIVED" if f.waived else ("FAIL" if f.level == "failure" else "WARN")
        lines.append(f"{tag:<6} {f.file}  {f.message}")
        if not f.waived and f.remediation:
            lines.append(f"       fix: {f.remediation}")
    lines.append("")
    lines.append(
        f"{report.file_count} file(s) checked: {len(report.failures)} failure(s), "
        f"{len(report.warnings)} warning(s), {len(report.waived)} waived"
    )
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    payload = {
        "files": report.files,
        "summary": {
            "files": report.file_count,
            "failures": len(report.failures),
            "warnings": len(report.warnings),
            "waived": len(report.waived),
        },
        "findings": [asdict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Report, title: str = "Policy guardrails") -> str:
    status = "failed" if report.failures else "passed"
    out = [f"## {title}: {status}", ""]
    out.append(
        f"{report.file_count} file(s) checked, **{len(report.failures)} failure(s)**, "
        f"{len(report.warnings)} warning(s), {len(report.waived)} waived."
    )
    out.append("")
    if report.files:
        out += ["| Policy set | Files | Failures | Warnings | Waived |", "| --- | ---: | ---: | ---: | ---: |"]
        for name, files in report.files.items():
            mine = [f for f in report.findings if f.policy == name]
            out.append(
                f"| {name} | {len(files)} | {sum(f.level == 'failure' for f in mine)} | "
                f"{sum(f.level == 'warning' and not f.waived for f in mine)} | {sum(f.waived for f in mine)} |"
            )
        out.append("")
    sections = (
        ("Failures", report.failures, True),
        ("Warnings", report.warnings, True),
        ("Waived", report.waived, False),
    )
    for heading, items, with_fix in sections:
        if not items:
            continue
        out += [f"### {heading}", ""]
        if with_fix:
            out += ["| Severity | Rule | File | Resource | Finding | Fix |", "| --- | --- | --- | --- | --- | --- |"]
            for f in items:
                out.append(
                    f"| {f.severity} | {f.rule_id} | `{_md(f.file)}` | `{_md(f.resource)}` | {_md(f.detail)} | {_md(f.remediation)} |"
                )
        else:
            out += ["| Rule | File | Resource | Owner | Expires |", "| --- | --- | --- | --- | --- |"]
            for f in items:
                out.append(f"| {f.rule_id} | `{_md(f.file)}` | `{_md(f.resource)}` | {_md(f.waiver_owner)} | {f.waiver_expires} |")
        out.append("")
    return "\n".join(out) + "\n"


def render_sarif(report: Report) -> str:
    rules: dict[str, dict] = {}
    for f in report.findings:
        if f.rule_id in rules:
            continue
        rules[f.rule_id] = {
            "id": f.rule_id,
            "name": f.rule_id.replace("-", ""),
            "shortDescription": {"text": f.title or f.rule_id},
            "fullDescription": {"text": f.title or f.rule_id},
            "help": {"text": f.remediation, "markdown": f"**Fix:** {f.remediation}"},
            "helpUri": f"{INFO_URI}/blob/main/docs/catalog.md#{f.rule_id.lower()}",
            "defaultConfiguration": {"level": "error" if f.level == "failure" else "warning"},
            "properties": {
                "tags": ["security", f.policy],
                "precision": "high",
                "problem.severity": "error" if f.severity in {"critical", "high"} else "warning",
                "security-severity": SECURITY_SEVERITY.get(f.severity, "5.5"),
            },
        }
    rule_ids = sorted(rules)
    results = []
    for f in report.findings:
        result = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_ids.index(f.rule_id),
            "level": "error" if f.level == "failure" else "warning",
            "message": {"text": f"{f.resource}: {f.detail}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {"guardrails/v1": f"{f.rule_id}:{f.file}:{f.resource}:{f.detail}"},
        }
        if f.waived:
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"waived until {f.waiver_expires} by {f.waiver_owner}",
                }
            ]
        results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "informationUri": INFO_URI,
                        "rules": [rules[r] for r in rule_ids],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


RENDERERS = {"text": render_text, "json": render_json, "markdown": render_markdown, "sarif": render_sarif}


# --------------------------------------------------------------------------
# Catalog
# --------------------------------------------------------------------------

POLICY_TITLES = {
    "kubernetes": ("Kubernetes", "kubernetes"),
    "terraform": ("Terraform plan (Azure and AWS)", "terraform"),
    "docker": ("Dockerfile", "docker"),
    "github_actions": ("GitHub Actions", "github-actions"),
}


def load_annotations(opa: str, policy_dir: Path) -> list[dict]:
    proc = subprocess.run(
        [opa, "inspect", "--annotations", "--format", "json", str(policy_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise GuardrailsError(f"opa inspect failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout).get("annotations", [])


def _path_parts(entry: dict) -> list[str]:
    return [p["value"] for p in entry.get("path", [])][1:]


def build_catalog(annotations: list[dict]) -> str:
    packages: dict[str, dict] = {}
    rules: dict[str, list[dict]] = {}
    for entry in annotations:
        ann = entry.get("annotations", {})
        parts = _path_parts(entry)
        if not parts or parts[0] not in POLICY_TITLES:
            continue
        package = parts[0]
        if ann.get("scope") == "package":
            packages[package] = ann
            continue
        custom = ann.get("custom") or {}
        if "id" in custom:
            rules.setdefault(package, []).append(
                {
                    "id": custom["id"],
                    "severity": custom.get("severity", ""),
                    "remediation": custom.get("remediation", ""),
                    "title": ann.get("title", ""),
                    "description": " ".join(ann.get("description", "").split()),
                }
            )
    total = sum(len(v) for v in rules.values())
    out = [
        "# Policy catalog",
        "",
        "<!-- Generated by `make catalog` from the METADATA blocks in policy/. Do not edit by hand; CI fails if it drifts. -->",
        "",
        f"{total} rules across {len(rules)} policy sets. Severities `critical`, `high` and `medium` fail a run by default;",
        "`low` is reported as a warning. Change that with `guardrails.fail_on` in the config file.",
        "",
    ]
    for package, (heading, cli_name) in POLICY_TITLES.items():
        items = sorted(rules.get(package, []), key=lambda r: _rule_sort_key(r["id"]))
        if not items:
            continue
        out += [f"## {heading}", ""]
        description = " ".join(packages.get(package, {}).get("description", "").split())
        if description:
            out += [description, ""]
        out += [f"Conftest namespace `{package}`, CLI policy name `{cli_name}`.", ""]
        out += ["| ID | Severity | Rule |", "| --- | --- | --- |"]
        out += [f"| [{r['id']}](#{r['id'].lower()}) | {r['severity']} | {_md(r['title'])} |" for r in items]
        out.append("")
        for r in items:
            out += [
                f"### {r['id']}",
                "",
                f"**{r['title']}** ({r['severity']})",
                "",
                r["description"],
                "",
                f"Fix: {r['remediation']}",
                "",
            ]
    return "\n".join(out).rstrip("\n") + "\n"


def _rule_sort_key(rule_id: str) -> tuple:
    prefix, _, number = rule_id.rpartition("-")
    return (prefix, int(number) if number.isdigit() else 0)


# --------------------------------------------------------------------------
# Waiver audit
# --------------------------------------------------------------------------


def audit_waivers(opa: str, policy_dir: Path, config: Path, waivers: Path) -> dict:
    cmd = [
        opa,
        "eval",
        "--format",
        "json",
        "--data",
        str(policy_dir / "lib"),
        "--data",
        str(config),
        "--data",
        str(waivers),
        "data.lib.waivers.report",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise GuardrailsError(f"opa eval failed: {proc.stderr.strip()}")
    result = json.loads(proc.stdout)
    return result["result"][0]["expressions"][0]["value"]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _parse_policies(value: str) -> set[str]:
    if value.strip() in {"", "all"}:
        return set(POLICY_SETS)
    names = {v.strip() for v in value.split(",") if v.strip()}
    unknown = names - set(POLICY_SETS)
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown policy set(s): {', '.join(sorted(unknown))} (choose from {', '.join(POLICY_SETS)}, all)")
    return names


def _write(path: str, content: str, append: bool = False) -> None:
    if path == "-":
        sys.stdout.write(content)
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a" if append else "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def cmd_check(args: argparse.Namespace) -> int:
    conftest = find_tool("conftest", args.conftest)
    data_files = [Path(args.config)]
    if args.waivers:
        data_files.append(Path(args.waivers))
    # Conftest merges every data file at the root of `data`, so a missing
    # waiver file is fine but a missing config file is a mistake.
    for data_file in data_files:
        if not data_file.is_file():
            raise GuardrailsError(f"data file not found: {data_file}")
    report, skipped = check(args.paths, args.policies, conftest, Path(args.policy_dir), data_files)
    for path in skipped:
        print(f"note: {path} is not a recognised file type; skipped", file=sys.stderr)
    if report.file_count == 0:
        print("note: no files matched the selected policy sets", file=sys.stderr)
    _write("-", RENDERERS[args.format](report))
    if args.sarif:
        _write(args.sarif, render_sarif(report))
    if args.json:
        _write(args.json, render_json(report))
    if args.markdown:
        _write(args.markdown, render_markdown(report), append=args.append_markdown)
    if report.file_count == 0 and args.require_files:
        return 2
    return 1 if report.failures else 0


def cmd_catalog(args: argparse.Namespace) -> int:
    opa = find_tool("opa", args.opa)
    content = build_catalog(load_annotations(opa, Path(args.policy_dir)))
    target = Path(args.out)
    if args.check:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current.replace("\r\n", "\n") != content:
            print(f"{target} is out of date; run `make catalog` and commit the result", file=sys.stderr)
            return 1
        print(f"{target} is up to date")
        return 0
    _write(str(target), content)
    print(f"wrote {target}")
    return 0


def cmd_waivers(args: argparse.Namespace) -> int:
    opa = find_tool("opa", args.opa)
    report = audit_waivers(opa, Path(args.policy_dir), Path(args.config), Path(args.waivers))
    for label in ("active", "expired"):
        for waiver in sorted(report.get(label, []), key=lambda w: (w.get("expires", ""), w.get("rule", ""))):
            print(
                f"{label.upper():<8} {waiver.get('rule')} {waiver.get('resource', '*')} "
                f"owner={waiver.get('owner')} expires={waiver.get('expires')}"
            )
    for entry in report.get("invalid", []):
        waiver = entry.get("waiver", {})
        print(f"INVALID  {waiver.get('rule', '?')} {waiver.get('resource', '*')}: {'; '.join(sorted(entry['problems']))}")
    counts = {k: len(report.get(k, [])) for k in ("active", "expired", "invalid")}
    print(f"\n{counts['active']} active, {counts['expired']} expired, {counts['invalid']} invalid")
    if counts["invalid"] or (args.strict and counts["expired"]):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="guardrails", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="run the policies against files and directories")
    check_p.add_argument("paths", nargs="+", help="files or directories to scan")
    check_p.add_argument(
        "--policies",
        type=_parse_policies,
        default=set(POLICY_SETS),
        help="comma-separated policy sets: kubernetes,terraform,docker,github-actions (default: all)",
    )
    check_p.add_argument("--format", choices=sorted(RENDERERS), default="text", help="format printed to stdout")
    check_p.add_argument("--sarif", help="also write a SARIF 2.1.0 report to this file")
    check_p.add_argument("--json", help="also write a JSON report to this file")
    check_p.add_argument("--markdown", help="also write a markdown summary to this file")
    check_p.add_argument("--append-markdown", action="store_true", help="append instead of overwrite (for GITHUB_STEP_SUMMARY)")
    check_p.add_argument("--config", default=str(DEFAULT_CONFIG), help="settings file (default: data/guardrails.yaml)")
    check_p.add_argument("--waivers", default=str(DEFAULT_WAIVERS), help="waiver file (default: data/waivers.yaml)")
    check_p.add_argument("--policy-dir", default=str(DEFAULT_POLICY_DIR))
    check_p.add_argument("--conftest", help="path to the conftest binary")
    check_p.add_argument("--require-files", action="store_true", help="exit 2 if no files matched")
    check_p.set_defaults(func=cmd_check)

    cat_p = sub.add_parser("catalog", help="generate docs/catalog.md from rule metadata")
    cat_p.add_argument("--out", default=str(REPO_ROOT / "docs" / "catalog.md"))
    cat_p.add_argument("--check", action="store_true", help="fail if the catalog is out of date")
    cat_p.add_argument("--policy-dir", default=str(DEFAULT_POLICY_DIR))
    cat_p.add_argument("--opa", help="path to the opa binary")
    cat_p.set_defaults(func=cmd_catalog)

    w_p = sub.add_parser("waivers", help="audit a waiver file")
    w_p.add_argument("--waivers", default=str(DEFAULT_WAIVERS))
    w_p.add_argument("--config", default=str(DEFAULT_CONFIG))
    w_p.add_argument("--policy-dir", default=str(DEFAULT_POLICY_DIR))
    w_p.add_argument("--opa", help="path to the opa binary")
    w_p.add_argument("--strict", action="store_true", help="also fail when a waiver has expired")
    w_p.set_defaults(func=cmd_waivers)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except GuardrailsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
