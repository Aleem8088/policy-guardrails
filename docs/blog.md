# policy-guardrails: the review comments I kept writing, turned into checks

The same dozen platform review comments, as Rego rules that run on every pull request, with exceptions that expire on their own.

![How policy-guardrails works](img/how-it-works.svg)

*The diagram is animated: one packet per step, on a 16 second loop. A GIF version for sharing is in [img/how-it-works.gif](img/how-it-works.gif).*

## In one minute

- One composite GitHub Action (or one Python CLI locally) checks four kinds of platform config: Kubernetes manifests, Terraform plan JSON, Dockerfiles and GitHub Actions workflows.
- There are 29 rules, written in OPA/Rego v1 and run with Conftest. Every rule has an ID, a severity and a remediation line in its METADATA block, and the output shows all three.
- Exceptions are waivers. A waiver needs an owner, a reason and an expiry date. When the date passes, the waiver stops applying and the finding fails the run again.
- Severity decides the outcome. Findings at a `fail_on` severity that are not waived are `deny` and block the PR. The rest are `warn`.
- The output is a SARIF 2.1.0 file for code scanning, a markdown table in the job summary, and `passed` or `failed` with exit code 0 or 1.
- I built it from scratch. Every input under `examples/` is sample data I wrote, not anything from a real environment.

## The problem

Most of the review comments I have left on platform PRs were the same dozen things: a container running as root, an image on `latest`, a security group with SSH open to the world, an action pinned to a tag instead of a commit.

Here is a concrete case. Someone opens a PR that adds a Dockerfile for a small Node service. It starts `FROM node:latest`, puts `NPM_TOKEN` in an `ENV` line, pulls an installer with `ADD https://...` and never sets `USER`. Each of those is a one-line fix. But a human reviewer has to spot all four, explain why each matters, and then do the same thing again next week on a different repo. Sometimes the reviewer is tired and misses one.

That example is not made up for this post. It is `examples/docker/bad/Dockerfile` in the repo, and it is what the self-test feeds the action to prove that every Docker rule fires.

The second half of the problem is exceptions. Real estates have a legacy app with no health endpoint, or a vendor installer you can't checksum yet. If the only escape hatch is "turn the rule off", the rule stays off forever. I wanted exceptions that have an owner and an end date, and that stop working by themselves.

In [pipeline-security-lab](https://github.com/Aleem8088/pipeline-security-lab) I attacked my own pipeline and then hardened it by hand. This repo turns the lessons from that, plus the Kubernetes, Terraform and Docker equivalents, into checks that run on every PR and say exactly what to fix.

## How it works, step by step

The numbers match the badges in the diagram.

### 1. Open PR

A pull request changes some files. The calling repo has a workflow that runs `uses: Aleem8088/policy-guardrails@<commit-sha>`. The composite action's first step runs `scripts/install-conftest.sh`, which downloads Conftest (default `0.71.1`) from GitHub releases and checks it against pinned SHA-256 hashes before it runs anything. The second step calls the CLI with the action's inputs: `paths`, `policies`, `config`, `waivers`, `sarif-file`, `step-summary` and `fail-on-findings`.

### 2. Classify files

`scripts/guardrails.py check` walks the given paths and decides which policy set each file belongs to. Dockerfiles are recognised by filename. YAML and JSON are recognised by content: a JSON file with `"resource_changes"` is a Terraform plan, YAML with top-level `on:` and `jobs:` (or a composite `runs:` block) is a workflow, and YAML with `apiVersion` and `kind` is a Kubernetes manifest. Anything else is skipped. The result is four groups: `kubernetes`, `terraform`, `docker` and `github-actions`.

### 3. Run Conftest per set

The CLI runs Conftest once per non-empty group, with that set's Rego namespace and parser (`yaml`, `json` or `dockerfile`), `--output json` and `--no-fail`. Two data files go in with `--data`: the settings file (`data/guardrails.yaml` by default) and the waiver file. `--no-fail` matters: Conftest's own exit code is not used to decide pass or fail. A non-zero exit from Conftest means "the check could not run", and the CLI turns that into exit code 2.

### 4. Evaluate the Rego

Each package (`kubernetes`, `terraform`, `docker`, `github_actions`) builds a set called `findings`. The rule counts are 10, 10, 5 and 4. A finding is built from the METADATA block of the rule that produced it, via `rego.metadata.rule()`, so the rule ID, title, severity and remediation shown at runtime are the same strings that end up in [docs/catalog.md](catalog.md).

### 5. Check waivers

`lib.waivers` reads the `waivers` list from data. It validates each entry (all four required fields, a real `YYYY-MM-DD` date, and an expiry no more than `max_days` out, 180 by default) and splits the valid ones into `active` and `expired` by comparing the expiry with `time.now_ns()`. A finding is waived when an active waiver has the same rule ID and its `resource` glob matches the finding's resource. In the diagram, the DOCKER-002 waiver expires in 30 days and gets the ACTIVE stamp. The DOCKER-003 waiver expired two days ago, so it does nothing and DOCKER-003 still fails. That is exactly the scenario the `waivers` job in `self-test.yml` runs.

### 6. Route deny vs warn

`lib.result` splits findings three ways. `deny` is severity in `fail_on` (default critical, high, medium) and not waived. `warn` is everything below the threshold that is not waived, plus one warning per waived finding, so waived issues stay visible with the owner and expiry. The counters in the diagram come from a real run: I ran the CLI over all of `examples/` with the two waivers above and got `11 file(s) checked, 37 failure(s), 5 warning(s), 1 waived`.

### 7. Write reports

Conftest's JSON comes back to the CLI, which merges the four runs into one report and writes it out in several formats. SARIF 2.1.0 goes to code scanning, and waived findings carry a `suppressions` entry naming the owner and expiry. Markdown is appended to `GITHUB_STEP_SUMMARY`, with one row per policy set and tables for failures, warnings and waived findings. The JSON report is what the action reads to set its outputs.

### 8. Pass or block

If there is at least one `deny` finding, the CLI exits 1, the action sets `result=failed`, and the step fails (unless `fail-on-findings: false`, which reports without failing). With no deny findings, it exits 0 and `result=passed`; warnings are still printed. The action also exposes `failures`, `warnings`, `waived` and `sarif-file` as outputs so a later step can act on them.

## Under the hood

### Classification by content, not by folder

I didn't want callers to restructure their repo, so the CLI works out what a file is from the file itself:

```python
# scripts/guardrails.py
def classify(path: Path) -> str | None:
    """Return the policy set a file belongs to, or None if it is not checked."""
    name = path.name
    lower = name.lower()
    if lower in {"dockerfile", "containerfile"} or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        return "docker"
    suffix = path.suffix.lower()
    if suffix not in {".yml", ".yaml", ".json"}:
        return None
    ...
    if suffix == ".json":
        return "terraform" if '"resource_changes"' in text else None
    if (_WORKFLOW_ON.search(text) and _WORKFLOW_JOBS.search(text)) or _COMPOSITE.search(text):
        return "github-actions"
    if _K8S_API.search(text) and _K8S_KIND.search(text):
        return "kubernetes"
    return None
```

The workflow check runs before the Kubernetes one, so a workflow that happens to mention `kind:` somewhere is still treated as a workflow. The trade-off is that this is a heuristic. A YAML file that is neither, but has top-level `apiVersion` and `kind`, will be checked as Kubernetes. The `--policies` flag (the `policies` input on the action) narrows it when that happens.

The CLI uses only the standard library, so the action needs nothing on the runner except `python3`. That is also why there is no YAML parser in Python: Conftest does all the parsing.

### One source of truth for rule metadata

Every rule carries its own documentation. This is the Dockerfile `ADD` rule:

```rego
# policy/docker/docker.rego
# METADATA
# title: ADD must not fetch remote URLs without a checksum
# description: ADD <url> downloads whatever the server returns at build time, with no integrity check.
# custom:
#   id: DOCKER-002
#   severity: medium
#   remediation: Use ADD --checksum=sha256:<hash> <url>, or download with curl and verify the hash in the same RUN step. Use COPY for local files.
findings contains result.finding(rego.metadata.rule(), stage_label(instruction.Stage), msg) if {
	some instruction in input
	instruction.Cmd == "add"
	not _has_checksum_flag(instruction)
	...
}
```

`result.finding` copies `custom.id`, `title`, `custom.severity` and `custom.remediation` into the finding. The same annotations are read by `opa inspect` when `scripts/guardrails.py catalog` generates `docs/catalog.md`, and CI runs `make catalog-check`, which fails if the committed catalog is stale. So the docs can't drift from the code. If I change a severity, either the catalog changes in the same PR or the build goes red.

The alternative was a YAML side file mapping rule names to metadata. That would have been two places to edit for every change, and the drift check would have needed to compare three things instead of two.

### Waivers that expire by themselves

The waiver logic is small, and most of it is about refusing bad input:

```rego
# policy/lib/waivers/waivers.rego
_day_ns := ((24 * 60) * 60) * 1000000000
...
_expiry_ns(expires) := time.parse_ns("2006-01-02", expires) + _day_ns if {
	regex.match(`^\d{4}-\d{2}-\d{2}$`, expires)
}
...
active contains waiver if {
	some i, waiver in _all
	not i in _invalid_indexes
	time.now_ns() < _expiry_ns(waiver.expires)
}
```

Adding one day to the parsed date means `expires: "2027-03-31"` applies up to and including 31 March (UTC), which is how people read a date. There is a unit test for exactly that boundary (`test_waiver_applies_through_its_expiry_day`) next to one for the day after (`test_expired_waiver_stops_applying`).

Invalid waivers never apply. The checks are: a missing or blank owner or reason, an impossible date like `2027-02-30`, or an expiry more than 180 days out. I picked "ignore it" over "error out" so a typo in the waiver file fails closed: the finding comes back instead of the whole check crashing. To catch the typo early there is `guardrails.py waivers --strict`, which lists active, expired and invalid waivers and exits non-zero on invalid or expired ones. CI runs it against the repo's own waiver file.

Then routing, which is where severity and waivers meet:

```rego
# policy/lib/result/result.rego
failing(violations) := {f |
	some f in violations
	f.severity in config.fail_on
	not data.lib.waivers.waived(f)
}
```

`fail_on` comes from config with a default of `["critical", "high", "medium"]`. A team adopting this on an existing estate can start with `[critical]` and tighten it later, instead of waiving everything on day one.

### Terraform rules read the plan, not HCL

The Terraform package reads `terraform show -json` output, specifically `resource_changes`. The plan has resolved variables, module outputs and provider defaults, which scanning HCL misses. The cost is that you need a plan, and therefore credentials, before the check can run. Values that are unknown until apply are skipped rather than guessed. The exceptions are the cases where the provider default is the unsafe one: EKS `public_access_cidrs` and Azure `allow_nested_items_to_be_public`.

## How I tested it

Everything below is from runs I did for this post (OPA 1.23.3 locally, on 2026-12-19) or from the CI logs.

| What | Count | Where it runs |
| --- | --- | --- |
| `opa test policy` unit tests | 164 passing: kubernetes 35, terraform 57, github_actions 33, docker 24, lib.waivers 15 | `ci.yml` (`rego` job) and locally |
| Rego line coverage | 100% when I ran `opa test policy --coverage`; CI fails below 95% | `ci.yml` (`make coverage`) |
| pytest for the CLI | 36 passing, including integration tests that run real Conftest on `examples/` | `ci.yml` (`python` job) and locally |
| Lint | `opa fmt`, `opa check --strict`, Regal, ruff lint and format | `ci.yml` |
| Examples behave as labelled | good examples: 5 files, 0 failures; each `bad/` set must exit 1 | `ci.yml` (`make check-examples`) |
| Catalog drift and waiver file audit | `make catalog-check`, `make waivers` | `ci.yml` |
| Workflow audit | zizmor 1.33.1 | `ci.yml` |
| The action end to end, called as `uses: ./` | 4 jobs (one is a 4-way matrix) | `self-test.yml` |

Every rule has at least one passing and one failing case. The waiver tests pin "now" with `with time.now_ns as _now`, so they don't depend on the date the tests run.

The self-test workflow treats the action the way another repo would:

- **good-examples-pass**: every `examples/*/good` directory, with `result=passed`, zero failures, zero warnings and an empty SARIF.
- **bad-examples-fail**: one matrix job per policy set. The step must fail, and the SARIF must contain every rule ID in that set. A rule that silently stops firing breaks the build.
- **waivers**: writes a waiver file at run time with one waiver 30 days out and one 2 days in the past, then asserts that DOCKER-002 is suppressed and DOCKER-003 still fails:

```yaml
# .github/workflows/self-test.yml
          python3 - <<'PY'
          import json
          results = json.load(open("waived.sarif"))["runs"][0]["results"]
          suppressed = {r["ruleId"] for r in results if r.get("suppressions")}
          failing = {r["ruleId"] for r in results if r["level"] == "error" and not r.get("suppressions")}
          assert suppressed == {"DOCKER-002"}, suppressed
          assert "DOCKER-002" not in failing, failing
          assert "DOCKER-003" in failing, failing
```

  The dates are computed with `date -u -d '+30 days'`, so the test can't go stale the way a hard-coded date would.
- **dogfood**: the action runs its own GitHub Actions rules over this repo's workflows and `action.yml`.

## What broke along the way

**zizmor failed the first CI run.** The commit that added the action and workflows (`a669d90`) went red on the `zizmor` job. It reported two `dependabot-cooldown` warnings (Dependabot updates had no cooldown) and four `self-repository` findings, one for each `uses: ./` in `self-test.yml`. zizmor suggests the newer `$/...` self-repository syntax there.

The fix (`381ceea`) did three things. It added `cooldown: default-days: 7` to both Dependabot ecosystems. It kept `uses: ./` with a `# zizmor: ignore[self-repository]` comment, because the self-test should run exactly the checked-out tree under test (the workflow header says so). And because my own rule GHA-001 would otherwise flag the `$/` form as an unpinned action, it taught GHA-001 that `$/path` is pinned by definition, since it is the same repo at the same commit:

```rego
# policy/github_actions/github_actions.rego
# "$/path" is the self-repository form: same repo, same commit as the workflow.
_pinned(uses) if startswith(uses, "$/")
```

That one was useful: a linter finding on my own repo turned into a missing case in my own policy.

**Windows paths in reports.** The same commit changed how the CLI normalises the file names Conftest returns, from `Path(...).as_posix()` to an explicit `.replace("\\", "/")`, with the comment "Conftest on Windows reports backslash paths; SARIF and reports want "/"". SARIF consumers expect forward slashes in `artifactLocation.uri`.

## Limitations and what I'd do next

These match the README.

- The Terraform fixtures in `examples/terraform/` are hand-written in the shape `terraform show -json` produces, trimmed to the attributes the rules read. I did not generate them from a real plan, because that needs cloud credentials and providers.
- Cross-resource checks are out of scope. TF-AWS-001 flags a relaxed `aws_s3_bucket_public_access_block`, but it does not notice a bucket with no public access block at all. Linking the two in a plan needs the bucket name, which is often unknown until apply.
- Dockerfile checks run on parsed instructions. Base images given through an `ARG` (`FROM ${BASE}`) are skipped by DOCKER-003, and DOCKER-004 matches secret-looking variable names, not values.
- Findings don't carry line numbers, because Conftest doesn't expose them. SARIF results point at line 1 of the file.
- Kubernetes support covers Pods and workload controllers. Helm and Kustomize need rendering first. CRDs such as Argo Rollouts are not recognised.
- YAML detection is a content heuristic, and paths given to the action can't contain spaces.
- It is not on the GitHub Marketplace and has no tagged release.

Next, I'd add Argo Rollouts and other workload CRDs to the Kubernetes package. I'd also have the SARIF output point at real line numbers by searching for the resource in the file, and add one cross-resource Terraform check (S3 bucket without a public access block) for the cases where the bucket name is known at plan time.

## Try it yourself

As a GitHub Action, pinned to a commit like GHA-001 asks:

```yaml
      - id: guardrails
        uses: Aleem8088/policy-guardrails@<commit-sha>
        with:
          paths: |
            k8s
            Dockerfile
            .github/workflows
          policies: kubernetes,docker,github-actions
          waivers: .github/guardrails-waivers.yaml
```

Add `github/codeql-action/upload-sarif` with `sarif_file: policy-guardrails.sarif` after it if you want code scanning alerts. The full workflow is in the README.

Locally, you need Python 3.10+ and Conftest (OPA and Regal too for tests and the catalog):

```bash
make tools                       # checksum-verified conftest into .tools/ (Linux/macOS)
python3 scripts/guardrails.py check examples/kubernetes/bad --conftest .tools/conftest
python3 scripts/guardrails.py check . --format markdown --sarif out/report.sarif
```

Exit code `0` means no failing findings, `1` means failing findings, `2` means the check could not run. On Windows I passed an absolute path to `--conftest` (for example `"$PWD\.tools\conftest.exe"`); the relative form failed to start the process.

## Glossary

- **Policy as code**: rules about what config is allowed, written as code, versioned and tested like any other code, instead of living in a wiki or a reviewer's head.
- **OPA / Rego**: Open Policy Agent is a general policy engine; Rego is its query language. A rule is a set of conditions that, when all true, add an item to a set such as `findings`.
- **Conftest**: a CLI built on OPA that parses config files (YAML, JSON, Dockerfile and others) and runs Rego against them. This repo uses it as the engine.
- **METADATA block**: a structured comment above a Rego rule (title, description, custom fields). `rego.metadata.rule()` reads it at runtime.
- **Waiver**: a time-boxed exception for one rule, optionally scoped to a resource glob, with an owner, a reason and an expiry date.
- **deny / warn**: the two outcomes per finding. `deny` fails the run; `warn` is reported but doesn't block.
- **SARIF**: Static Analysis Results Interchange Format, a JSON standard for scanner output. GitHub code scanning reads it and shows the results as alerts on the PR.
- **Composite action**: a GitHub Action made of ordinary workflow steps in an `action.yml`, rather than a Docker image or JavaScript bundle.
- **Terraform plan JSON**: the output of `terraform show -json tfplan`: what Terraform will create, change or delete, with variables already resolved.
- **Pinning to a SHA**: referencing an action by its full commit hash instead of a tag such as `v4`. A tag can be moved to different code; a commit hash can't.
