# policy-guardrails

[![ci](https://github.com/Aleem8088/policy-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/Aleem8088/policy-guardrails/actions/workflows/ci.yml)
[![self-test](https://github.com/Aleem8088/policy-guardrails/actions/workflows/self-test.yml/badge.svg)](https://github.com/Aleem8088/policy-guardrails/actions/workflows/self-test.yml)

Policy-as-code for the four things a platform team ships: Kubernetes manifests,
Terraform plans (Azure and AWS), Dockerfiles and GitHub Actions workflows. The
rules are written in OPA/Rego (v1 syntax), run with Conftest, and come wrapped
in a reusable GitHub Action that writes SARIF and a job summary.

I built this from scratch. The inputs under `examples/` are sample data I
wrote for it, not anything taken from a real environment.

![How policy-guardrails works: animated data flow](docs/img/how-it-works.svg)

[Read the full write-up](docs/blog.md) for a step-by-step walkthrough. For sharing, there is a GIF version at [docs/img/how-it-works.gif](docs/img/how-it-works.gif).

## Why I built it

Most review comments I have left on platform PRs were the same dozen things:
a container running as root, an image on `latest`, a security group with SSH
open to the world, an action pinned to a tag. Those should not need a human.
In [pipeline-security-lab](https://github.com/Aleem8088/pipeline-security-lab)
I attacked my own pipeline and then hardened it by hand; this repo turns the
lessons from that, plus the Kubernetes, Terraform and Docker equivalents, into
checks that run on every pull request and say exactly what to fix.

Things I cared about:

- Every rule has an ID, a severity and a remediation line, and the output shows all three.
- Exceptions are real but temporary. A waiver needs an owner, a reason and an
  expiry date, and it stops working the day after it expires.
- The docs can't drift from the code. The rule catalog is generated from the
  Rego METADATA blocks, and CI fails if the committed copy is stale.
- Every rule has passing and failing unit tests, and CI enforces a coverage floor.

## How it works

```mermaid
flowchart LR
    subgraph inputs["Files in the calling repo"]
        k8s["Kubernetes YAML"]
        tf["terraform show -json plan"]
        df["Dockerfile"]
        gha[".github/workflows/*.yml<br/>composite action.yml"]
    end

    cli["scripts/guardrails.py<br/>find + classify files"]
    conftest["Conftest<br/>one run per policy set"]

    subgraph rego["policy/ (Rego v1)"]
        pk["kubernetes"]
        pt["terraform"]
        pd["docker"]
        pg["github_actions"]
        lib["lib: result, config, waivers"]
    end

    data["data/guardrails.yaml (settings)<br/>waivers.yaml (exceptions)"]

    subgraph out["Outputs"]
        sarif["SARIF 2.1.0"]
        md["Markdown in GITHUB_STEP_SUMMARY"]
        json["JSON / text"]
        exit["exit code 0 / 1 / 2"]
    end

    inputs --> cli --> conftest
    conftest --> rego
    data --> conftest
    pk & pt & pd & pg --> lib
    conftest --> cli
    cli --> sarif & md & json & exit
```

Each policy package builds a set of `findings`. A finding is created from the
METADATA block of the rule that produced it (`rego.metadata.rule()`), so the ID,
title, severity and remediation shown at runtime are the same strings that go
into [docs/catalog.md](docs/catalog.md). `lib.result` then splits findings into:

- `deny`: severity is in `fail_on` (default critical, high, medium) and no active waiver covers it.
- `warn`: low severity, or covered by an active waiver. Waived findings stay visible with the owner and expiry date.

The wrapper CLI finds files, works out which policy set each one belongs to
(by filename for Dockerfiles, by content for YAML and JSON), runs Conftest once
per set, and renders the combined result.

## What it checks

29 rules. The full list with descriptions and fixes is in [docs/catalog.md](docs/catalog.md).

| Set | Rules |
| --- | --- |
| Kubernetes | privileged (K8S-001), runAsNonRoot / UID 0 (002), read-only root FS (003), requests and memory limit (004), `latest` or untagged image (005), liveness/readiness probes (006), hostPath (007), hostNetwork/PID/IPC (008), approved registries (009), required labels (010) |
| Terraform | required tags (TF-001); AWS: public S3 (TF-AWS-001), unencrypted EBS/RDS/EFS (002), SSH/RDP from 0.0.0.0/0 (003), public EKS endpoint (004); Azure: public blob access (TF-AZ-001), HTTP or old TLS on storage (002), SSH/RDP from Internet in NSGs (003), AKS local accounts (004), public AKS API server (005) |
| Dockerfile | no non-root USER (DOCKER-001), ADD from URL without checksum (002), unpinned base image (003), secrets in ENV/ARG (004), no HEALTHCHECK (005) |
| GitHub Actions | action not pinned to a SHA (GHA-001), missing top-level permissions or write-all (002), `pull_request_target`/`workflow_run` checking out the PR head (003), `${{ github.event.* }}` in `run:` (004) |

## Quickstart

### As a GitHub Action

```yaml
name: guardrails
on: pull_request
permissions: {}

jobs:
  policy:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write   # only needed for the SARIF upload
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - id: guardrails
        uses: Aleem8088/policy-guardrails@<commit-sha>
        with:
          paths: |
            k8s
            Dockerfile
            .github/workflows
          policies: kubernetes,docker,github-actions
          waivers: .github/guardrails-waivers.yaml
      - if: always()
        uses: github/codeql-action/upload-sarif@<commit-sha>
        with:
          sarif_file: policy-guardrails.sarif
```

Pin the action to a commit SHA, the same way GHA-001 asks you to. Inputs:

| Input | Default | Meaning |
| --- | --- | --- |
| `paths` | `.` | Files or directories, separated by spaces or newlines |
| `policies` | `all` | Any of `kubernetes`, `terraform`, `docker`, `github-actions` |
| `config` | bundled `data/guardrails.yaml` | Registries, labels, tags, `fail_on`, waiver max age |
| `waivers` | empty | Waiver file |
| `sarif-file` | `policy-guardrails.sarif` | Empty string to skip |
| `step-summary` | `true` | Append a markdown report to the job summary |
| `fail-on-findings` | `true` | `false` reports without failing the step |
| `conftest-version` | `0.71.1` | Installed from GitHub releases; the default is checked against pinned SHA-256 hashes |

Outputs: `result` (`passed`/`failed`), `failures`, `warnings`, `waived`, `sarif-file`.

For Terraform, produce the plan JSON first:

```bash
terraform plan -out tfplan && terraform show -json tfplan > plan.json
```

### Locally

You need Python 3.10+, [Conftest](https://github.com/open-policy-agent/conftest)
and, for tests and the catalog, [OPA](https://github.com/open-policy-agent/opa)
and [Regal](https://github.com/open-policy-agent/regal).

```bash
make tools                       # checksum-verified conftest into .tools/ (Linux/macOS)
python3 scripts/guardrails.py check examples/kubernetes/bad --conftest .tools/conftest
python3 scripts/guardrails.py check . --format markdown --sarif out/report.sarif
```

Or straight through Conftest, without the wrapper:

```bash
conftest test --policy policy --data data/guardrails.yaml --namespace kubernetes examples/kubernetes/bad
conftest test --policy policy --data data/guardrails.yaml --namespace docker --parser dockerfile examples/docker/bad/Dockerfile
```

Exit codes: `0` no failing findings, `1` failing findings, `2` the check could not run.

## Waivers

```yaml
waivers:
  - rule: K8S-006
    resource: Deployment/shop/legacy-*   # glob, optional, defaults to "*"
    owner: team-orders
    reason: Legacy app has no health endpoint yet; tracked in SHOP-142.
    expires: "2027-03-31"                # last day it applies (UTC)
```

- After the expiry day the waiver is ignored and the finding fails again.
- A waiver missing `rule`, `owner`, `reason` or `expires`, with an invalid date,
  or expiring more than `max_days` (default 180) out, is ignored as invalid.
- Waived findings still appear: as warnings in text and markdown, and as SARIF
  results with a `suppressions` entry naming the owner and expiry.
- `python3 scripts/guardrails.py waivers --waivers <file> --strict` audits a file
  and exits non-zero on invalid or expired entries, which is handy as a scheduled job.

Resource names look like `Deployment/<namespace>/<name>`, a Terraform address
(`aws_security_group.jumpbox`, or `azurerm_network_security_group.app[rule-name]`
for NSG rules), `stage <n> (<image>)` for Dockerfiles, and
`<workflow name>:jobs.<job>.steps[<i>]` for workflows.

## How it is tested

| Check | Where | Command |
| --- | --- | --- |
| Rego format, strict compile, Regal lint | `ci.yml` | `make lint-rego` |
| `opa test` unit tests: every rule has passing and failing cases, plus waiver expiry, glob matching, config overrides and deny/warn routing | `ci.yml` | `make test-rego` |
| Rego line coverage must stay at or above 95% | `ci.yml` | `make coverage` |
| ruff lint and format, pytest for the CLI (classification, SARIF/markdown/JSON output, catalog, plus integration tests that run real Conftest on `examples/`) | `ci.yml` | `make lint-python test-python` |
| `docs/catalog.md` matches the rule metadata | `ci.yml` | `make catalog-check` |
| zizmor audit of this repo's workflows and action | `ci.yml` | |
| The action, called as `uses: ./`: good examples pass, each bad example set fails with every rule in that set firing, an active waiver suppresses its finding while an expired one does not, and this repo's own workflows pass the GitHub Actions rules | `self-test.yml` | |

When I ran `opa test policy --coverage` on 2026-12-19 (OPA 1.23.3), line
coverage of the policy files was 100%. The CI floor is 95% so a small helper
added without a test doesn't block a fix, but a missing test for a whole rule will.

## Design decisions and trade-offs

- **Conftest as the engine, a thin Python wrapper around it.** Conftest already
  parses YAML, JSON and Dockerfiles and is what most teams have. The wrapper only
  adds file discovery, merging four runs into one report, and the SARIF and markdown
  renderers. It uses the standard library only so the action needs nothing but
  the runner's `python3`.
- **Metadata in Rego, not in a side file.** Rule ID, severity and remediation sit in
  each rule's METADATA block and are read at runtime with `rego.metadata.rule()`. One
  place to change, and the catalog generator reads the same annotations with `opa inspect`.
- **Severity decides fail vs warn, and it's configurable.** `fail_on` defaults to
  critical/high/medium. Teams adopting this on an existing estate can start with
  `[critical]` and tighten it later instead of waiving everything.
- **CPU limits are not required** (K8S-004). They cause throttling for little gain;
  memory limit plus requests is the part that protects neighbours.
- **Terraform rules read the plan, not HCL.** The plan has resolved variables, module
  outputs and provider defaults, which HCL scanning misses. The cost is needing a plan
  (and therefore credentials) before the check can run. Values unknown until apply are
  skipped rather than guessed, except where the provider default is the unsafe one
  (EKS `public_access_cidrs`, Azure `allow_nested_items_to_be_public`).
- **Strict GHA-004.** Any `${{ github.event.* }}` or `github.head_ref` in a `run:` block
  is flagged, including fields that are numeric and safe. Moving them to `env:` costs
  one line and keeps the rule simple to reason about.
- **`sprintf` over Rego string interpolation**, so the policies still load in older OPA
  and Conftest versions. Regal's `prefer-string-interpolation` is turned off for that reason.

## Limitations and what's not done

- The Terraform fixtures in `examples/terraform/` are hand-written in the shape that
  `terraform show -json` produces, trimmed to the attributes the rules read. I did not
  generate them from a real plan, because that needs cloud credentials and providers.
- Cross-resource checks are out of scope. For example, TF-AWS-001 flags a relaxed
  `aws_s3_bucket_public_access_block`, but it does not notice a bucket that has no
  public access block at all, because linking the two in a plan needs the bucket name,
  which is often unknown until apply.
- Dockerfile checks run on the parsed instructions. Base images given through an `ARG`
  (`FROM ${BASE}`) are skipped by DOCKER-003, and DOCKER-004 matches secret-looking
  variable names, not values.
- Findings do not carry line numbers (Conftest does not expose them), so SARIF results
  point at line 1 of the file.
- Kubernetes support covers Pods and workload controllers. Helm charts and Kustomize
  overlays need rendering first (`helm template`, `kustomize build`) and then work as
  plain manifests. CRDs such as Argo Rollouts are not recognised.
- File detection for YAML is a content heuristic (`apiVersion` + `kind`, or `on` + `jobs`).
  Use `--policies` to narrow it if it picks up something it shouldn't.
- Paths given to the action can't contain spaces.
- I have not published this to the GitHub Marketplace or cut a tagged release.

## Repo layout

```
policy/
  kubernetes/        kubernetes.rego + kubernetes_test.rego
  terraform/         terraform.rego + terraform_test.rego
  docker/            docker.rego + docker_test.rego
  github_actions/    github_actions.rego + github_actions_test.rego
  lib/
    config/          settings with defaults (data.guardrails)
    result/          finding builder, deny/warn routing
    waivers/         waiver validation, expiry and matching (+ tests)
data/
  guardrails.yaml    default settings
  waivers.yaml       this repo's waiver file (empty)
examples/            good/ and bad/ inputs for each policy set
scripts/
  guardrails.py      wrapper CLI: check, catalog, waivers
  install-conftest.sh  checksum-verified Conftest install (used by the action)
  coverage_report.py   prints opa coverage JSON
tests/               pytest for the CLI
docs/catalog.md      generated rule catalog
action.yml           composite GitHub Action
.regal/config.yaml   Regal settings
.github/workflows/   ci.yml, self-test.yml
```

## License

MIT. See [LICENSE](LICENSE).
