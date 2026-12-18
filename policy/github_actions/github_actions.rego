# METADATA
# title: GitHub Actions workflow guardrails
# description: |
#   Checks workflow files (.github/workflows/*.yml) and composite action
#   metadata (action.yml with runs.using = composite). Each rule maps to an
#   attack I reproduced in pipeline-security-lab.
package github_actions

import data.lib.result

# METADATA
# description: Findings that fail the run.
# entrypoint: true
deny contains finding if {
	some finding in result.failing(findings)
}

# METADATA
# description: Low-severity findings and waived findings, reported without failing.
# scope: document
# entrypoint: true
warn contains finding if {
	some finding in result.advisory(findings)
}

warn contains finding if {
	some finding in result.waived(findings)
}

default _name := "workflow"

_name := input.name if is_string(input.name)

_is_workflow if is_object(input.jobs)

_is_composite_action if input.runs.using == "composite"

# YAML 1.1 loaders read a bare `on:` key as boolean true, which becomes the
# string "true" once converted to JSON. Accept both spellings.
_on := input.on

_on := input["true"] if not input.on

_trigger_names contains _on if is_string(_on)

_trigger_names contains name if {
	is_array(_on)
	some name in _on
}

_trigger_names contains name if {
	is_object(_on)
	some name, _ in _on
}

_steps contains {"where": sprintf("%s:jobs.%s.steps[%d]", [_name, job_id, i]), "step": step} if {
	some job_id, job in input.jobs
	some i, step in object.get(job, "steps", [])
}

_steps contains {"where": sprintf("%s:runs.steps[%d]", [_name, i]), "step": step} if {
	_is_composite_action
	some i, step in input.runs.steps
}

# Every `uses:` reference, from steps and from job-level reusable workflow calls.
_uses contains {"where": entry.where, "uses": entry.step.uses} if {
	some entry in _steps
	is_string(entry.step.uses)
}

_uses contains {"where": sprintf("%s:jobs.%s", [_name, job_id]), "uses": job.uses} if {
	some job_id, job in input.jobs
	is_string(job.uses)
}

_pinned(uses) if startswith(uses, "./")

# "$/path" is the self-repository form: same repo, same commit as the workflow.
_pinned(uses) if startswith(uses, "$/")

_pinned(uses) if {
	startswith(uses, "docker://")
	contains(uses, "@sha256:")
}

_pinned(uses) if {
	not startswith(uses, "docker://")
	regex.match(`@[0-9a-f]{40}$`, uses)
}

_untrusted_ref_pattern := `github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch)|refs/pull/`

_untrusted_expression_pattern := `^\$\{\{\s*(github\.event\.|github\.head_ref)`

# METADATA
# title: Actions must be pinned to a full commit SHA
# description: Tags and branches are mutable; a compromised or retagged action runs with your token and secrets.
# custom:
#   id: GHA-001
#   severity: high
#   remediation: "Pin to the 40-character commit SHA and keep the version in a comment (uses: actions/checkout@<sha> # v4.2.2). Let Dependabot bump it."
findings contains result.finding(rego.metadata.rule(), ref.where, msg) if {
	some ref in _uses
	not _pinned(ref.uses)
	msg := sprintf("%q is not pinned to a commit SHA", [ref.uses])
}

# METADATA
# title: Workflows must set top-level permissions
# description: Without a top-level permissions block every job gets the repository's default token scope, which is often write-all.
# custom:
#   id: GHA-002
#   severity: medium
#   remediation: "Add `permissions: {}` (or read-only scopes) at the top of the workflow and grant write scopes per job."
findings contains result.finding(rego.metadata.rule(), where, msg) if {
	some [where, msg] in _permission_problems
}

_permission_problems contains [_name, "no top-level permissions block"] if {
	_is_workflow
	not "permissions" in object.keys(input)
}

_permission_problems contains [where, "permissions: write-all grants every scope"] if {
	_is_workflow
	some where, permissions in object.union(
		{_name: object.get(input, "permissions", {})},
		{sprintf("%s:jobs.%s", [_name, job_id]): object.get(job, "permissions", {}) | some job_id, job in input.jobs},
	)
	permissions == "write-all"
}

# METADATA
# title: Privileged triggers must not check out untrusted PR code
# description: |
#   pull_request_target and workflow_run run with secrets and a write token.
#   Checking out the PR head there executes attacker-controlled code with
#   those privileges ("pwn request").
# custom:
#   id: GHA-003
#   severity: critical
#   remediation: >-
#     Use the pull_request trigger for untrusted code. If you need pull_request_target,
#     never check out the head ref, or split it into an unprivileged build and a privileged follow-up.
findings contains result.finding(rego.metadata.rule(), entry.where, msg) if {
	some trigger in {"pull_request_target", "workflow_run"}
	trigger in _trigger_names
	some entry in _steps
	startswith(entry.step.uses, "actions/checkout@")
	ref := entry.step["with"].ref
	regex.match(_untrusted_ref_pattern, ref)
	msg := sprintf("%s workflow checks out untrusted ref %q", [trigger, ref])
}

# METADATA
# title: Untrusted event data must not be interpolated into run scripts
# description: |
#   Expressions like `${{ github.event.pull_request.title }}` are expanded
#   into the script text before the shell runs, so a crafted PR title or
#   branch name becomes shell code.
# custom:
#   id: GHA-004
#   severity: high
#   remediation: 'Move the value into the step env (for example TITLE: ${{ github.event.pull_request.title }}) and use "$TITLE" in the script.'
findings contains result.finding(rego.metadata.rule(), entry.where, msg) if {
	some entry in _steps
	is_string(entry.step.run)
	some expression in regex.find_n(`\$\{\{[^}]*\}\}`, entry.step.run, -1)
	regex.match(_untrusted_expression_pattern, expression)
	msg := sprintf("run script interpolates %s", [expression])
}
