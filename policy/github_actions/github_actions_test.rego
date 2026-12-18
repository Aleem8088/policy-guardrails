package github_actions_test

import data.github_actions

_sha := "3d3c42e5aac5ba805825da76410c181273ba90b1"

_checkout := {"uses": sprintf("actions/checkout@%s", [_sha]), "with": {"persist-credentials": false}}

_good := {
	"name": "ci",
	"true": {"pull_request": null},
	"permissions": {},
	"jobs": {"test": {
		"runs-on": "ubuntu-24.04",
		"permissions": {"contents": "read"},
		"steps": [_checkout, {"run": "make test"}],
	}},
}

_with_steps(steps) := object.union(_good, {"jobs": {"test": {"runs-on": "ubuntu-24.04", "steps": steps}}})

_ids(workflow) := {f.id | some f in github_actions.findings with input as workflow}

_details(workflow) := {f.detail | some f in github_actions.findings with input as workflow}

test_good_workflow_passes if count(github_actions.findings) == 0 with input as _good

test_unrelated_yaml_is_ignored if count(github_actions.findings) == 0 with input as {"apiVersion": "v1", "kind": "ConfigMap"}

test_unnamed_workflow_uses_default_name if {
	workflow := json.remove(_good, ["name", "permissions"])
	some f in github_actions.findings with input as workflow
	f.resource == "workflow"
}

# GHA-001
test_tag_pinned_action_fails if {
	workflow := _with_steps([{"uses": "actions/checkout@v4"}])
	"\"actions/checkout@v4\" is not pinned to a commit SHA" in _details(workflow)
}

test_branch_pinned_action_fails if "GHA-001" in _ids(_with_steps([{"uses": "org/action@main"}]))

test_short_sha_fails if "GHA-001" in _ids(_with_steps([{"uses": "org/action@3d3c42e"}]))

test_local_action_passes if not "GHA-001" in _ids(_with_steps([{"uses": "./.github/actions/setup"}]))

test_self_repository_action_passes if not "GHA-001" in _ids(_with_steps([{"uses": "$/.github/actions/setup"}]))

test_docker_digest_passes if {
	uses := "docker://alpine@sha256:21dc6063fd678b478f57c0e13f47560d0ea4eeba26dfc947b2a4f81f686b9f45"
	not "GHA-001" in _ids(_with_steps([{"uses": uses}]))
}

test_docker_tag_fails if "GHA-001" in _ids(_with_steps([{"uses": "docker://alpine:3.21"}]))

test_unpinned_reusable_workflow_fails if {
	workflow := object.union(_good, {"jobs": {"release": {"uses": "org/shared/.github/workflows/release.yml@v2"}}})
	some f in github_actions.findings with input as workflow
	f.id == "GHA-001"
	f.resource == "ci:jobs.release"
}

test_pinned_reusable_workflow_passes if {
	uses := sprintf("org/shared/.github/workflows/release.yml@%s", [_sha])
	not "GHA-001" in _ids(object.union(_good, {"jobs": {"release": {"uses": uses}}}))
}

test_composite_action_steps_are_checked if {
	action := {"name": "setup", "runs": {"using": "composite", "steps": [{"uses": "actions/setup-python@v5"}]}}
	some f in github_actions.findings with input as action
	f.id == "GHA-001"
	f.resource == "setup:runs.steps[0]"
}

test_composite_action_does_not_need_permissions if {
	action := {"name": "setup", "runs": {"using": "composite", "steps": [{"run": "echo ok", "shell": "bash"}]}}
	count(github_actions.findings) == 0 with input as action
}

# GHA-002
test_missing_top_level_permissions_fails if {
	"no top-level permissions block" in _details(json.remove(_good, ["permissions"]))
}

test_write_all_fails if "GHA-002" in _ids(object.union(_good, {"permissions": "write-all"}))

test_job_write_all_fails if {
	workflow := object.union(_good, {"jobs": {"test": {"permissions": "write-all"}}})
	some f in github_actions.findings with input as workflow
	f.id == "GHA-002"
	f.resource == "ci:jobs.test"
}

test_read_all_passes if not "GHA-002" in _ids(object.union(_good, {"permissions": "read-all"}))

# GHA-003
_prt := object.union(_good, {"true": {"pull_request_target": {"types": ["opened"]}}})

_checkout_ref(ref) := object.union(_checkout, {"with": {"ref": ref}})

test_prt_with_head_sha_checkout_fails if {
	workflow := object.union(_prt, {"jobs": {"test": {"steps": [_checkout_ref("${{ github.event.pull_request.head.sha }}")]}}})
	"GHA-003" in _ids(workflow)
}

test_prt_with_head_ref_checkout_fails if {
	workflow := object.union(_prt, {"jobs": {"test": {"steps": [_checkout_ref("${{ github.head_ref }}")]}}})
	"GHA-003" in _ids(workflow)
}

test_prt_with_tag_pinned_checkout_fails_twice if {
	step := {"uses": "actions/checkout@v4", "with": {"ref": "refs/pull/${{ github.event.number }}/merge"}}
	ids := _ids(object.union(_prt, {"jobs": {"test": {"steps": [step]}}}))
	"GHA-001" in ids
	"GHA-003" in ids
}

test_prt_with_default_checkout_passes if {
	not "GHA-003" in _ids(object.union(_prt, {"jobs": {"test": {"steps": [_checkout]}}}))
}

test_pull_request_with_head_checkout_passes if {
	workflow := object.union(_good, {"jobs": {"test": {"steps": [_checkout_ref("${{ github.event.pull_request.head.sha }}")]}}})
	not "GHA-003" in _ids(workflow)
}

test_workflow_run_head_checkout_fails if {
	workflow := object.union(_good, {
		"true": ["workflow_run"],
		"jobs": {"test": {"steps": [_checkout_ref("${{ github.event.workflow_run.head_sha }}")]}},
	})
	"GHA-003" in _ids(workflow)
}

test_on_key_spelled_on_is_supported if {
	workflow := object.union(json.remove(_good, ["true"]), {
		"on": "pull_request_target",
		"jobs": {"test": {"steps": [_checkout_ref("${{ github.head_ref }}")]}},
	})
	"GHA-003" in _ids(workflow)
}

# GHA-004
test_event_title_in_run_fails if {
	workflow := _with_steps([{"run": "echo \"${{ github.event.issue.title }}\""}])
	"run script interpolates ${{ github.event.issue.title }}" in _details(workflow)
}

test_head_ref_in_run_fails if "GHA-004" in _ids(_with_steps([{"run": "git push origin ${{github.head_ref}}"}]))

test_each_expression_reported if {
	workflow := _with_steps([{"run": "echo ${{ github.event.comment.body }} ${{ github.event.review.body }}"}])
	count({f | some f in github_actions.findings with input as workflow; f.id == "GHA-004"}) == 2
}

test_event_in_env_passes if {
	step := {"env": {"TITLE": "${{ github.event.issue.title }}"}, "run": "echo \"$TITLE\""}
	not "GHA-004" in _ids(_with_steps([step]))
}

test_safe_contexts_in_run_pass if {
	not "GHA-004" in _ids(_with_steps([{"run": "echo ${{ github.sha }} ${{ matrix.os }} ${{ steps.x.outputs.y }}"}]))
}

test_composite_run_is_checked if {
	action := {"name": "a", "runs": {"using": "composite", "steps": [{"run": "echo ${{ github.event.pull_request.body }}", "shell": "bash"}]}}
	"GHA-004" in _ids(action)
}

# deny / warn wiring and waivers
_now := time.parse_rfc3339_ns("2027-01-15T00:00:00Z")

_waiver := {"rule": "GHA-001", "resource": "ci:*", "owner": "team-platform", "reason": "vendor action has no releases", "expires": "2027-01-31"}

test_unpinned_action_is_denied_and_waivable if {
	workflow := _with_steps([{"uses": "org/action@main"}])
	count(github_actions.deny) == 0 with input as workflow with data.waivers as [_waiver] with time.now_ns as _now
	some f in github_actions.deny with input as workflow
	f.id == "GHA-001"
	some w in github_actions.warn with input as workflow with data.waivers as [_waiver] with time.now_ns as _now
	w.waiver_expires == "2027-01-31"
}

test_low_severity_findings_warn if {
	workflow := _with_steps([{"uses": "org/action@main"}])
	count(github_actions.warn) == 1 with input as workflow with data.guardrails as {"fail_on": ["critical"]}
	count(github_actions.deny) == 0 with input as workflow with data.guardrails as {"fail_on": ["critical"]}
}
