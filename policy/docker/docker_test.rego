package docker_test

import data.docker

# Builds the structure Conftest's Dockerfile parser produces.
_i(stage, cmd, value) := _i_flags(stage, cmd, value, [])

_i_flags(stage, cmd, value, flags) := {
	"Cmd": cmd, "Flags": flags, "JSON": false,
	"Stage": stage, "SubCmd": "", "Value": value,
}

_good := [
	_i(0, "from", ["golang:1.23.4", "AS", "build"]),
	_i(0, "run", ["go build -o /app ./cmd/app"]),
	_i(1, "from", ["gcr.io/distroless/static-debian12:nonroot@sha256:6ec5aa99dc335666e79dc64e4a6c8b89c33a543a1967f20d360922a80dd21f02"]),
	_i(1, "copy", ["/app", "/app"]),
	_i(1, "user", ["65532:65532"]),
	_i(1, "healthcheck", ["CMD", "/app", "-healthcheck"]),
]

_ids(dockerfile) := {f.id | some f in docker.findings with input as dockerfile}

_details(dockerfile) := {f.detail | some f in docker.findings with input as dockerfile}

test_good_dockerfile_passes if count(docker.findings) == 0 with input as _good

test_resource_names_the_stage if {
	dockerfile := array.concat(_good, [_i(1, "env", ["API_TOKEN", "x", "="])])
	some f in docker.findings with input as dockerfile
	startswith(f.resource, "stage 1 (gcr.io/distroless/static-debian12:nonroot@sha256:")
}

# DOCKER-001
test_missing_user_fails if {
	dockerfile := [_i(0, "from", ["alpine:3.21"]), _i(0, "healthcheck", ["NONE"])]
	"final stage never sets USER, so the container runs as root" in _details(dockerfile)
}

test_root_user_fails if {
	dockerfile := array.concat(_good, [_i(1, "user", ["root"])])
	"final stage runs as USER root" in _details(dockerfile)
}

test_uid_zero_fails if "DOCKER-001" in _ids(array.concat(_good, [_i(1, "user", ["0:0"])]))

test_user_only_in_build_stage_fails if {
	dockerfile := [
		_i(0, "from", ["golang:1.23.4", "AS", "build"]),
		_i(0, "user", ["1000"]),
		_i(1, "from", ["alpine:3.21"]),
		_i(1, "healthcheck", ["NONE"]),
	]
	"DOCKER-001" in _ids(dockerfile)
}

test_switching_back_to_non_root_passes if {
	dockerfile := array.concat(_good, [_i(1, "user", ["root"]), _i(1, "run", ["apk add curl"]), _i(1, "user", ["app"])])
	not "DOCKER-001" in _ids(dockerfile)
}

# DOCKER-002
test_add_url_fails if {
	dockerfile := array.concat(_good, [_i(1, "add", ["https://example.com/tool.tgz", "/opt/"])])
	"ADD fetches https://example.com/tool.tgz without --checksum" in _details(dockerfile)
}

test_add_git_fails if "DOCKER-002" in _ids(array.concat(_good, [_i(1, "add", ["git@github.com:org/repo.git", "/src"])]))

test_add_url_with_checksum_passes if {
	add := _i_flags(1, "add", ["https://example.com/tool.tgz", "/opt/"], ["--checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d"])
	not "DOCKER-002" in _ids(array.concat(_good, [add]))
}

test_add_local_file_passes if not "DOCKER-002" in _ids(array.concat(_good, [_i(1, "add", ["vendor.tar", "/opt/"])]))

# DOCKER-003
test_latest_base_fails if {
	dockerfile := [_i(0, "from", ["node:latest"]), _i(0, "user", ["node"]), _i(0, "healthcheck", ["NONE"])]
	"base image \"node:latest\" uses the mutable 'latest' tag" in _details(dockerfile)
}

test_untagged_base_fails if {
	dockerfile := [_i(0, "from", ["registry:5000/team/base"]), _i(0, "user", ["app"]), _i(0, "healthcheck", ["NONE"])]
	"base image \"registry:5000/team/base\" has no tag or digest" in _details(dockerfile)
}

test_digest_only_base_passes if {
	dockerfile := [
		_i(0, "from", ["alpine@sha256:21dc6063fd678b478f57c0e13f47560d0ea4eeba26dfc947b2a4f81f686b9f45"]),
		_i(0, "user", ["app"]),
		_i(0, "healthcheck", ["NONE"]),
	]
	count(docker.findings) == 0 with input as dockerfile
}

test_scratch_and_stage_references_pass if {
	dockerfile := [
		_i(0, "from", ["golang:1.23.4", "AS", "Build"]),
		_i(1, "from", ["build", "AS", "test"]),
		_i(2, "from", ["scratch"]),
		_i(2, "user", ["65532"]),
		_i(2, "healthcheck", ["NONE"]),
	]
	not "DOCKER-003" in _ids(dockerfile)
}

test_arg_based_base_is_skipped if {
	dockerfile := [_i(0, "from", ["${BASE_IMAGE}"]), _i(0, "user", ["app"]), _i(0, "healthcheck", ["NONE"])]
	not "DOCKER-003" in _ids(dockerfile)
}

# DOCKER-004
test_secret_env_fails if {
	dockerfile := array.concat(_good, [_i(1, "env", ["LOG_LEVEL", "info", "=", "STRIPE_API_KEY", "sk_live", "="])])
	"ENV STRIPE_API_KEY looks like a secret" in _details(dockerfile)
	not "ENV LOG_LEVEL looks like a secret" in _details(dockerfile)
}

test_legacy_env_form_fails if "DOCKER-004" in _ids(array.concat(_good, [_i(1, "env", ["DB_PASSWORD", "hunter2", ""])]))

test_secret_arg_fails if {
	dockerfile := array.concat(_good, [_i(0, "arg", ["GITHUB_TOKEN"])])
	"ARG GITHUB_TOKEN looks like a secret" in _details(dockerfile)
}

test_harmless_env_and_arg_pass if {
	dockerfile := array.concat(_good, [_i(1, "env", ["PORT", "8080", "="]), _i(0, "arg", ["VERSION=1.2.3"])])
	not "DOCKER-004" in _ids(dockerfile)
}

# DOCKER-005
test_missing_healthcheck_is_a_warning if {
	dockerfile := [_i(0, "from", ["alpine:3.21"]), _i(0, "user", ["app"])]
	"DOCKER-005" in _ids(dockerfile)
	count(docker.deny) == 0 with input as dockerfile
	count(docker.warn) == 1 with input as dockerfile
}

test_healthcheck_none_passes if {
	not "DOCKER-005" in _ids([_i(0, "from", ["alpine:3.21"]), _i(0, "user", ["app"]), _i(0, "healthcheck", ["NONE"])])
}

test_healthcheck_in_build_stage_only_fails if {
	dockerfile := [
		_i(0, "from", ["alpine:3.21", "AS", "base"]),
		_i(0, "healthcheck", ["CMD", "true"]),
		_i(1, "from", ["alpine:3.21"]),
		_i(1, "user", ["app"]),
	]
	"DOCKER-005" in _ids(dockerfile)
}

# deny / warn wiring and waivers
_waiver(rule) := {"rule": rule, "owner": "team-platform", "reason": "base image migration in progress", "expires": "2027-01-31"}

_now := time.parse_rfc3339_ns("2027-01-15T00:00:00Z")

test_latest_base_is_denied_and_waivable if {
	dockerfile := [_i(0, "from", ["node:latest"]), _i(0, "user", ["node"]), _i(0, "healthcheck", ["NONE"])]
	count(docker.deny) == 0 with input as dockerfile with data.waivers as [_waiver("DOCKER-003")] with time.now_ns as _now
	some f in docker.deny with input as dockerfile
	f.id == "DOCKER-003"
	some w in docker.warn with input as dockerfile with data.waivers as [_waiver("DOCKER-003")] with time.now_ns as _now
	w.waived == true
}
