# METADATA
# title: Dockerfile guardrails
# description: |
#   Runs against Conftest's Dockerfile parser output: an array of
#   instructions, each with Cmd (lower case), Value, Flags, Original and Stage.
#   Findings name the build stage they belong to, e.g. "stage 1 (alpine:3.21)".
package docker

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

_from_instructions contains instruction if {
	some instruction in input
	instruction.Cmd == "from"
}

_final_stage := max({instruction.Stage | some instruction in input})

_stage_image(stage) := instruction.Value[0] if {
	some instruction in _from_instructions
	instruction.Stage == stage
}

stage_label(stage) := sprintf("stage %d (%s)", [stage, _stage_image(stage)])

# Names given with `FROM image AS name`; later stages may build on them.
_stage_names contains lower(instruction.Value[2]) if {
	some instruction in _from_instructions
	count(instruction.Value) == 3
	lower(instruction.Value[1]) == "as"
}

_final_instructions contains instruction if {
	some instruction in input
	instruction.Stage == _final_stage
}

_image_tag(image) := tag if {
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	tag := split(last, ":")[1]
}

_base_image_problem(image) := "has no tag or digest" if {
	not contains(image, "@sha256:")
	not _image_tag(image)
}

_base_image_problem(image) := "uses the mutable 'latest' tag" if {
	not contains(image, "@sha256:")
	_image_tag(image) == "latest"
}

_secret_name_pattern := `(?i)(passw(or)?d|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)`

# The parser emits ENV as (key, value, separator) triples for both the
# KEY=value and the legacy "ENV KEY value" forms, so keys sit at i % 3 == 0.
_declared_names(instruction) := [value |
	some i, value in instruction.Value
	i % 3 == 0
] if {
	instruction.Cmd == "env"
}

_declared_names(instruction) := [name |
	some value in instruction.Value
	name := split(value, "=")[0]
] if {
	instruction.Cmd == "arg"
}

_root_users := {"root", "0", "root:root", "0:0"}

_last_user := user if {
	# Iterate the input array, not a set, so file order is preserved.
	users := [instruction.Value[0] |
		some instruction in input
		instruction.Stage == _final_stage
		instruction.Cmd == "user"
	]
	count(users) > 0
	user := users[count(users) - 1]
}

# METADATA
# title: The final image must run as a non-root USER
# description: Without a USER instruction the container's main process runs as root.
# custom:
#   id: DOCKER-001
#   severity: high
#   remediation: Create an unprivileged user (or use the base image's, e.g. 65532 on distroless) and add USER <uid> in the final stage.
findings contains result.finding(rego.metadata.rule(), stage_label(_final_stage), _root_user_problem) if {
	_root_user_problem
}

_root_user_problem := "final stage never sets USER, so the container runs as root" if {
	count(_from_instructions) > 0
	not _last_user
}

_root_user_problem := sprintf("final stage runs as USER %s", [_last_user]) if {
	lower(_last_user) in _root_users
}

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
	some source in array.slice(instruction.Value, 0, count(instruction.Value) - 1)
	regex.match(`^(https?://|git@|git://)`, source)
	msg := sprintf("ADD fetches %s without --checksum", [source])
}

_has_checksum_flag(instruction) if {
	some flag in instruction.Flags
	startswith(flag, "--checksum=")
}

# METADATA
# title: Base images must be pinned
# description: An untagged or latest base image means a rebuild can silently pull a different OS and toolchain.
# custom:
#   id: DOCKER-003
#   severity: high
#   remediation: Pin FROM to a specific version tag, ideally with a digest (image:1.2.3@sha256:...), and let Dependabot or Renovate bump it.
findings contains result.finding(rego.metadata.rule(), stage_label(instruction.Stage), msg) if {
	some instruction in _from_instructions
	image := instruction.Value[0]
	lower(image) != "scratch"
	not lower(image) in _stage_names
	not contains(image, "$")
	problem := _base_image_problem(image)
	msg := sprintf("base image %q %s", [image, problem])
}

# METADATA
# title: Secrets must not be passed through ENV or ARG
# description: ENV values are baked into the image config and ARG values into the build history; anyone who can pull the image can read them.
# custom:
#   id: DOCKER-004
#   severity: critical
#   remediation: Use BuildKit secrets (RUN --mount=type=secret,id=...) at build time and inject runtime secrets from the orchestrator.
findings contains result.finding(rego.metadata.rule(), stage_label(instruction.Stage), msg) if {
	some instruction in input
	instruction.Cmd in {"env", "arg"}
	some name in _declared_names(instruction)
	regex.match(_secret_name_pattern, name)
	msg := sprintf("%s %s looks like a secret", [upper(instruction.Cmd), name])
}

# METADATA
# title: The final image should define a HEALTHCHECK
# description: |
#   A HEALTHCHECK lets Docker and Compose detect a hung process. Kubernetes
#   ignores it (it uses probes), so this is low severity. An explicit
#   HEALTHCHECK NONE counts as a decision and passes.
# custom:
#   id: DOCKER-005
#   severity: low
#   remediation: Add HEALTHCHECK CMD <command> to the final stage, or HEALTHCHECK NONE if the image only runs on Kubernetes.
findings contains result.finding(rego.metadata.rule(), stage_label(_final_stage), msg) if {
	count(_from_instructions) > 0
	not _has_healthcheck
	msg := "final stage has no HEALTHCHECK"
}

_has_healthcheck if {
	some instruction in _final_instructions
	instruction.Cmd == "healthcheck"
}
