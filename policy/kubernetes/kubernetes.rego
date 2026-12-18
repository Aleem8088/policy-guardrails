# METADATA
# title: Kubernetes workload guardrails
# description: |
#   Checks Pods and the controllers that template them (Deployment,
#   StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob).
#   Other kinds pass through untouched.
package kubernetes

import data.lib.config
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

_controller_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}

_long_running_kinds := {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController"}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if input.kind in _controller_kinds

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

resource := sprintf("%s/%s/%s", [input.kind, object.get(input.metadata, "namespace", "default"), input.metadata.name])

# Every container the kubelet will start, with the field it came from.
_containers contains {"field": field, "container": container} if {
	some field in ["initContainers", "containers", "ephemeralContainers"]
	some container in object.get(pod_spec, field, [])
}

# Only regular containers serve traffic and need probes.
_app_containers contains container if {
	some container in object.get(pod_spec, "containers", [])
}

_security_value(container, key) := object.get(
	container,
	["securityContext", key],
	object.get(pod_spec, ["securityContext", key], null),
)

_root_problems(container) := array.concat(
	[problem | _security_value(container, "runAsNonRoot") != true; problem := "does not set runAsNonRoot: true"],
	[problem | _security_value(container, "runAsUser") == 0; problem := "sets runAsUser: 0"],
)

_image_pinned_by_digest(image) if contains(image, "@sha256:")

_image_tag(image) := tag if {
	not _image_pinned_by_digest(image)
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	tag := split(last, ":")[1]
}

_image_problem(image) := "has no tag" if {
	not _image_pinned_by_digest(image)
	not _image_tag(image)
}

_image_problem(image) := "uses the mutable 'latest' tag" if _image_tag(image) == "latest"

_looks_like_registry(host) if contains(host, ".")

_looks_like_registry(host) if contains(host, ":")

_looks_like_registry("localhost") := true

# Expands short Docker Hub names the way the container runtime does, so
# "nginx:1.27" is checked as "docker.io/library/nginx:1.27".
full_image_ref(image) := image if {
	parts := split(image, "/")
	count(parts) > 1
	_looks_like_registry(parts[0])
} else := concat("", ["docker.io/", image]) if {
	contains(image, "/")
} else := concat("", ["docker.io/library/", image])

_approved_image(image) if {
	some prefix in config.approved_registries
	startswith(full_image_ref(image), prefix)
}

# METADATA
# title: Privileged containers are not allowed
# description: A privileged container has every capability and access to host devices; a breakout is one step away.
# custom:
#   id: K8S-001
#   severity: critical
#   remediation: Remove securityContext.privileged or set it to false. Grant only the specific capabilities the process needs.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	entry.container.securityContext.privileged == true
	msg := sprintf("container %q runs privileged", [entry.container.name])
}

# METADATA
# title: Containers must run as non-root
# description: Running as UID 0 turns any container escape or writable host mount into root on the node.
# custom:
#   id: K8S-002
#   severity: high
#   remediation: Set securityContext.runAsNonRoot to true (pod or container level) and run the image as a non-zero UID.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	some problem in _root_problems(entry.container)
	msg := sprintf("container %q %s", [entry.container.name, problem])
}

# METADATA
# title: Root filesystem must be read-only
# description: A writable root filesystem lets an attacker drop tools or modify binaries inside a running container.
# custom:
#   id: K8S-003
#   severity: medium
#   remediation: Set securityContext.readOnlyRootFilesystem to true and mount an emptyDir for paths the app must write to.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	entry.field != "ephemeralContainers"
	object.get(entry.container, ["securityContext", "readOnlyRootFilesystem"], false) != true
	msg := sprintf("container %q does not set readOnlyRootFilesystem: true", [entry.container.name])
}

# METADATA
# title: CPU and memory requests and a memory limit are required
# description: |
#   Without requests the scheduler packs pods blindly; without a memory limit
#   one leaking pod can OOM its neighbours. CPU limits are deliberately not
#   required because they cause throttling.
# custom:
#   id: K8S-004
#   severity: medium
#   remediation: Set resources.requests.cpu, resources.requests.memory and resources.limits.memory on every container.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	entry.field != "ephemeralContainers"
	missing := [path |
		some path in ["requests.cpu", "requests.memory", "limits.memory"]
		object.get(entry.container, array.concat(["resources"], split(path, ".")), null) == null
	]
	count(missing) > 0
	msg := sprintf("container %q is missing resources %s", [entry.container.name, concat(", ", missing)])
}

# METADATA
# title: Images must use a fixed tag or digest
# description: "'latest' or an untagged image means the running code can change on the next pull without any manifest change."
# custom:
#   id: K8S-005
#   severity: high
#   remediation: Reference images by an immutable version tag, or better, by digest (image@sha256:...).
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	problem := _image_problem(entry.container.image)
	msg := sprintf("container %q image %q %s", [entry.container.name, entry.container.image, problem])
}

# METADATA
# title: Liveness and readiness probes are required
# description: Without probes Kubernetes sends traffic to pods that are not ready and never restarts hung ones.
# custom:
#   id: K8S-006
#   severity: medium
#   remediation: Add a readinessProbe and a livenessProbe (and a startupProbe for slow starters) to each app container.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	input.kind in _long_running_kinds
	some container in _app_containers
	missing := [probe |
		some probe in ["livenessProbe", "readinessProbe"]
		not container[probe]
	]
	count(missing) > 0
	msg := sprintf("container %q has no %s", [container.name, concat(" or ", missing)])
}

# METADATA
# title: hostPath volumes are not allowed
# description: hostPath mounts expose the node filesystem; a writable one is a direct path to node compromise.
# custom:
#   id: K8S-007
#   severity: high
#   remediation: Use a PersistentVolumeClaim, emptyDir, configMap or secret volume instead of hostPath.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some volume in object.get(pod_spec, "volumes", [])
	volume.hostPath
	msg := sprintf("volume %q mounts host path %q", [volume.name, volume.hostPath.path])
}

# METADATA
# title: Host namespaces are not allowed
# description: hostNetwork, hostPID and hostIPC remove the isolation between the pod and the node.
# custom:
#   id: K8S-008
#   severity: high
#   remediation: Remove hostNetwork, hostPID and hostIPC from the pod spec (or set them to false).
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some field in ["hostNetwork", "hostPID", "hostIPC"]
	pod_spec[field] == true
	msg := sprintf("pod sets %s: true", [field])
}

# METADATA
# title: Images must come from an approved registry
# description: Pulling from arbitrary registries bypasses image scanning and provenance checks.
# custom:
#   id: K8S-009
#   severity: high
#   remediation: Mirror the image into an approved registry, or add the registry to guardrails.kubernetes.approved_registries.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	some entry in _containers
	not _approved_image(entry.container.image)
	msg := sprintf("container %q image %q is not from an approved registry", [entry.container.name, entry.container.image])
}

# METADATA
# title: Required labels must be present
# description: Ownership and app labels are what alerts, cost reports and on-call routing key off.
# custom:
#   id: K8S-010
#   severity: low
#   remediation: Add the labels listed in guardrails.kubernetes.required_labels to metadata.labels.
findings contains result.finding(rego.metadata.rule(), resource, msg) if {
	pod_spec
	labels := object.get(input.metadata, "labels", {})
	missing := [label | some label in config.required_labels; not labels[label]]
	count(missing) > 0
	msg := sprintf("missing required labels: %s", [concat(", ", missing)])
}
