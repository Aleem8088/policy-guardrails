package kubernetes_test

import data.kubernetes

_container := {
	"name": "api",
	"image": "ghcr.io/aleem8088/orders-api:1.4.2",
	"securityContext": {"readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false},
	"resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "256Mi"}},
	"readinessProbe": {"httpGet": {"path": "/readyz", "port": 8080}},
	"livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
}

_good := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"metadata": {
		"name": "orders-api",
		"namespace": "shop",
		"labels": {"app.kubernetes.io/name": "orders-api", "owner": "team-orders"},
	},
	"spec": {"template": {"spec": {
		"securityContext": {"runAsNonRoot": true, "runAsUser": 10001},
		"containers": [_container],
	}}},
}

_patched(ops) := json.patch(_good, ops)

_set(path, value) := _patched([{"op": "add", "path": path, "value": value}])

_ids(manifest) := {f.id | some f in kubernetes.findings with input as manifest}

_p(suffix) := concat("", ["/spec/template/spec/containers/0", suffix])

test_good_deployment_has_no_findings if {
	count(kubernetes.findings) == 0 with input as _good
}

test_non_workload_kinds_are_ignored if {
	count(kubernetes.findings) == 0 with input as {"kind": "Service", "metadata": {"name": "svc"}, "spec": {}}
}

test_resource_name_defaults_namespace if {
	manifest := json.remove(_set(_p("/securityContext/privileged"), true), ["metadata/namespace"])
	some f in kubernetes.findings with input as manifest
	f.resource == "Deployment/default/orders-api"
}

# K8S-001
test_privileged_container_fails if "K8S-001" in _ids(_set(_p("/securityContext/privileged"), true))

test_privileged_false_passes if not "K8S-001" in _ids(_set(_p("/securityContext/privileged"), false))

test_privileged_init_container_fails if {
	init := object.union(_container, {"name": "init", "securityContext": {"privileged": true, "readOnlyRootFilesystem": true}})
	"K8S-001" in _ids(_set("/spec/template/spec/initContainers", [init]))
}

# K8S-002
test_missing_run_as_non_root_fails if {
	"K8S-002" in _ids(_patched([{"op": "remove", "path": "/spec/template/spec/securityContext"}]))
}

test_container_level_run_as_non_root_passes if {
	manifest := _patched([
		{"op": "remove", "path": "/spec/template/spec/securityContext"},
		{"op": "add", "path": _p("/securityContext/runAsNonRoot"), "value": true},
	])
	not "K8S-002" in _ids(manifest)
}

test_container_override_to_root_fails if "K8S-002" in _ids(_set(_p("/securityContext/runAsNonRoot"), false))

test_run_as_user_zero_fails if "K8S-002" in _ids(_set(_p("/securityContext/runAsUser"), 0))

# K8S-003
test_writable_root_filesystem_fails if "K8S-003" in _ids(_set(_p("/securityContext/readOnlyRootFilesystem"), false))

test_read_only_root_filesystem_passes if not "K8S-003" in _ids(_good)

# K8S-004
test_missing_resources_fails if {
	"K8S-004" in _ids(_patched([{"op": "remove", "path": _p("/resources")}]))
}

test_missing_memory_limit_fails if {
	some f in kubernetes.findings with input as _patched([{"op": "remove", "path": _p("/resources/limits")}])
	f.id == "K8S-004"
	f.detail == "container \"api\" is missing resources limits.memory"
}

test_cpu_limit_not_required if not "K8S-004" in _ids(_good)

# K8S-005
test_latest_tag_fails if "K8S-005" in _ids(_set(_p("/image"), "ghcr.io/aleem8088/orders-api:latest"))

test_missing_tag_fails if "K8S-005" in _ids(_set(_p("/image"), "ghcr.io/aleem8088/orders-api"))

test_registry_port_is_not_a_tag if "K8S-005" in _ids(_set(_p("/image"), "localhost:5000/orders-api"))

test_digest_passes if {
	image := "ghcr.io/aleem8088/orders-api@sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	not "K8S-005" in _ids(_set(_p("/image"), image))
}

# K8S-006
test_missing_probes_fails if {
	manifest := _patched([
		{"op": "remove", "path": _p("/readinessProbe")},
		{"op": "remove", "path": _p("/livenessProbe")},
	])
	some f in kubernetes.findings with input as manifest
	f.id == "K8S-006"
	f.detail == "container \"api\" has no livenessProbe or readinessProbe"
}

test_missing_readiness_probe_fails if {
	"K8S-006" in _ids(_patched([{"op": "remove", "path": _p("/readinessProbe")}]))
}

test_jobs_do_not_need_probes if {
	job := {
		"kind": "CronJob",
		"metadata": _good.metadata,
		"spec": {"jobTemplate": {"spec": {"template": {"spec": {
			"securityContext": {"runAsNonRoot": true},
			"containers": [json.remove(_container, ["readinessProbe", "livenessProbe"])],
		}}}}},
	}
	count(kubernetes.findings) == 0 with input as job
}

test_bare_pod_is_checked if {
	pod := {"kind": "Pod", "metadata": _good.metadata, "spec": {"containers": [object.union(_container, {"image": "nginx"})]}}
	ids := _ids(pod)
	"K8S-002" in ids
	"K8S-005" in ids
	"K8S-009" in ids
}

# K8S-007
test_host_path_fails if {
	"K8S-007" in _ids(_set("/spec/template/spec/volumes", [{"name": "root", "hostPath": {"path": "/"}}]))
}

test_empty_dir_passes if {
	not "K8S-007" in _ids(_set("/spec/template/spec/volumes", [{"name": "tmp", "emptyDir": {}}]))
}

# K8S-008
test_host_network_fails if "K8S-008" in _ids(_set("/spec/template/spec/hostNetwork", true))

test_host_pid_fails if "K8S-008" in _ids(_set("/spec/template/spec/hostPID", true))

test_host_ipc_false_passes if not "K8S-008" in _ids(_set("/spec/template/spec/hostIPC", false))

# K8S-009
test_docker_hub_image_fails if "K8S-009" in _ids(_set(_p("/image"), "nginx:1.27"))

test_lookalike_registry_fails if "K8S-009" in _ids(_set(_p("/image"), "ghcr.io/aleem8088-evil/orders-api:1.0"))

test_approved_registry_from_config_passes if {
	manifest := _set(_p("/image"), "nginx:1.27")
	not "K8S-009" in _ids(manifest) with data.guardrails as {"kubernetes": {"approved_registries": ["docker.io/library/"]}}
}

test_short_image_expansion if {
	kubernetes.full_image_ref("nginx:1.27") == "docker.io/library/nginx:1.27"
	kubernetes.full_image_ref("bitnami/redis:7") == "docker.io/bitnami/redis:7"
	kubernetes.full_image_ref("quay.io/org/app:1") == "quay.io/org/app:1"
	kubernetes.full_image_ref("localhost/app:1") == "localhost/app:1"
}

# K8S-010
test_missing_labels_is_low_severity_warning if {
	manifest := json.remove(_good, ["metadata/labels/owner"])
	count(kubernetes.deny) == 0 with input as manifest
	count(kubernetes.warn) == 1 with input as manifest
	some f in kubernetes.findings with input as manifest
	f.id == "K8S-010"
	f.severity == "low"
}

# deny / warn wiring
test_high_severity_goes_to_deny if {
	manifest := _set(_p("/securityContext/privileged"), true)
	some f in kubernetes.deny with input as manifest
	f.id == "K8S-001"
	startswith(f.msg, "[K8S-001] Deployment/shop/orders-api: ")
	f.remediation != ""
}

test_fail_on_can_be_tightened if {
	manifest := json.remove(_good, ["metadata/labels/owner"])
	count(kubernetes.deny) == 1 with input as manifest with data.guardrails as {"fail_on": ["critical", "high", "medium", "low"]}
}
