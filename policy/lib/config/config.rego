# METADATA
# title: Settings
# description: |
#   Reads optional settings from `data.guardrails` (see data/guardrails.yaml)
#   and falls back to the defaults below, so every policy still works when no
#   data file is passed.
package lib.config

default settings := {}

settings := data.guardrails

# METADATA
# description: Severities that make a run fail. Anything else is reported as a warning.
fail_on := object.get(settings, "fail_on", ["critical", "high", "medium"])

# METADATA
# description: Image reference prefixes that Kubernetes workloads may pull from.
approved_registries := object.get(settings, ["kubernetes", "approved_registries"], [
	"ghcr.io/aleem8088/",
	"mcr.microsoft.com/",
	"registry.k8s.io/",
])

# METADATA
# description: Labels every Kubernetes workload must carry.
required_labels := object.get(settings, ["kubernetes", "required_labels"], [
	"app.kubernetes.io/name",
	"owner",
])

# METADATA
# description: Tags every taggable Terraform resource must carry.
required_tags := object.get(settings, ["terraform", "required_tags"], [
	"owner",
	"environment",
	"cost-center",
])

# METADATA
# description: A waiver may not expire further than this many days from today.
waiver_max_days := object.get(settings, ["waivers", "max_days"], 180)
