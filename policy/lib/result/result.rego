# METADATA
# title: Finding helpers
# description: |
#   Builds the finding object every policy package emits. The rule ID, title,
#   severity and remediation all come from the METADATA block of the rule that
#   produced the finding, so the docs catalog and the runtime output share one
#   source of truth.
package lib.result

import data.lib.config

# METADATA
# description: |
#   Turns rule annotations plus a resource name and a detail string into a
#   finding. `msg` is the human-readable line Conftest prints; the other keys
#   end up in Conftest's metadata and feed the SARIF and markdown reports.
finding(annotations, resource, detail) := {
	"msg": sprintf("[%s] %s: %s", [annotations.custom.id, resource, detail]),
	"id": annotations.custom.id,
	"title": annotations.title,
	"severity": annotations.custom.severity,
	"remediation": annotations.custom.remediation,
	"resource": resource,
	"detail": detail,
}

# METADATA
# description: Findings that fail the run (severity is in the configured fail_on list) and are not waived.
failing(violations) := {f |
	some f in violations
	f.severity in config.fail_on
	not data.lib.waivers.waived(f)
}

# METADATA
# description: Findings below the fail threshold that are not waived; reported as warnings.
advisory(violations) := {f |
	some f in violations
	not f.severity in config.fail_on
	not data.lib.waivers.waived(f)
}

# METADATA
# description: One warning per waived finding, so waived issues stay visible in every run.
waived(violations) := {w |
	some f in violations
	some waiver in data.lib.waivers.matching(f)
	w := object.union(f, {
		"msg": sprintf(
			"[%s] %s: waived until %s (owner: %s, reason: %s)",
			[f.id, f.resource, waiver.expires, waiver.owner, waiver.reason],
		),
		"waived": true,
		"waiver_owner": waiver.owner,
		"waiver_expires": waiver.expires,
	})
}
