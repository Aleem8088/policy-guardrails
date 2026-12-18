# METADATA
# title: Waivers
# description: |
#   Time-boxed exceptions. A waiver lives in a data file under the top-level
#   `waivers` key and names a rule ID, an optional resource glob, an owner, a
#   reason and an `expires` date (YYYY-MM-DD, UTC). The waiver applies up to
#   and including that day. Once the date has passed it stops applying and the
#   finding fails the run again. Malformed waivers never apply.
package lib.waivers

import data.lib.config

_day_ns := ((24 * 60) * 60) * 1000000000

_required_fields := ["rule", "owner", "reason", "expires"]

default _all := []

_all := data.waivers

_filled(waiver, field) if {
	value := object.get(waiver, field, "")
	is_string(value)
	trim_space(value) != ""
}

# A plain date is the expected format. YAML loaders that turn an unquoted date
# into a timestamp produce the second form, so accept that too.
_expiry_ns(expires) := time.parse_ns("2006-01-02", expires) + _day_ns if {
	regex.match(`^\d{4}-\d{2}-\d{2}$`, expires)
}

_expiry_ns(expires) := time.parse_ns("2006-01-02", substring(expires, 0, 10)) + _day_ns if {
	regex.match(`^\d{4}-\d{2}-\d{2}T00:00:00Z$`, expires)
}

_problems contains [i, sprintf("missing or empty field %q", [field])] if {
	some i, waiver in _all
	some field in _required_fields
	not _filled(waiver, field)
}

_problems contains [i, "expires must be a real date in YYYY-MM-DD format"] if {
	some i, waiver in _all
	_filled(waiver, "expires")
	not _expiry_ns(waiver.expires)
}

_problems contains [i, sprintf("expires more than %d days from today", [config.waiver_max_days])] if {
	some i, waiver in _all
	expiry := _expiry_ns(waiver.expires)
	expiry > time.now_ns() + ((config.waiver_max_days + 1) * _day_ns)
}

_invalid_indexes contains i if {
	some problem in _problems
	i := problem[0]
}

# METADATA
# description: Well-formed waivers whose expiry day has not passed yet.
active contains waiver if {
	some i, waiver in _all
	not i in _invalid_indexes
	time.now_ns() < _expiry_ns(waiver.expires)
}

# METADATA
# description: Well-formed waivers whose expiry day is in the past. They no longer apply.
expired contains waiver if {
	some i, waiver in _all
	not i in _invalid_indexes
	time.now_ns() >= _expiry_ns(waiver.expires)
}

# METADATA
# description: Waivers that are ignored because they are malformed, with the reasons.
invalid contains {"waiver": _all[i], "problems": problems} if {
	some i in _invalid_indexes
	problems := {problem[1] | some problem in _problems; problem[0] == i}
}

# METADATA
# description: Active waivers that cover a finding. `resource` is a glob (no separators, so * spans / . and :) and defaults to "*".
matching(finding) := {waiver |
	some waiver in active
	waiver.rule == finding.id
	glob.match(object.get(waiver, "resource", "*"), null, finding.resource)
}

# METADATA
# description: True when at least one active waiver covers the finding.
waived(finding) if count(matching(finding)) > 0

# METADATA
# description: Summary used by `guardrails waivers` to audit the waiver file.
report := {
	"active": active,
	"expired": expired,
	"invalid": invalid,
}
