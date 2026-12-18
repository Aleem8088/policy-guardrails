package lib.waivers_test

import data.kubernetes
import data.lib.waivers

# Tests pin "now" to 2027-01-15T12:00:00Z.
_now := time.parse_rfc3339_ns("2027-01-15T12:00:00Z")

_finding := {"id": "K8S-006", "resource": "Deployment/shop/legacy-web", "severity": "medium"}

_waiver := {
	"rule": "K8S-006",
	"resource": "Deployment/shop/legacy-*",
	"owner": "team-orders",
	"reason": "No health endpoint yet; SHOP-142",
	"expires": "2027-02-28",
}

test_active_waiver_applies if {
	waivers.waived(_finding) with data.waivers as [_waiver] with time.now_ns as _now
}

test_waiver_applies_through_its_expiry_day if {
	waiver := object.union(_waiver, {"expires": "2027-01-15"})
	waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_expired_waiver_stops_applying if {
	waiver := object.union(_waiver, {"expires": "2027-01-14"})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
	count(waivers.expired) == 1 with data.waivers as [waiver] with time.now_ns as _now
}

test_waiver_for_other_rule_does_not_apply if {
	waiver := object.union(_waiver, {"rule": "K8S-005"})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_waiver_resource_glob_must_match if {
	waiver := object.union(_waiver, {"resource": "Deployment/payments/*"})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_waiver_without_resource_matches_everything if {
	waiver := json.remove(_waiver, ["resource"])
	waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_timestamp_form_of_date_is_accepted if {
	waiver := object.union(_waiver, {"expires": "2027-02-28T00:00:00Z"})
	waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_waiver_missing_owner_is_invalid if {
	waiver := json.remove(_waiver, ["owner"])
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
	some entry in waivers.invalid with data.waivers as [waiver] with time.now_ns as _now
	entry.problems == {"missing or empty field \"owner\""}
}

test_blank_reason_is_invalid if {
	waiver := object.union(_waiver, {"reason": "  "})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_unparseable_date_is_invalid if {
	waiver := object.union(_waiver, {"expires": "2027-02-30"})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
	some entry in waivers.invalid with data.waivers as [waiver] with time.now_ns as _now
	"expires must be a real date in YYYY-MM-DD format" in entry.problems
}

test_waiver_too_far_out_is_invalid if {
	waiver := object.union(_waiver, {"expires": "2099-12-31"})
	not waivers.waived(_finding) with data.waivers as [waiver] with time.now_ns as _now
}

test_max_days_is_configurable if {
	waiver := object.union(_waiver, {"expires": "2027-02-28"})
	not waivers.waived(_finding) with data.waivers as [waiver]
		with time.now_ns as _now
		with data.guardrails as {"waivers": {"max_days": 30}}
}

test_no_waiver_file_means_nothing_waived if {
	not waivers.waived(_finding) with time.now_ns as _now
	waivers.report == {"active": set(), "expired": set(), "invalid": set()} with time.now_ns as _now
}

# End to end through a policy package: the waived finding leaves deny and
# shows up in warn with the owner and expiry; an expired waiver changes nothing.
_legacy := {
	"kind": "Deployment",
	"metadata": {"name": "legacy-web", "namespace": "shop", "labels": {"app.kubernetes.io/name": "legacy-web", "owner": "team-orders"}},
	"spec": {"template": {"spec": {
		"securityContext": {"runAsNonRoot": true},
		"containers": [{
			"name": "web",
			"image": "ghcr.io/aleem8088/legacy-web:2.3.1",
			"securityContext": {"readOnlyRootFilesystem": true},
			"resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}},
		}],
	}}},
}

test_waived_finding_moves_from_deny_to_warn if {
	count(kubernetes.deny) == 1 with input as _legacy
	count(kubernetes.deny) == 0 with input as _legacy with data.waivers as [_waiver] with time.now_ns as _now
	some w in kubernetes.warn with input as _legacy with data.waivers as [_waiver] with time.now_ns as _now
	w.waived == true
	w.waiver_owner == "team-orders"
	w.msg == "[K8S-006] Deployment/shop/legacy-web: waived until 2027-02-28 (owner: team-orders, reason: No health endpoint yet; SHOP-142)"
}

test_expired_waiver_keeps_deny if {
	waiver := object.union(_waiver, {"expires": "2027-01-01"})
	count(kubernetes.deny) == 1 with input as _legacy with data.waivers as [waiver] with time.now_ns as _now
	count(kubernetes.warn) == 0 with input as _legacy with data.waivers as [waiver] with time.now_ns as _now
}
