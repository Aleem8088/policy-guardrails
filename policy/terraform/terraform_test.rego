package terraform_test

import data.terraform

_tags := {"owner": "team-platform", "environment": "prod", "cost-center": "cc-1042"}

_change(type, after) := _change_with(type, after, ["create"], {})

_change_with(type, after, actions, unknown) := {
	"address": sprintf("%s.this", [type]),
	"mode": "managed",
	"type": type,
	"name": "this",
	"change": {"actions": actions, "before": null, "after": after, "after_unknown": unknown},
}

_plan(changes) := {"format_version": "1.2", "resource_changes": changes}

_ids(change) := {f.id | some f in terraform.findings with input as _plan([change])}

_details(change) := {f.detail | some f in terraform.findings with input as _plan([change])}

# Plan handling
test_empty_plan_passes if count(terraform.findings) == 0 with input as _plan([])

test_deletes_are_ignored if {
	change := _change_with("aws_ebs_volume", null, ["delete"], {})
	count(_ids(change)) == 0
}

test_data_sources_are_ignored if {
	change := object.union(_change("aws_ebs_volume", {"encrypted": false}), {"mode": "data"})
	count(_ids(change)) == 0
}

test_updates_are_checked if {
	change := _change_with("aws_ebs_volume", {"encrypted": false}, ["update"], {})
	"TF-AWS-002" in _ids(change)
}

# TF-001
test_missing_tags_flagged if {
	change := _change("azurerm_resource_group", {"name": "rg", "tags": {"owner": "x"}})
	"missing required tags: environment, cost-center" in _details(change)
}

test_null_tags_flagged if "TF-001" in _ids(_change("azurerm_resource_group", {"name": "rg", "tags": null}))

test_tags_all_from_default_tags_pass if {
	not "TF-001" in _ids(_change("aws_s3_bucket", {"bucket": "b", "tags": null, "tags_all": _tags}))
}

test_unknown_tags_are_skipped if {
	change := _change_with("aws_s3_bucket", {"bucket": "b", "tags": {}}, ["create"], {"tags_all": true})
	not "TF-001" in _ids(change)
}

test_untaggable_resource_skipped if not "TF-001" in _ids(_change("aws_s3_bucket_policy", {"policy": "{}"}))

test_required_tags_configurable if {
	change := _change("azurerm_resource_group", {"name": "rg", "tags": {"team": "x"}})
	not "TF-001" in _ids(change) with data.guardrails as {"terraform": {"required_tags": ["team"]}}
}

# TF-AWS-001
_pab := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

test_full_public_access_block_passes if not "TF-AWS-001" in _ids(_change("aws_s3_bucket_public_access_block", _pab))

test_relaxed_public_access_block_fails if {
	change := _change("aws_s3_bucket_public_access_block", object.union(_pab, {"restrict_public_buckets": false}))
	"public access block does not enable restrict_public_buckets" in _details(change)
}

test_public_acl_fails if "TF-AWS-001" in _ids(_change("aws_s3_bucket_acl", {"acl": "public-read-write"}))

test_private_acl_passes if not "TF-AWS-001" in _ids(_change("aws_s3_bucket_acl", {"acl": "private"}))

# TF-AWS-002
test_unencrypted_ebs_fails if "TF-AWS-002" in _ids(_change("aws_ebs_volume", {"encrypted": false}))

test_encryption_unset_fails if "TF-AWS-002" in _ids(_change("aws_db_instance", {"engine": "postgres"}))

test_encrypted_rds_cluster_passes if not "TF-AWS-002" in _ids(_change("aws_rds_cluster", {"storage_encrypted": true}))

test_encrypted_efs_passes if not "TF-AWS-002" in _ids(_change("aws_efs_file_system", {"encrypted": true}))

# TF-AWS-003
_ingress(protocol, from, to, cidrs) := {
	"protocol": protocol, "from_port": from, "to_port": to,
	"cidr_blocks": cidrs, "ipv6_cidr_blocks": [],
}

test_ssh_open_to_world_fails if {
	change := _change("aws_security_group", {"ingress": [_ingress("tcp", 22, 22, ["0.0.0.0/0"])]})
	"ingress allows SSH (port 22) from the internet" in _details(change)
}

test_port_range_covering_rdp_fails if {
	change := _change("aws_security_group", {"ingress": [_ingress("tcp", 3000, 4000, ["0.0.0.0/0"])]})
	"ingress allows RDP (port 3389) from the internet" in _details(change)
}

test_all_traffic_rule_fails if {
	change := _change("aws_security_group_rule", object.union(_ingress("-1", 0, 0, ["0.0.0.0/0"]), {"type": "ingress"}))
	"TF-AWS-003" in _ids(change)
}

test_ipv6_any_fails if {
	rule := object.union(_ingress("tcp", 22, 22, []), {"ipv6_cidr_blocks": ["::/0"]})
	"TF-AWS-003" in _ids(_change("aws_security_group", {"ingress": [rule]}))
}

test_egress_rule_passes if {
	change := _change("aws_security_group_rule", object.union(_ingress("-1", 0, 0, ["0.0.0.0/0"]), {"type": "egress"}))
	not "TF-AWS-003" in _ids(change)
}

test_ssh_from_private_range_passes if {
	not "TF-AWS-003" in _ids(_change("aws_security_group", {"ingress": [_ingress("tcp", 22, 22, ["10.0.0.0/8"])]}))
}

test_https_open_to_world_passes if {
	not "TF-AWS-003" in _ids(_change("aws_security_group", {"ingress": [_ingress("tcp", 443, 443, ["0.0.0.0/0"])]}))
}

test_vpc_ingress_rule_resource_fails if {
	change := _change("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"})
	"TF-AWS-003" in _ids(change)
}

test_vpc_ingress_rule_all_protocols_fails if {
	change := _change("aws_vpc_security_group_ingress_rule", {"ip_protocol": "-1", "cidr_ipv6": "::/0"})
	"TF-AWS-003" in _ids(change)
}

# TF-AWS-004
test_eks_public_without_cidrs_fails if {
	"TF-AWS-004" in _ids(_change("aws_eks_cluster", {"vpc_config": [{"endpoint_public_access": true}]}))
}

test_eks_public_open_cidr_fails if {
	vpc := {"endpoint_public_access": true, "public_access_cidrs": ["0.0.0.0/0"]}
	"TF-AWS-004" in _ids(_change("aws_eks_cluster", {"vpc_config": [vpc]}))
}

test_eks_public_restricted_passes if {
	vpc := {"endpoint_public_access": true, "public_access_cidrs": ["203.0.113.0/24"]}
	not "TF-AWS-004" in _ids(_change("aws_eks_cluster", {"vpc_config": [vpc]}))
}

test_eks_private_passes if {
	vpc := {"endpoint_public_access": false, "endpoint_private_access": true}
	not "TF-AWS-004" in _ids(_change("aws_eks_cluster", {"vpc_config": [vpc]}))
}

# TF-AZ-001 and TF-AZ-002
_storage := {
	"allow_nested_items_to_be_public": false,
	"https_traffic_only_enabled": true,
	"min_tls_version": "TLS1_2",
	"tags": _tags,
}

test_hardened_storage_account_passes if count(_ids(_change("azurerm_storage_account", _storage))) == 0

test_public_nested_items_fail if {
	"TF-AZ-001" in _ids(_change("azurerm_storage_account", object.union(_storage, {"allow_nested_items_to_be_public": true})))
}

test_public_nested_items_default_fails if {
	"TF-AZ-001" in _ids(_change("azurerm_storage_account", json.remove(_storage, ["allow_nested_items_to_be_public"])))
}

test_public_container_fails if {
	"TF-AZ-001" in _ids(_change("azurerm_storage_container", {"container_access_type": "container"}))
}

test_private_container_passes if {
	not "TF-AZ-001" in _ids(_change("azurerm_storage_container", {"container_access_type": "private"}))
}

test_http_allowed_fails if {
	change := _change("azurerm_storage_account", object.union(_storage, {"https_traffic_only_enabled": false}))
	"https_traffic_only_enabled is false" in _details(change)
}

test_old_tls_fails if {
	change := _change("azurerm_storage_account", object.union(_storage, {"min_tls_version": "TLS1_1"}))
	"min_tls_version is \"TLS1_1\"" in _details(change)
}

# TF-AZ-003
_nsg_rule(overrides) := object.union(
	{
		"name": "r",
		"direction": "Inbound",
		"access": "Allow",
		"protocol": "Tcp",
		"source_address_prefix": "*",
		"destination_port_range": "22",
	},
	overrides,
)

test_nsg_ssh_from_any_fails if {
	change := _change("azurerm_network_security_rule", _nsg_rule({}))
	some f in terraform.findings with input as _plan([change])
	f.id == "TF-AZ-003"
	f.resource == "azurerm_network_security_rule.this[r]"
}

test_inline_nsg_rdp_from_internet_fails if {
	rule := _nsg_rule({"destination_port_range": "3389", "source_address_prefix": "Internet"})
	"TF-AZ-003" in _ids(_change("azurerm_network_security_group", {"security_rule": [rule], "tags": _tags}))
}

test_nsg_wildcard_port_fails if "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"destination_port_range": "*"})))

test_nsg_port_list_with_range_fails if {
	rule := _nsg_rule({"destination_port_range": null, "destination_port_ranges": ["443", "20-25"]})
	"TF-AZ-003" in _ids(_change("azurerm_network_security_rule", rule))
}

test_nsg_source_list_fails if {
	rule := _nsg_rule({"source_address_prefix": null, "source_address_prefixes": ["10.0.0.0/8", "0.0.0.0/0"]})
	"TF-AZ-003" in _ids(_change("azurerm_network_security_rule", rule))
}

test_nsg_deny_rule_passes if not "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"access": "Deny"})))

test_nsg_outbound_rule_passes if {
	not "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"direction": "Outbound"})))
}

test_nsg_udp_rule_passes if not "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"protocol": "Udp"})))

test_nsg_private_source_passes if {
	not "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"source_address_prefix": "10.1.0.0/24"})))
}

test_nsg_other_port_passes if {
	not "TF-AZ-003" in _ids(_change("azurerm_network_security_rule", _nsg_rule({"destination_port_range": "8000-8080"})))
}

# TF-AZ-004 and TF-AZ-005
_aks := {"local_account_disabled": true, "private_cluster_enabled": true, "tags": _tags}

test_hardened_aks_passes if count(_ids(_change("azurerm_kubernetes_cluster", _aks))) == 0

test_aks_local_accounts_fail if {
	"TF-AZ-004" in _ids(_change("azurerm_kubernetes_cluster", object.union(_aks, {"local_account_disabled": false})))
}

test_aks_local_accounts_default_fails if {
	"TF-AZ-004" in _ids(_change("azurerm_kubernetes_cluster", json.remove(_aks, ["local_account_disabled"])))
}

test_aks_public_api_fails if {
	"TF-AZ-005" in _ids(_change("azurerm_kubernetes_cluster", object.union(_aks, {"private_cluster_enabled": false})))
}

test_aks_public_api_with_authorized_ranges_passes if {
	after := object.union(_aks, {
		"private_cluster_enabled": false,
		"api_server_access_profile": [{"authorized_ip_ranges": ["203.0.113.0/24"]}],
	})
	not "TF-AZ-005" in _ids(_change("azurerm_kubernetes_cluster", after))
}

# deny / warn wiring
test_critical_finding_is_denied if {
	change := _change("aws_s3_bucket_acl", {"acl": "public-read"})
	some f in terraform.deny with input as _plan([change])
	f.id == "TF-AWS-001"
	f.severity == "critical"
}

test_tag_finding_is_a_warning if {
	change := _change("azurerm_resource_group", {"name": "rg", "tags": {}})
	count(terraform.deny) == 0 with input as _plan([change])
	count(terraform.warn) == 1 with input as _plan([change])
}

test_unknown_tags_without_tags_all_are_skipped if {
	change := _change_with("azurerm_resource_group", {"name": "rg", "tags": {}}, ["create"], {"tags": true})
	not "TF-001" in _ids(change)
}

test_waived_finding_is_reported_as_warning if {
	change := _change("aws_ebs_volume", {"encrypted": false})
	waiver := {"rule": "TF-AWS-002", "resource": "aws_ebs_volume.*", "owner": "team-data", "reason": "migrating to encrypted volume", "expires": "2027-01-31"}
	now := time.parse_rfc3339_ns("2027-01-15T00:00:00Z")
	count(terraform.deny) == 0 with input as _plan([change]) with data.waivers as [waiver] with time.now_ns as now
	some w in terraform.warn with input as _plan([change]) with data.waivers as [waiver] with time.now_ns as now
	w.waived == true
}
