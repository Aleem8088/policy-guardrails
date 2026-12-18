# METADATA
# title: Terraform plan guardrails (Azure and AWS)
# description: |
#   Runs against the JSON from `terraform show -json <planfile>`. Only
#   resources that the plan creates or updates are checked, using their planned
#   `after` values. Values Terraform does not know until apply (after_unknown)
#   are skipped rather than guessed, except where the provider default is the
#   unsafe option.
package terraform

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

# Resources the plan will create or change. Deletes and no-ops are ignored.
changes contains change if {
	some change in input.resource_changes
	change.mode == "managed"
	some action in change.change.actions
	action in {"create", "update"}
}

_resources(type) := {change | some change in changes; change.type == type}

_after(change) := object.get(change.change, "after", {})

_internet_sources := {"*", "0.0.0.0", "0.0.0.0/0", "::/0", "internet", "any"}

_admin_ports := {22: "SSH", 3389: "RDP"}

# Inclusive numeric range check for AWS from_port/to_port. Protocol "-1"
# means all traffic, whatever the ports say.
_aws_rule_exposes(rule, _) if rule.protocol == "-1"

_aws_rule_exposes(rule, port) if {
	lower(rule.protocol) in {"tcp", "6"}
	rule.from_port <= port
	port <= rule.to_port
}

_aws_open_to_internet(rule) if {
	some cidr in array.concat(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	cidr in {"0.0.0.0/0", "::/0"}
}

# Azure port specs are "*", a single port, or "low-high".
_azure_port_matches("*", _) := true

_azure_port_matches(spec, port) if {
	regex.match(`^\d+$`, spec)
	to_number(spec) == port
}

_azure_port_matches(spec, port) if {
	regex.match(`^\d+-\d+$`, spec)
	bounds := split(spec, "-")
	to_number(bounds[0]) <= port
	port <= to_number(bounds[1])
}

_azure_rule_ports(rule) := array.concat(
	[rule.destination_port_range | is_string(rule.destination_port_range)],
	object.get(rule, "destination_port_ranges", []),
)

_azure_rule_sources(rule) := array.concat(
	[rule.source_address_prefix | is_string(rule.source_address_prefix)],
	object.get(rule, "source_address_prefixes", []),
)

_azure_rule_exposes(rule, port) if {
	lower(rule.direction) == "inbound"
	lower(rule.access) == "allow"
	lower(rule.protocol) in {"tcp", "*"}
	some spec in _azure_rule_ports(rule)
	_azure_port_matches(spec, port)
	some source in _azure_rule_sources(rule)
	lower(source) in _internet_sources
}

# Inline and standalone Azure NSG rules, with the address to report.
_azure_nsg_rules contains [change.address, rule] if {
	some change in _resources("azurerm_network_security_rule")
	rule := _after(change)
}

_azure_nsg_rules contains [change.address, rule] if {
	some change in _resources("azurerm_network_security_group")
	some rule in object.get(_after(change), "security_rule", [])
}

# Inline and standalone AWS security group ingress rules.
_aws_ingress_rules contains [change.address, rule] if {
	some change in _resources("aws_security_group")
	some rule in object.get(_after(change), "ingress", [])
}

_aws_ingress_rules contains [change.address, rule] if {
	some change in _resources("aws_security_group_rule")
	rule := _after(change)
	rule.type == "ingress"
}

_aws_ingress_rules contains [change.address, rule] if {
	some change in _resources("aws_vpc_security_group_ingress_rule")
	after := _after(change)
	rule := {
		"protocol": after.ip_protocol,
		"from_port": object.get(after, "from_port", 0),
		"to_port": object.get(after, "to_port", 65535),
		"cidr_blocks": [after.cidr_ipv4 | is_string(after.cidr_ipv4)],
		"ipv6_cidr_blocks": [after.cidr_ipv6 | is_string(after.cidr_ipv6)],
	}
}

# Tags: AWS exposes provider default_tags through tags_all, so prefer it.
_effective_tags(after) := after.tags_all if is_object(after.tags_all)

_effective_tags(after) := after.tags if {
	not is_object(object.get(after, "tags_all", null))
	is_object(after.tags)
}

_effective_tags(after) := {} if {
	not is_object(object.get(after, "tags_all", null))
	"tags" in object.keys(after)
	after.tags == null
}

_tags_unknown(change) if change.change.after_unknown.tags_all == true

_tags_unknown(change) if change.change.after_unknown.tags == true

# METADATA
# title: Required tags must be present
# description: Untagged resources have no owner to page and no cost center to bill.
# custom:
#   id: TF-001
#   severity: low
#   remediation: Add the tags in guardrails.terraform.required_tags, ideally once via provider default_tags.
findings contains result.finding(rego.metadata.rule(), change.address, msg) if {
	some change in changes
	not _tags_unknown(change)
	tags := _effective_tags(_after(change))
	missing := [tag | some tag in config.required_tags; not tags[tag]]
	count(missing) > 0
	msg := sprintf("missing required tags: %s", [concat(", ", missing)])
}

# METADATA
# title: S3 buckets must not be public
# description: A public bucket ACL or a relaxed public access block is the most common way data ends up on the internet.
# custom:
#   id: TF-AWS-001
#   severity: critical
#   remediation: Set all four aws_s3_bucket_public_access_block flags to true and use private ACLs (or disable ACLs entirely).
findings contains result.finding(rego.metadata.rule(), address, msg) if {
	some [address, msg] in _s3_public
}

_s3_public contains [change.address, msg] if {
	some change in _resources("aws_s3_bucket_public_access_block")
	after := _after(change)
	relaxed := [flag |
		some flag in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
		object.get(after, flag, false) != true
	]
	count(relaxed) > 0
	msg := sprintf("public access block does not enable %s", [concat(", ", relaxed)])
}

_s3_public contains [change.address, msg] if {
	some change in _resources("aws_s3_bucket_acl")
	acl := _after(change).acl
	acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("bucket ACL is %q", [acl])
}

# METADATA
# title: AWS storage must be encrypted at rest
# description: EBS volumes, RDS instances and clusters, and EFS file systems are not encrypted unless you ask for it.
# custom:
#   id: TF-AWS-002
#   severity: high
#   remediation: Set encrypted = true (EBS, EFS) or storage_encrypted = true (RDS), preferably with a customer-managed KMS key.
findings contains result.finding(rego.metadata.rule(), change.address, msg) if {
	some type, attribute in {
		"aws_ebs_volume": "encrypted",
		"aws_efs_file_system": "encrypted",
		"aws_db_instance": "storage_encrypted",
		"aws_rds_cluster": "storage_encrypted",
	}
	some change in _resources(type)
	object.get(_after(change), attribute, false) != true
	msg := sprintf("%s is not true", [attribute])
}

# METADATA
# title: SSH and RDP must not be open to the internet (AWS)
# description: Admin ports open to 0.0.0.0/0 are scanned within minutes of going live.
# custom:
#   id: TF-AWS-003
#   severity: critical
#   remediation: Restrict the source CIDR to a bastion or VPN range, or use SSM Session Manager and drop the ingress rule.
findings contains result.finding(rego.metadata.rule(), address, msg) if {
	some [address, rule] in _aws_ingress_rules
	_aws_open_to_internet(rule)
	some port, name in _admin_ports
	_aws_rule_exposes(rule, port)
	msg := sprintf("ingress allows %s (port %d) from the internet", [name, port])
}

# METADATA
# title: EKS API endpoint must not be open to the internet
# description: A public EKS endpoint with no CIDR allowlist leaves the control plane one leaked credential away from anyone.
# custom:
#   id: TF-AWS-004
#   severity: high
#   remediation: Set vpc_config.endpoint_public_access = false, or limit public_access_cidrs to known ranges.
findings contains result.finding(rego.metadata.rule(), change.address, "public API endpoint is reachable from 0.0.0.0/0") if {
	some change in _resources("aws_eks_cluster")
	some vpc in _after(change).vpc_config
	object.get(vpc, "endpoint_public_access", true) == true
	cidrs := object.get(vpc, "public_access_cidrs", [])

	# The provider default for public_access_cidrs is 0.0.0.0/0.
	_eks_cidrs_open(cidrs)
}

_eks_cidrs_open(cidrs) if count(cidrs) == 0

_eks_cidrs_open(cidrs) if "0.0.0.0/0" in cidrs

# METADATA
# title: Azure storage must not allow public blob access
# description: allow_nested_items_to_be_public lets any container be switched to anonymous read.
# custom:
#   id: TF-AZ-001
#   severity: critical
#   remediation: Set allow_nested_items_to_be_public = false on the storage account and keep container_access_type = "private".
findings contains result.finding(rego.metadata.rule(), address, msg) if {
	some [address, msg] in _azure_storage_public
}

_azure_storage_public contains [change.address, "allow_nested_items_to_be_public is not false"] if {
	some change in _resources("azurerm_storage_account")
	object.get(_after(change), "allow_nested_items_to_be_public", true) != false
}

_azure_storage_public contains [change.address, msg] if {
	some change in _resources("azurerm_storage_container")
	access := object.get(_after(change), "container_access_type", "private")
	access != "private"
	msg := sprintf("container_access_type is %q", [access])
}

# METADATA
# title: Azure storage must enforce encryption in transit
# description: Storage accounts that accept plain HTTP or TLS below 1.2 leak data and keys on the wire.
# custom:
#   id: TF-AZ-002
#   severity: high
#   remediation: Set https_traffic_only_enabled = true and min_tls_version = "TLS1_2".
findings contains result.finding(rego.metadata.rule(), change.address, problem) if {
	some change in _resources("azurerm_storage_account")
	some problem in _azure_storage_transport_problems(_after(change))
}

_azure_storage_transport_problems(after) := array.concat(
	["https_traffic_only_enabled is false" | after.https_traffic_only_enabled == false],
	[p |
		tls := object.get(after, "min_tls_version", "TLS1_2")
		not tls in {"TLS1_2", "TLS1_3"}
		p := sprintf("min_tls_version is %q", [tls])
	],
)

# METADATA
# title: SSH and RDP must not be open to the internet (Azure)
# description: An NSG rule allowing 22 or 3389 from * or Internet exposes VMs to constant brute-force attempts.
# custom:
#   id: TF-AZ-003
#   severity: critical
#   remediation: Restrict source_address_prefix to a known range, or use Azure Bastion / just-in-time access instead.
findings contains result.finding(rego.metadata.rule(), sprintf("%s[%s]", [address, rule.name]), msg) if {
	some [address, rule] in _azure_nsg_rules
	some port, name in _admin_ports
	_azure_rule_exposes(rule, port)
	msg := sprintf("NSG rule allows %s (port %d) from the internet", [name, port])
}

# METADATA
# title: AKS local accounts must be disabled
# description: Local accounts give a static cluster-admin kubeconfig that bypasses Entra ID, Conditional Access and audit.
# custom:
#   id: TF-AZ-004
#   severity: high
#   remediation: Set local_account_disabled = true and use Entra ID integration with Azure RBAC.
findings contains result.finding(rego.metadata.rule(), change.address, "local_account_disabled is not true") if {
	some change in _resources("azurerm_kubernetes_cluster")
	object.get(_after(change), "local_account_disabled", false) != true
}

# METADATA
# title: AKS API server must not be open to the internet
# description: A public AKS API server without authorized IP ranges accepts connections from anywhere.
# custom:
#   id: TF-AZ-005
#   severity: high
#   remediation: Set private_cluster_enabled = true, or set api_server_access_profile.authorized_ip_ranges.
findings contains result.finding(rego.metadata.rule(), change.address, "API server is public and has no authorized_ip_ranges") if {
	some change in _resources("azurerm_kubernetes_cluster")
	after := _after(change)
	object.get(after, "private_cluster_enabled", false) != true
	count(_aks_authorized_ranges(after)) == 0
}

_aks_authorized_ranges(after) := [cidr |
	some profile in object.get(after, "api_server_access_profile", [])
	some cidr in object.get(profile, "authorized_ip_ranges", [])
]
