package ztg.authz_test

import rego.v1

import data.ztg.authz

trusted := {"id": "laptop-alice", "known": true, "trusted": true}

untrusted := {"id": "home-pc", "known": true, "trusted": false}

alice := {"roles": ["assistant-user", "dept-hr", "clearance-confidential"], "department": "hr", "clearance": "confidential", "mfa": false}

eve := {"roles": ["assistant-user", "contractor", "dept-engineering", "clearance-confidential"], "department": "engineering", "clearance": "confidential", "mfa": false}

dana := {"roles": ["assistant-user", "dept-security", "clearance-restricted"], "department": "security", "clearance": "restricted", "mfa": true}

req := {"action": "chat", "model": "mock"}

test_hr_user_on_trusted_device_sees_confidential_hr if {
	d := authz.decision with input as {"user": alice, "device": trusted, "request": req}
	d.allow
	d.max_classification == "confidential"
	d.departments == ["all", "hr"]
}

test_untrusted_device_is_capped_to_internal if {
	d := authz.decision with input as {"user": alice, "device": untrusted, "request": req}
	d.allow
	d.max_classification == "internal"
	"untrusted device: internal documents only" in d.limits
}

test_contractor_capped_even_with_confidential_clearance if {
	d := authz.decision with input as {"user": eve, "device": trusted, "request": req}
	d.max_classification == "internal"
}

test_restricted_needs_mfa if {
	no_mfa := object.union(dana, {"mfa": false})
	d1 := authz.decision with input as {"user": dana, "device": trusted, "request": req}
	d2 := authz.decision with input as {"user": no_mfa, "device": trusted, "request": req}
	d1.max_classification == "restricted"
	d2.max_classification == "confidential"
}

test_missing_role_denied if {
	nobody := object.union(alice, {"roles": ["dept-hr"]})
	d := authz.decision with input as {"user": nobody, "device": trusted, "request": req}
	not d.allow
	"missing role assistant-user" in d.reasons
}

test_unknown_device_denied if {
	d := authz.decision with input as {"user": alice, "device": {"id": null, "known": false, "trusted": false}, "request": req}
	not d.allow
}

test_unapproved_model_denied if {
	d := authz.decision with input as {"user": alice, "device": trusted, "request": {"action": "chat", "model": "gpt-unknown"}}
	not d.allow
}

test_empty_input_denied if {
	d := authz.decision with input as {}
	not d.allow
}
