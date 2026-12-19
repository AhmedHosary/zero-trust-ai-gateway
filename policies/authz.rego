# Access policy for the AI assistant. Default: deny.
#
# The gateway sends: input.user (roles, department, clearance, mfa), input.device (trusted?),
# input.request (action, model). The decision says whether the user may ask at all, and the
# highest document classification and the departments the search may read for them.
package ztg.authz

import rego.v1

levels := ["public", "internal", "confidential", "restricted"]

level_of(name) := i if levels[i] == name

allowed_models := {"mock", "llama3.2:1b", "qwen2.5:0.5b"}

user := input.user

# --- may this user call the assistant at all? -------------------------------------------------

deny_reasons contains "missing role assistant-user" if not "assistant-user" in user.roles

deny_reasons contains "account is suspended" if "suspended" in user.roles

deny_reasons contains "model is not approved" if not input.request.model in allowed_models

deny_reasons contains "action is not allowed" if input.request.action != "chat"

deny_reasons contains "unknown device" if not input.device.known

# --- how much may they see? ---------------------------------------------------------------------

default clearance_level := 0

clearance_level := level_of(user.clearance)

caps contains clearance_level

# Contractors never see beyond internal documents.
caps contains 1 if "contractor" in user.roles

limits contains "contractor: internal documents only" if "contractor" in user.roles

# An unmanaged or unpatched device gets internal documents at most.
caps contains 1 if not input.device.trusted

limits contains "untrusted device: internal documents only" if not input.device.trusted

# Restricted documents require multi-factor authentication.
caps contains 2 if not user.mfa

limits contains "no MFA: restricted documents hidden" if {
	not user.mfa
	clearance_level >= 3
}

max_level := min(caps)

departments contains "all"

departments contains user.department if is_string(user.department)

# --- the decision the gateway reads -------------------------------------------------------------

allow if count(deny_reasons) == 0

default allow := false

decision := {
	"allow": allow,
	"reasons": sort(deny_reasons),
	"max_classification": levels[max_level],
	"departments": sort(departments),
	"limits": sort(limits),
}
