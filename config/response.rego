package seclog.response

import rego.v1

# 仅评估后端核实的身份、受控动作与授权范围。未知动作、缺失证据和无期限的处置一律拒绝。
default allow := false

in_scope if {
    input.abac == true
    input.asset_type in input.rule.target_types
    input.evidence_count > 0
    input.rule.requires_evidence == true
    input.duration_minutes > 0
    input.duration_minutes <= input.rule.max_duration_minutes
    input.authenticated == true
}

allow if {
    in_scope
    input.decision == "execute"
    input.actor == "agent"
    input.action == "rate_limit"
    input.target_kind == "ip"
    input.rule.risk == "low"
    input.rule.auto_execute == true
}

manual if {
    input.action in {"block_ip_short_term", "block_ip"}
    input.target_kind == "ip"
}

manual if {
    input.action == "isolate_account"
    input.target_kind == "account"
}

needs_review if {
    in_scope
    manual
    input.rule.risk == "high"
    input.rule.auto_execute == false
}

allow if {
    needs_review
    input.decision == "request"
    input.actor == "agent"
}

allow if {
    needs_review
    input.decision == "approve"
    input.actor == "reviewer"
    input.approval_bound == true
}
