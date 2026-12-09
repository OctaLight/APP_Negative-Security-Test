package release
import rego.v1
default allow = false

# =============================================================================
# 发布门禁 OPA 策略（Policy-as-Code, Fail-Closed 默认拒绝）
# 修复记录 2026-12-09：
#   - input.allowlist 由 gate_decision.py --allowlist 注入（缺失时安全默认拒绝）
#   - 统一状态词表：新增 SKIP 到禁止集合
#   - 抽出 rule_accepted 统一 PASS / ALLOWLIST / 白名单 THIRDPARTY 的放行语义
# =============================================================================

# 单条规则是否被门禁接受：
#   - PASS：直接接受
#   - ALLOWLIST：已审计通过的第三方字符串，接受
#   - THIRDPARTY：仅当 id 在 allowlist 中时接受（需审计记录）
#   - 其余（FAIL/REVIEW/SKIP/UNKNOWN/...）：一律拒绝
rule_accepted(rule) if {
  rule.status == "PASS"
}
rule_accepted(rule) if {
  rule.status == "ALLOWLIST"
}
rule_accepted(rule) if {
  rule.status == "THIRDPARTY"
  object.get(input, "allowlist", {})[rule.id]
}

# Fail-Closed: 只有全部规则被接受、无禁止状态、证据完整才允许
allow {
  not block_if_platform_failed
  not block_if_forbidden_status
  not block_if_rule_failed
  evidence_complete
  every platform in input.platforms {
    input.evidence[platform].status == "PASS"
    count(input.evidence[platform].rules) == count(input.required_rules[platform])
    every rule in input.evidence[platform].rules {
      rule_accepted(rule)
    }
  }
}

block_if_platform_failed {
  some platform in input.platforms
  input.evidence[platform].status == "FAIL"
}

block_if_forbidden_status {
  some platform in input.platforms
  some rule in input.evidence[platform].rules
  # 禁止状态：历史别名 + 当前词表中的 REVIEW/SKIP 一律阻断（Fail-Closed）。
  # 人工复核处理完成后须写回 PASS 才可 ALLOW。
  forbidden := {"FRAMEWORK_READY", "SKIPPED", "REVIEW", "SKIP", "UNKNOWN", "FAIL"}
  forbidden[rule.status]
}

# 非 PASS 规则默认阻断；例外见 rule_accepted（ALLOWLIST / 白名单内 THIRDPARTY）。
block_if_rule_failed {
  some platform in input.platforms
  some rule in input.evidence[platform].rules
  not rule_accepted(rule)
}

evidence_complete {
  every platform in input.platforms {
    every required in input.required_rules[platform] {
      some rule in input.evidence[platform].rules
      rule.id == required
      rule_accepted(rule)
    }
    count(input.evidence[platform].rules) == count(input.required_rules[platform])
  }
}

release_decision := "ALLOW" if { allow }
release_decision := "BLOCK" if { not allow }

# Severity vocabulary for manual review / reporting (not blocking logic)
# Critical: must block; High: must block; Medium: block unless reviewed; Low: record; Informational: record
