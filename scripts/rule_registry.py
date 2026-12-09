#!/usr/bin/env python3
"""规则注册表（单一数据源 / Single Source of Truth）

集中定义：规则清单、平台归属、检测脚本映射、状态词表、禁止状态。
gate_decision.py / validate_evidence_bundle.py / evidence_adapter.py /
scan.py / 一键脚本 全部引用本模块，避免"新增规则只改了一处、门禁遗漏"。

平台归属（2026-12-09 重构）：
  - COMMON：Android/iOS 通用
  - ANDROID_ONLY：仅 Android（需 APK/manifest）
  - IOS_ONLY：仅 iOS（需 IPA/Info.plist）
  - ADVISORY：需人工/真机/真实业务环境，不参与自动门禁阻断，仅在报告展示

这样 iOS 仅提供 IPA 时不会被要求提交 Android 专属规则证据，
门禁在真实产物下可以收敛为 ALLOW。
"""

# ---- 平台分层 ----
COMMON_RULES = [
    "NS-01", "NS-02", "NS-05", "NS-07", "NS-08", "NS-09",
    "NS-10", "NS-11", "NS-18", "NS-19", "NS-20",
]
ANDROID_ONLY_RULES = [
    "NS-03", "NS-04", "NS-12", "NS-13", "NS-14",
    "NS-15", "NS-16", "NS-17",
]
IOS_ONLY_RULES = ["NS-06", "NS-22", "NS-23", "NS-24", "NS-28"]
# 需人工/真机/真实业务环境：不进入自动门禁必需集
ADVISORY_RULES = ["NS-21", "NS-29", "SEC-012"]

# 全部规则 ID（唯一权威全集，27 条）
ALL_RULES = COMMON_RULES + ANDROID_ONLY_RULES + IOS_ONLY_RULES + ADVISORY_RULES

# 规则 -> 检测脚本
RULE_SCRIPTS = {
    "NS-01": "check_debug_isolation.py", "NS-02": "check_domain_isolation.py",
    "NS-03": "check_deep_link_isolation.py", "NS-04": "check_log_isolation.py",
    "NS-05": "check_encryption_storage.py", "NS-06": "check_ios_file_sharing.py",
    "NS-07": "check_mock_data_removal.py", "NS-08": "check_dart_obfuscation.py",
    "NS-09": "check_binary_integrity.py", "NS-10": "check_dependency_audit.py",
    "NS-11": "check_secret_context.py", "NS-12": "check_network_security.py",
    "NS-13": "check_permission_audit.py", "NS-14": "check_component_exposure.py",
    "NS-15": "check_intent_injection.py", "NS-16": "check_webview_security.py",
    "NS-17": "check_local_data_residue.py", "NS-18": "check_screen_privacy.py",
    "NS-19": "check_artifact_consistency.py", "NS-20": "check_release_inventory.py",
    "NS-21": "check_forbidden_capability.py", "NS-22": "check_ns22_entitlements.py",
    "NS-23": "check_ns23_aasa.py", "NS-24": "check_ns24_custom_url.py",
    "NS-28": "check_ns28_ats_tls.py", "NS-29": "check_ns29_authz_negative.py",
    "SEC-012": "check_release_config.py",
}


def required_rules_for(platform):
    """该平台参与自动门禁的规则（通用 + 平台专属，排除 advisory）。"""
    p = (platform or "").strip().lower()
    if p == "android":
        return sorted(set(COMMON_RULES + ANDROID_ONLY_RULES))
    if p == "ios":
        return sorted(set(COMMON_RULES + IOS_ONLY_RULES))
    # 未指定/多平台：取全部自动规则的并集
    return sorted(set(COMMON_RULES + ANDROID_ONLY_RULES + IOS_ONLY_RULES))


def rules_to_run_for(platform):
    """该平台应执行的全部规则（含 advisory，用于扫描报告）。"""
    return sorted(set(required_rules_for(platform) + ADVISORY_RULES))


def advisory_rules_for(_platform=None):
    return list(ADVISORY_RULES)


def required_rules_for_platforms(platforms):
    result = []
    for p in platforms:
        for rule in required_rules_for(p):
            if rule not in result:
                result.append(rule)
    return result


# ---- 状态词表 ----
VALID_STATUSES = {"PASS", "FAIL", "REVIEW", "SKIP"}
CLASSIFICATION_STATUSES = {"THIRDPARTY", "ALLOWLIST"}
ADVISORY_STATUS = "ADVISORY"
SEVERITY_LABELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "ADVISORY"}

STATUS_ALIASES = {
    "SKIPPED": "SKIP",
    "FRAMEWORK_READY": "REVIEW",
    "UNKNOWN": "REVIEW",
}

# 门禁禁止出现的状态（Fail-Closed）
FORBIDDEN_STATUSES = {"FRAMEWORK_READY", "SKIPPED", "REVIEW", "UNKNOWN", "FAIL"}


def normalize_status(status):
    s = str(status or "").strip().upper()
    return STATUS_ALIASES.get(s, s)


if __name__ == "__main__":
    print(f"ALL_RULES({len(ALL_RULES)})")
    print(f"android required({len(required_rules_for('android'))}): {', '.join(required_rules_for('android'))}")
    print(f"ios required({len(required_rules_for('ios'))}): {', '.join(required_rules_for('ios'))}")
    print(f"advisory({len(ADVISORY_RULES)}): {', '.join(ADVISORY_RULES)}")
