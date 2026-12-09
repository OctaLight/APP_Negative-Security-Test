#!/usr/bin/env python3
"""规则注册表（单一数据源 / Single Source of Truth）

集中定义：规则清单、平台归属、状态词表、禁止状态。
gate_decision.py / validate_evidence_bundle.py / evidence_adapter.py / 一键脚本 全部引用本模块，
避免"新增规则只改了一处、门禁遗漏"的集成断层（2026-12-09 审查 P0-1 修复）。

规则总数：27 条
  - 核心/扩展 NS-01 ~ NS-21（21 条）
  - iOS 专项 NS-22 / NS-23 / NS-24 / NS-28 / NS-29（5 条）
  - 构建配置 SEC-012（1 条）
"""

# 全部规则 ID（唯一权威列表）
ALL_RULES = (
    [f"NS-{i:02d}" for i in range(1, 22)]          # NS-01 ~ NS-21
    + ["NS-22", "NS-23", "NS-24", "NS-28", "NS-29"]  # iOS 专项
    + ["SEC-012"]                                   # 构建配置
)

# iOS 专项规则（仅在 ios 平台必需）
IOS_ONLY_RULES = ["NS-22", "NS-23", "NS-24", "NS-28", "NS-29"]

# 非 iOS 平台（android）必需规则
_ANDROID_RULES = [r for r in ALL_RULES if r not in IOS_ONLY_RULES]


def required_rules_for(platform):
    """返回指定平台的必需规则列表。
    - android：核心 + SEC-012（不含 iOS 专项）
    - ios：全部 27 条
    - 其他/多平台：宽松合并（取全部）
    """
    p = (platform or "").strip().lower()
    if p == "android":
        return list(_ANDROID_RULES)
    if p == "ios":
        return list(ALL_RULES)
    return list(ALL_RULES)


def required_rules_for_platforms(platforms):
    """多平台并集，供不区分平台的校验器使用。"""
    result = []
    for p in platforms:
        for rule in required_rules_for(p):
            if rule not in result:
                result.append(rule)
    return result


# 统一状态词表：全仓库只使用这 4 种主状态 + 分类状态
VALID_STATUSES = {"PASS", "FAIL", "REVIEW", "SKIP"}
CLASSIFICATION_STATUSES = {"THIRDPARTY", "ALLOWLIST"}
SEVERITY_LABELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

# 兼容别名：历史 SKIPPED -> SKIP（统一到 SKIP，避免绕过禁止集合）
STATUS_ALIASES = {
    "SKIPPED": "SKIP",
    "FRAMEWORK_READY": "REVIEW",
    "UNKNOWN": "REVIEW",
}


def normalize_status(status):
    """把历史/别名状态归一化为当前词表。"""
    s = str(status or "").strip().upper()
    return STATUS_ALIASES.get(s, s)


# OPA / fallback 门禁禁止出现的状态（Fail-Closed）
FORBIDDEN_STATUSES = {"FRAMEWORK_READY", "SKIPPED", "REVIEW", "UNKNOWN", "FAIL"}
# 注：REVIEW/SKIP 在门禁层一律阻断；需人工处理后写入 PASS 才可 ALLOW。


if __name__ == "__main__":
    print("ALL_RULES(%d): %s" % (len(ALL_RULES), ", ".join(ALL_RULES)))
    print("android(%d): %s" % (len(required_rules_for("android")), ", ".join(required_rules_for("android"))))
    print("ios(%d): %s" % (len(required_rules_for("ios")), ", ".join(required_rules_for("ios"))))
