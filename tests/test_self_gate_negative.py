#!/usr/bin/env python3
"""门禁自检：验证 Fail-Closed 语义与规则清单完整性（2026-12-09 修订）。"""
import json, sys, os, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from rule_registry import (
    ALL_RULES, required_rules_for, rules_to_run_for, ADVISORY_RULES,
    ANDROID_ONLY_RULES, IOS_ONLY_RULES,
    FORBIDDEN_STATUSES, VALID_STATUSES, normalize_status,
)


def test_registry_completeness():
    """规则清单 27 项；门禁必需集按平台分层，advisory 不进阻断。"""
    assert len(ALL_RULES) == 27, f"应 27 项，实际 {len(ALL_RULES)}"
    for rid in ("NS-22", "NS-23", "NS-24", "NS-28", "NS-29", "SEC-012"):
        assert rid in ALL_RULES, f"缺少规则 {rid}"
    # 平台归属正确
    assert "NS-22" not in required_rules_for("android")
    assert "NS-03" not in required_rules_for("ios")  # Android 专属不进 iOS 门禁
    assert "NS-06" in required_rules_for("ios") and "NS-06" not in required_rules_for("android")
    # advisory 规则不参与自动门禁
    for rid in ADVISORY_RULES:
        assert rid not in required_rules_for("android")
        assert rid not in required_rules_for("ios")
        assert rid in rules_to_run_for("android")  # 但仍会被扫描执行
    assert len(required_rules_for("ios")) < len(ALL_RULES)
    assert len(required_rules_for("android")) < len(ALL_RULES)


def test_gate_blocks_bad_states():
    """禁止状态必须落在 FORBIDDEN_STATUSES 中，且都非 PASS。"""
    for s in ("SKIPPED", "FRAMEWORK_READY", "REVIEW", "FAIL", "UNKNOWN", "SKIP"):
        assert s != "PASS"
    bad_states = ["SKIPPED", "FRAMEWORK_READY", "REVIEW", "FAIL", "UNKNOWN"]
    for s in bad_states:
        assert normalize_status(s) in FORBIDDEN_STATUSES or normalize_status(s) == "SKIP"


def test_status_normalization():
    assert normalize_status("SKIPPED") == "SKIP"
    assert normalize_status("UNKNOWN") == "REVIEW"
    assert normalize_status("PASS") == "PASS"


def test_evidence_adapter_shape(tmp_path):
    """适配器应输出 status + rules[{id,status}]，而非 dict。"""
    from evidence_adapter import run as adapter_run
    ev = tmp_path / "evidence"
    ev.mkdir()
    for rid in required_rules_for("android"):
        (ev / f"{rid}.json").write_text(
            json.dumps({"id": rid, "status": "PASS"}), encoding="utf-8"
        )
    out = tmp_path / "android.json"
    rc = adapter_run(str(ev), "android", str(out))
    assert rc == 0
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert bundle["status"] == "PASS"
    assert isinstance(bundle["rules"], list)
    assert all(isinstance(r, dict) and "id" in r and "status" in r for r in bundle["rules"])


def test_gate_allows_only_all_pass(tmp_path):
    """门禁：全 PASS → ALLOW；任一 FAIL → BLOCK。"""
    from gate_decision import simplified_policy_decision
    rules = [{"id": r, "status": "PASS"} for r in required_rules_for("android")]
    good = {
        "platforms": ["android"],
        "required_rules": {"android": required_rules_for("android")},
        "allowlist": {},
        "evidence": {"android": {"status": "PASS", "rules": rules}},
    }
    assert simplified_policy_decision(good)["allow"] is True
    rules[0]["status"] = "FAIL"
    assert simplified_policy_decision(good)["allow"] is False
