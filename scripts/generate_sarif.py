#!/usr/bin/env python3
"""SARIF 生成器：把逐规则证据（NS-XX.json）与门禁结果转换为 SARIF 2.1.0。

修复记录（2026-12-09 审查 P1-11）：CI 模板 generate-sarif job 原引用本文件，
但脚本从未存在，导致 README 承诺的 SARIF 交付物无法产出。本脚本补齐该能力。

用法：
    python scripts/generate_sarif.py --results-dir results/ --output results/negative.sarif

输入：results/evidence/NS-XX.json（逐规则证据）与可选的 results/gate_decision.json
输出：SARIF 2.1.0 JSON，可导入 GitHub Code Scanning / DefectDojo。
"""
import argparse
import json
import sys
from pathlib import Path

SARIF_VERSION = "2.1.0"
SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# 规则 ID 到 SARIF ruleId 的规范化映射
SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "FAIL": "error",
    "REVIEW": "warning",
    "PASS": "none",
}


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def collect_evidence(results_dir):
    """从 evidence/ 目录收集所有 NS-XX.json / SEC-XXX.json。"""
    import re
    evidence_dir = Path(results_dir) / "evidence"
    entries = []
    if not evidence_dir.is_dir():
        return entries
    for path in sorted(evidence_dir.glob("*.json")):
        if path.name in ("android.json", "ios.json", "evidence_bundle_valid.json",
                         "gate_decision.json", "policy_decision.json", "opa_input.json"):
            continue
        data = load_json(path)
        if not isinstance(data, dict):
            continue
        rid = data.get("id") or data.get("test_case") or path.stem
        m = re.search(r"(NS-\d{2}|SEC-\d{3})", str(rid), re.IGNORECASE)
        rid = m.group(1).upper() if m else str(rid)
        entries.append({
            "id": rid,
            "status": data.get("status", "UNKNOWN"),
            "severity": data.get("severity"),
            "reason": data.get("reason") or data.get("message") or "",
            "test_name": data.get("test_name") or data.get("testName") or rid,
            "findings": data.get("findings") or [],
        })
    return entries


def build_sarif(entries, gate_decision=None):
    rules = []
    results = []
    seen_rules = set()

    for e in entries:
        rid = e["id"]
        status = str(e["status"]).upper()
        severity = str(e.get("severity") or "").upper()
        level = SEVERITY_TO_LEVEL.get(severity) or SEVERITY_TO_LEVEL.get(status, "warning")

        if rid not in seen_rules:
            seen_rules.add(rid)
            rules.append({
                "id": rid,
                "name": e["test_name"],
                "shortDescription": {"text": e["test_name"]},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["negative-security-test"]},
            })

        # 仅非 PASS 项产出 SARIF result（PASS 项体现在 rules 清单中）
        if status in ("PASS", "ALLOWLIST"):
            continue
        findings = e.get("findings") or []
        message_text = e.get("reason") or f"{rid} 状态={status}"
        locations = []
        for f in findings[:20]:
            if isinstance(f, dict):
                loc = f.get("location") or f.get("file") or f.get("path")
                if loc:
                    locations.append({
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(loc)},
                            "region": {"startLine": int(f.get("line", 1))},
                        }
                    })
        if not locations:
            locations = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "results/evidence/" + rid + ".json"},
                    "region": {"startLine": 1},
                }
            }]

        for loc in locations:
            results.append({
                "ruleId": rid,
                "level": level,
                "message": {"text": str(message_text)},
                "locations": [loc],
                "properties": {"status": status, "severity": severity or status},
            })

    # 门禁整体决策作为一条 info 级结果
    if gate_decision:
        decision = gate_decision.get("decision", "UNKNOWN")
        results.append({
            "ruleId": "RELEASE-GATE",
            "level": "error" if decision == "BLOCK" else "note",
            "message": {"text": f"发布门禁决策: {decision}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "results/gate_decision.json"},
                    "region": {"startLine": 1},
                }
            }],
        })

    return {
        "$schema": SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "APP_Negative-Security-Test",
                    "informationUri": "https://github.com/OctaLight/APP_Negative-Security-Test",
                    "version": "1.0.0",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "generated_by": "scripts/generate_sarif.py",
                "total_rules": len(rules),
                "total_results": len(results),
            },
        }],
    }


def main():
    parser = argparse.ArgumentParser(description="证据 → SARIF 2.1.0 生成器")
    parser.add_argument("--results-dir", default="results", help="结果目录（含 evidence/ 子目录）")
    parser.add_argument("--output", default="results/negative.sarif", help="输出 SARIF 路径")
    args = parser.parse_args()

    entries = collect_evidence(args.results_dir)
    gate = load_json(Path(args.results_dir) / "gate_decision.json")
    sarif = build_sarif(entries, gate)

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)

    print(f"[SARIF] 已生成 {out} — {len(sarif['runs'][0]['tool']['driver']['rules'])} 条规则, "
          f"{len(sarif['runs'][0]['results'])} 条结果")
    return 0


if __name__ == "__main__":
    sys.exit(main())
