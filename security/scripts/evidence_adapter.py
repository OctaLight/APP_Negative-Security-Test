#!/usr/bin/env python3
"""证据适配器：逐规则证据 JSON（NS-XX.json）→ 平台聚合 bundle。

输出格式严格对齐 gate_decision.py 与 policies/negative.rego 的期望：
  {
    "platform": "android",
    "status": "PASS|FAIL",           # 平台级状态（缺失会导致门禁恒 BLOCK）
    "rules": [ {"id":"NS-01","status":"PASS"}, ... ],   # 必须是对象列表，非字典
    "bundle_valid": true,
    "missing": [], "invalid": []
  }

修复记录（2026-12-09 审查 P0-2）：
  - rules 由 {id: status} 字典改为 [{id, status}] 列表
  - 补齐平台级 status 字段
  - 引用 rule_registry 统一规则清单与状态词表
"""
import argparse, os, json, sys
from pathlib import Path

try:
    from rule_registry import (
        required_rules_for, VALID_STATUSES, CLASSIFICATION_STATUSES,
        STATUS_ALIASES, normalize_status,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from rule_registry import (
        required_rules_for, VALID_STATUSES, CLASSIFICATION_STATUSES,
        STATUS_ALIASES, normalize_status,
    )


def extract_rule_id(filename, data):
    """从证据文件里提取规则 ID，优先用文件内容，回退到文件名。"""
    import re
    for key in ("id", "test_case", "rule_id", "test_id"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    stem = Path(filename).stem
    # 支持 NS-01.json / result-NS-01.json / NS-01-evidence.json
    m = re.search(r"(NS-\d{2}|SEC-\d{3})", stem, re.IGNORECASE)
    return m.group(1).upper() if m else stem


def extract_status(data):
    raw = data.get("status", "UNKNOWN")
    return normalize_status(raw) if raw else "UNKNOWN"


def run(evidence_dir, platform, output, required=None):
    evidence_path = Path(evidence_dir)
    required = required if required is not None else required_rules_for(platform)

    rules = []
    seen = set()
    invalid = []
    if evidence_path.is_dir():
        for fname in sorted(os.listdir(evidence_path)):
            if not fname.endswith(".json"):
                continue
            # 跳过聚合产物，避免自引用
            if fname in ("android.json", "ios.json", "opa_input.json", "summary.json",
                         "gate_decision.json", "policy_decision.json", "evidence_bundle_valid.json"):
                continue
            path = evidence_path / fname
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception as e:
                invalid.append({"file": fname, "error": str(e)})
                continue
            if not isinstance(data, dict):
                invalid.append({"file": fname, "error": "非 JSON 对象"})
                continue
            rid = extract_rule_id(fname, data)
            if rid in seen:
                continue
            seen.add(rid)
            status = extract_status(data)
            entry = {"id": rid, "status": status}
            if data.get("reason"):
                entry["reason"] = data["reason"]
            if data.get("severity"):
                entry["severity"] = data["severity"]
            rules.append(entry)

    missing = [r for r in required if r not in seen]
    # 平台级 status：缺证据或有非法状态时 FAIL（Fail-Closed，绝不默认 PASS）
    status_ok = (
        not missing
        and not invalid
        and all(r["status"] == "PASS" for r in rules)
    )
    bundle = {
        "platform": platform,
        "status": "PASS" if status_ok else "FAIL",
        "rules": rules,
        "bundle_valid": status_ok,
        "missing": missing,
        "invalid": invalid,
        "required_rules": required,
    }
    if output:
        out = Path(output)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=2, ensure_ascii=False)
        print(f"Adapter wrote {out}")
    else:
        print(json.dumps(bundle, indent=2, ensure_ascii=False))
    return 0 if status_ok else 1


def main():
    parser = argparse.ArgumentParser(description="逐规则证据 → 平台聚合 bundle")
    parser.add_argument("--evidence-dir", default="results/evidence")
    parser.add_argument("--platform", choices=["android", "ios"], required=True)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    sys.exit(run(args.evidence_dir, args.platform, args.output))


if __name__ == "__main__":
    main()
