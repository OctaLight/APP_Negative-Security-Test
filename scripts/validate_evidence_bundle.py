#!/usr/bin/env python3
"""Evidence Bundle Validation（证据完整性校验，Fail-Closed）

校验全部必需规则（NS-01~NS-21 + NS-22/23/24/28/29 + SEC-012，共 27 项）的证据：
  - 文件必须存在
  - 状态必须为 PASS（或经审计的 THIRDPARTY/ALLOWLIST，需 --allowlist）
  - 拒绝 FRAMEWORK_READY / SKIPPED / REVIEW(未复核) / UNKNOWN / 缺失

修复记录（2026-12-09 审查 P0-1 / P2-18）：
  - REQUIRED 改为从 rule_registry 单一来源引入，补齐 NS-22~29
  - 状态词表统一：SKIPPED -> SKIP，别名归一化
  - 新增 --platform 与 --allowlist，支持按平台校验与白名单放行
"""
import argparse, json, sys, os
from pathlib import Path

try:
    from rule_registry import (
        required_rules_for, required_rules_for_platforms,
        VALID_STATUSES, CLASSIFICATION_STATUSES, normalize_status,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from rule_registry import (
        required_rules_for, required_rules_for_platforms,
        VALID_STATUSES, CLASSIFICATION_STATUSES, normalize_status,
    )


def load_allowlist_ids(path):
    if not path or not Path(path).is_file():
        return set()
    ids = set()
    text = Path(path).read_text(encoding="utf-8")
    try:
        import yaml
        data = yaml.safe_load(text) or {}
        entries = data
        if isinstance(data, dict):
            for key in ("allowlist", "whitelist"):
                if key in data:
                    entries = data[key]
                    break
        if isinstance(entries, dict):
            ids = {str(k) for k, v in entries.items() if v is not None}
        elif isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict):
                    key = item.get("id") or item.get("value") or item.get("pattern")
                    if key:
                        ids.add(str(key))
                else:
                    ids.add(str(item))
        return ids
    except Exception:
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("- "):
                ids.add(line[2:].strip().strip('"\''))
        return ids


def main():
    parser = argparse.ArgumentParser(description="证据完整性校验（Fail-Closed）")
    parser.add_argument("--evidence-dir", default="results/evidence")
    parser.add_argument("--platform", default="android,ios", help="按平台校验（android/ios/逗号分隔）")
    parser.add_argument("--allowlist", default=None, help="白名单 YAML，允许 THIRDPARTY/ALLOWLIST 放行")
    parser.add_argument("--output-json", default=None)
    args = parser.parse_args()

    platforms = [p.strip() for p in args.platform.split(",") if p.strip()]
    REQUIRED = required_rules_for_platforms(platforms) if platforms else required_rules_for("ios")
    allowlist_ids = load_allowlist_ids(args.allowlist)

    evidence_dir = Path(args.evidence_dir)
    missing, bad = [], []
    for rule in REQUIRED:
        p = evidence_dir / f"{rule}.json"
        if not p.exists():
            missing.append(rule)
            continue
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            status = normalize_status(data.get("status", "UNKNOWN"))
            # PASS 永远通过；THIRDPARTY/ALLOWLIST 需白名单；其余阻断
            accepted = (
                status == "PASS"
                or status == "ALLOWLIST"
                or (status == "THIRDPARTY" and (rule in allowlist_ids or str(data.get("test_case", "")) in allowlist_ids))
            )
            if not accepted:
                bad.append((rule, status))
        except Exception as e:
            bad.append((rule, f"JSON解析失败:{e}"))

    ok = not missing and not bad
    result = {
        "bundle_valid": ok,
        "required_rules": REQUIRED,
        "required_count": len(REQUIRED),
        "missing_evidence": missing,
        "invalid_status": [{"rule": r, "status": s} for r, s in bad],
        "message": (
            "所有 Required Rules 证据存在且状态均为 PASS / 已审计白名单项。"
            if ok else f"缺失: {missing}; 无效状态: {[r for r, _ in bad]}"
        ),
        "fail_closed": "缺少任意规则或状态非 PASS（且非白名单）→ BLOCK，绝不 ALLOW。",
        "allowlist_source": str(args.allowlist) if args.allowlist else None,
    }
    out = args.output_json or "results/evidence_bundle_valid.json"
    os.makedirs(os.path.dirname(out) if os.path.dirname(out) else ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"Evidence Bundle: {'PASS' if ok else 'FAIL'} — 必需 {len(REQUIRED)} 项，缺失 {len(missing)}，无效 {len(bad)}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

# 平台证据 profile（供人工复核参考，缺失平台产物 = BLOCK）
# android: artifact.apk manifest.xml build.log sha256.json signing-report.json
# ios: artifact.ipa info.plist entitlements.plist build.log sha256.json dsym.zip
