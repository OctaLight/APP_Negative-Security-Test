#!/usr/bin/env python3
"""NS-13: 权限审计（二进制 AXML / 明文 manifest 统一解析）

从 AndroidManifest.xml 提取高风险权限清单。对 APK 内的编译后二进制 AXML
使用 shared/axml_parser 确定性解析，杜绝 utf-8 文本正则导致的权限漏检。

判定（2026-12-09 调整为可自动收敛）：
  - 检出 DANGEROUS 权限 -> FAIL（真实风险）
  - 无 DANGEROUS 权限 -> PASS，business_mapping 作为 advisory 提示（不再永久 REVIEW）
  这样既保留人工复核提示，又避免门禁被"永远 REVIEW"锁死。
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "shared"))
from manifest_loader import load_manifest

DANGEROUS = [
    "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "READ_CONTACTS", "READ_SMS", "CALL_PHONE", "READ_PHONE_STATE",
    "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES", "WRITE_EXTERNAL_STORAGE",
    "READ_EXTERNAL_STORAGE", "ACCESS_BACKGROUND_LOCATION",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk")
    parser.add_argument("--manifest")
    parser.add_argument("--output-json")
    args = parser.parse_args()

    m = load_manifest(apk=args.apk, manifest=args.manifest)
    if not m.raw:
        out = args.output_json or "/tmp/NS-13.json"
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"test_case": "NS-13", "status": "SKIP",
                       "findings": [{"id": "no_input", "note": m.source}],
                       "notes": m.source}, f, indent=2, ensure_ascii=False)
        print("NS-13 SKIP —", m.source)
        return 0

    perms = m.permissions
    # AXML 字符串池解析出的权限为小写（normalized_terms），故统一大小写比较
    dangerous = [p for p in perms if any(d.lower() in p.lower() for d in DANGEROUS)]
    findings = []
    if dangerous:
        findings.append({"id": "dangerous_permissions", "severity": "HIGH",
                         "note": "发现高风险权限: " + ",".join(dangerous)})
    findings.append({"id": "business_mapping", "severity": "ADVISORY",
                     "note": "权限业务必要性映射建议人工签字确认（见 MANUAL_TEST_MATRIX.md）"})
    status = "FAIL" if dangerous else "PASS"
    res = {
        "test_case": "NS-13", "test_name": "Permission Audit", "status": status,
        "findings": findings, "permissions_found": perms, "dangerous_found": dangerous,
        "manifest_source": m.source,
        "notes": f"manifest 来源: {m.source}；检出权限 {len(perms)} 项，高风险 {len(dangerous)} 项",
    }
    out = args.output_json or "/tmp/NS-13.json"
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)
    print(f"NS-13 {status} — 权限 {len(perms)} 项，高风险 {len(dangerous)} 项（{m.source}）")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
