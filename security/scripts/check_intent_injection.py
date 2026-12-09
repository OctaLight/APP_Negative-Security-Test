#!/usr/bin/env python3
"""NS-15: Deep Link / Intent 注入安全（二进制 AXML / 明文统一解析）

检查 intent-filter 中非生产 host、高风险 scheme、开放重定向模式。
对 APK 内编译后二进制 AXML 使用 shared/axml_parser 的结构化结果，
杜绝 utf-8 文本正则导致的假阴性 PASS（dev 域名漏检）。

判定：
  - 检出非生产 host / 高风险 scheme -> FAIL
  - 仅有重定向可疑模式 -> PASS + advisory 提示（不永久 REVIEW）
  - 无发现 -> PASS
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "shared"))
from manifest_loader import load_manifest

DANGEROUS_SCHEMES = {"javascript", "intent", "file", "content", "data"}
NON_PROD_MARKERS = ("dev.", "test.", "staging.", "localhost", "mock", "192.168", "10.", "127.0.0.1")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest")
    parser.add_argument("--apk")
    parser.add_argument("--output-json")
    args = parser.parse_args()

    m = load_manifest(apk=args.apk, manifest=args.manifest)
    if not m.raw:
        out = args.output_json or "/tmp/NS-15.json"
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"test_case": "NS-15", "status": "SKIP",
                       "findings": [{"id": "no_input", "note": m.source}],
                       "notes": m.source}, f, indent=2, ensure_ascii=False)
        print("NS-15 SKIP —", m.source)
        return 0

    findings = []
    hosts = m.deep_link_hosts
    schemes = m.deep_link_schemes

    for h in hosts:
        hl = h.lower()
        if any(marker in hl for marker in NON_PROD_MARKERS):
            findings.append({"id": "non_prod_host", "severity": "HIGH", "host": h,
                             "note": "发现非生产 host 注册"})
    for s in schemes:
        if s.lower() in DANGEROUS_SCHEMES:
            findings.append({"id": "dangerous_scheme", "severity": "HIGH", "scheme": s,
                             "note": "发现高风险 scheme 注册"})

    # 重定向模式：明文用正则；AXML 用词表近似判断（属性名出现在字符串池）
    if m.kind == "text":
        redirect_patterns = re.findall(r'(?i)(redirect|redirecturi|url|return_url|callback)[=:/][^\s"\'<>]*', m.text)
        if redirect_patterns:
            findings.append({"id": "potential_redirect", "severity": "ADVISORY",
                             "note": "发现潜在重定向参数模式，建议人工确认业务映射"})
    else:
        if any(t in m.terms for t in ("redirect", "redirecturi", "return_url", "callback")):
            findings.append({"id": "potential_redirect", "severity": "ADVISORY",
                             "note": "AXML 词表含重定向相关字段，建议人工确认业务映射"})

    status = "FAIL" if any(f.get("severity") == "HIGH" for f in findings) else "PASS"
    res = {
        "test_case": "NS-15", "test_name": "Intent Injection Security", "status": status,
        "findings": findings, "hosts_found": hosts, "schemes_found": schemes,
        "manifest_source": m.source,
        "notes": f"manifest 来源: {m.source}；host {len(hosts)} 项，scheme {len(schemes)} 项。动态注入验证需设备环境。",
    }
    out = args.output_json or "/tmp/NS-15.json"
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)
    print(f"NS-15 {status} — host {len(hosts)}，scheme {len(schemes)}，发现 {len(findings)} 项（{m.source}）")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
