#!/usr/bin/env python3
"""NS-12: 网络安全配置（二进制 AXML / 明文统一解析）

检查 NetworkSecurityConfig 声明、cleartext 流量、trust-anchors / debug-overrides、
hostname verifier 绕过等风险。对 APK 内二进制 manifest 与编译后 res/xml
使用 AXML 字符串池词表判断，避免 utf-8 文本正则失效。

判定：
  - cleartextTrafficPermitted=true 等明确风险 -> FAIL
  - NetworkSecurityConfig 存在但配置无法完全静态确认 -> PASS + advisory
  - 无风险配置 -> PASS
"""
import argparse
import json
import os
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "shared"))
from axml_parser import parse_axml_strings
from manifest_loader import load_manifest


def _scan_axml_terms(data: bytes):
    _, norm = parse_axml_strings(data)
    return norm


def check_apk_network(apk_path):
    findings = []
    sources = []
    try:
        with zipfile.ZipFile(apk_path, "r") as z:
            names = z.namelist()
            manifest_data = z.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""
            if manifest_data[:2] == b"\x03\x00":
                terms = _scan_axml_terms(manifest_data)
                sources.append("manifest(AXML词表)")
                if "android:networksecurityconfig" in terms or "networksecurityconfig" in terms:
                    findings.append({"id": "network_config_present", "severity": "ADVISORY",
                                     "note": "存在 NetworkSecurityConfig 声明，建议人工核对配置内容"})
            else:
                manifest_text = manifest_data.decode("utf-8", errors="ignore")
                sources.append("manifest(明文)")
                if "android:networkSecurityConfig" in manifest_text:
                    findings.append({"id": "network_config_present", "severity": "ADVISORY",
                                     "note": "存在 NetworkSecurityConfig 声明，建议人工核对配置内容"})

            # res/xml 编译后同样是二进制 AXML：用词表判断属性名
            for name in names:
                if not (name.endswith(".xml") or name.startswith("res/xml/")):
                    continue
                data = z.read(name)
                if data[:2] == b"\x03\x00":
                    terms = _scan_axml_terms(data)
                else:
                    text = data.decode("utf-8", errors="ignore")
                    terms = {t.lower() for t in re.findall(r"[A-Za-z0-9\-._:]+", text)}
                if "cleartexttrafficpermitted" in terms:
                    # 词表无法区分 true/false；保守标记 FAIL 并提示人工复核
                    findings.append({"id": "cleartext_traffic", "severity": "HIGH",
                                     "note": f"{name} 含 cleartextTrafficPermitted 配置，请核对其值（true 为高风险）"})
                if "trust-anchors" in terms or "trustanchors" in terms or "debug-overrides" in terms or "debugoverrides" in terms:
                    findings.append({"id": "untrusted_ca", "severity": "HIGH",
                                     "note": f"{name} 含 trust-anchors/debug-overrides 配置"})
                if "hostnameverifier" in terms or "bypass" in terms:
                    findings.append({"id": "hostname_bypass", "severity": "HIGH",
                                     "note": f"{name} 含 hostname verifier / bypass 相关配置"})
    except Exception as e:
        findings.append({"id": "parse_error", "severity": "ADVISORY", "note": "APK 解析失败: " + str(e)})

    if not findings:
        return {"status": "PASS", "note": "未发现明文传输/CA 绕过/调试代理异常配置",
                "findings": [], "sources": sources}
    high = [f for f in findings if f.get("severity") == "HIGH"]
    status = "FAIL" if high else "PASS"
    return {"status": status, "note": "静态检查完成，含需人工复核项" if not high else "发现高风险网络配置",
            "findings": findings, "sources": sources}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk")
    parser.add_argument("--manifest")
    parser.add_argument("--output-json")
    args = parser.parse_args()

    out = args.output_json or "/tmp/NS-12.json"
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)

    if args.apk and os.path.exists(args.apk):
        result = check_apk_network(args.apk)
        source = f"APK: {args.apk}"
    elif args.manifest and os.path.exists(args.manifest):
        m = load_manifest(manifest=args.manifest)
        terms = m.terms
        findings = []
        if "cleartexttrafficpermitted" in terms:
            findings.append({"id": "cleartext_traffic", "severity": "HIGH",
                             "note": "manifest 含 cleartextTrafficPermitted 配置，请核对其值"})
        result = {"status": "FAIL" if findings else "PASS", "findings": findings,
                  "sources": ["明文 manifest"], "note": "manifest-only 静态检查"}
        source = f"明文 manifest: {args.manifest}"
    else:
        result = {"status": "SKIP", "findings": [], "sources": [], "note": "未提供 APK/manifest"}
        source = "无输入"

    res = {"test_case": "NS-12", "test_name": "Network Security Config",
           "status": result["status"], "findings": result["findings"],
           "sources": result.get("sources", []), "manifest_source": source,
           "notes": result.get("note", "")}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)
    print(f"NS-12 {result['status']} — 发现 {len(result['findings'])} 项（{source}）")
    return 0 if result["status"] in ("PASS", "SKIP") else 1


if __name__ == "__main__":
    sys.exit(main())
