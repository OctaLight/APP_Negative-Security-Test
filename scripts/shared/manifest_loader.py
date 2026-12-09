#!/usr/bin/env python3
"""统一 Manifest 读取器：明文 XML 与二进制 AXML 双路径。

背景：aapt2 编译后的 AndroidManifest.xml 是二进制 AXML，对 APK 内该文件
直接 utf-8 解码 + 文本正则必然失效（NS-12/13/15 曾因此产生假阴性 PASS）。
本模块提供统一入口：
  - 明文 manifest 路径 -> 返回 text，供正则类检测使用；
  - APK 路径 -> 用 axml_parser 结构化解析，返回 parsed dict（权限/域名/词表）。

用法：
    from manifest_loader import load_manifest
    m = load_manifest(apk=apk_path, manifest=manifest_path)
    m.kind            # 'text' | 'axml' | 'none'
    m.text            # 明文 XML 文本（kind=='text' 时）
    m.parsed          # axml_parser 结构化结果（kind=='axml' 时）
    m.permissions     # 权限列表（两种来源统一）
    m.terms           # 规范化词表 set（两种来源统一）
    m.source          # 来源描述（写入证据）
"""
import os
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from axml_parser import parse_axml_manifest, parse_axml_strings
except Exception:  # pragma: no cover - 解析模块缺失时降级
    parse_axml_manifest = None
    parse_axml_strings = None


class ManifestInfo:
    def __init__(self, kind, text="", parsed=None, source=""):
        self.kind = kind
        self.text = text
        self.parsed = parsed or {}
        self.source = source

    @property
    def permissions(self):
        if self.kind == "axml":
            return list(self.parsed.get("permissions", []))
        return re.findall(r'android:name="(android\.permission\.[^"]+)"', self.text or "")

    @property
    def terms(self):
        if self.kind == "axml":
            return set(self.parsed.get("normalized_terms", []))
        text = self.text or ""
        return {t.lower() for t in re.findall(r"[A-Za-z0-9\-._:]+", text)}

    @property
    def deep_link_hosts(self):
        if self.kind == "axml":
            return list(self.parsed.get("deep_link", {}).get("hosts", []))
        return re.findall(r'android:host="([^"]+)"', self.text or "")

    @property
    def deep_link_schemes(self):
        if self.kind == "axml":
            return list(self.parsed.get("deep_link", {}).get("schemes", []))
        return re.findall(r'android:scheme="([^"]+)"', self.text or "")

    @property
    def raw(self):
        return bool(self.kind != "none")


def load_manifest(apk=None, manifest=None):
    """按优先级加载 manifest：显式 manifest 路径 > APK 内二进制 AXML。

    返回 ManifestInfo，kind 为 'text' / 'axml' / 'none'。
    """
    if manifest and os.path.exists(manifest):
        try:
            with open(manifest, "rb") as f:
                head = f.read(4)
            # 显式路径也可能是从 APK 提取的二进制 AXML（scan.py 会自动提取）
            if head[:2] == b"\x03\x00" and parse_axml_manifest is not None:
                parsed = parse_axml_manifest(manifest)
                return ManifestInfo("axml", parsed=parsed, source=f"二进制 AXML manifest: {manifest}")
            with open(manifest, "r", encoding="utf-8", errors="ignore") as f:
                return ManifestInfo("text", text=f.read(), source=f"明文 manifest: {manifest}")
        except Exception:
            pass

    if apk and os.path.exists(apk) and zipfile.is_zipfile(apk):
        try:
            with zipfile.ZipFile(apk) as z:
                if "AndroidManifest.xml" not in z.namelist():
                    return ManifestInfo("none", source=f"APK 内无 AndroidManifest.xml: {apk}")
                data = z.read("AndroidManifest.xml")
            # 判断是否明文 XML：二进制 AXML 以 0x0003 魔数开头
            if data[:2] == b"\x03\x00":
                if parse_axml_manifest is not None:
                    parsed = parse_axml_manifest(apk)
                    return ManifestInfo("axml", parsed=parsed, source=f"APK 二进制 AXML: {apk}")
                # 解析器缺失时尝试从字符串池提取（降级但仍可用）
                raw, norm = (parse_axml_strings(data) if parse_axml_strings else (set(), set()))
                parsed = {"parsed": bool(data), "permissions": sorted(
                    n for n in norm if n.startswith("android.permission.")),
                    "normalized_terms": sorted(norm), "deep_link": {}, "domains": {}}
                return ManifestInfo("axml", parsed=parsed, source=f"APK AXML(降级字符串池): {apk}")
            return ManifestInfo("text", text=data.decode("utf-8", errors="ignore"),
                                source=f"APK 内明文 manifest: {apk}")
        except Exception as e:
            return ManifestInfo("none", source=f"APK manifest 读取失败: {e}")

    return ManifestInfo("none", source="未提供有效的 --manifest 或 --apk")
