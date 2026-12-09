#!/usr/bin/env python3
"""NS-22~29 专项脚本的统一输出助手（2026-12-09 审查 P0-5 修复）

问题背景：一键脚本 run_all_negative_tests.sh 给每条规则统一传 --output-json
<results/evidence/NS-XX.json>，但 NS-22~29 脚本原本只接受 --output-dir，
导致 argparse 报 "unrecognized arguments: --output-json" 直接失败。

方案：所有 NS-22~29 脚本统一接受 --output-json 参数，并调用 emit() 把
标准化证据（含 id/status/test_case，可被 evidence_adapter 识别）写入该路径。
同时保留原有的 summary.json / evidence.json / report.md 输出不变。

用法（在各脚本 main() 末尾、写完 evidence.json 之后）：
    from ns_output import emit_output_json
    emit_output_json(getattr(args, "output_json", ""), result, evidence_bundle)
"""
import json
import os
from pathlib import Path


def emit_output_json(output_json, result, evidence_bundle=None):
    """把规则结果写入 --output-json 指定路径（兼容一键脚本与证据聚合）。

    写入内容包含 gate/adapter 需要的字段：
      - id / test_case：规则 ID
      - status：PASS/FAIL/REVIEW/SKIP（THIRDPARTY/ALLOWLIST 分类时保留）
      - reason / timestamp / checks / evidence_summary / manual_review_required
    """
    if not output_json:
        return
    payload = dict(result or {})
    if evidence_bundle:
        # 用证据包里更完整的字段补全，但不覆盖已有核心字段
        for key in ("test_name", "reason", "timestamp", "test_mode", "checks",
                    "notes", "evidence_summary", "raw_files",
                    "manual_review_required", "recommendation"):
            if key not in payload and key in evidence_bundle:
                payload[key] = evidence_bundle[key]
    # 确保 adapter 能识别 id / test_case
    rid = payload.get("id") or payload.get("test_case") or "UNKNOWN"
    payload.setdefault("id", rid)
    payload.setdefault("test_case", rid)

    out = Path(output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
