#!/usr/bin/env python3
"""APP_Negative-Security-Test — 开箱即用扫描入口

一条命令扫描 APK / IPA，自动发现配套产物、按平台执行负向安全测试、
聚合证据、输出 HTML 报告 + JSON 证据 + SARIF，可选执行发布门禁。

用法：
    python scan.py                                   # 自动发现当前目录 artifacts/
    python scan.py --apk app.apk                     # 指定 APK（自动判定 android）
    python scan.py --ipa app.ipa                     # 指定 IPA（自动判定 ios）
    python scan.py --apk app.apk --ipa app.ipa       # 双平台
    python scan.py --dir build/outputs               # 从目录递归发现所有产物
    python scan.py --apk app.apk --gate              # 扫描后执行发布门禁
    python scan.py --apk app.apk --fail-on-fail      # 有 FAIL 时返回非零（CI 用）

设计要点：
  - 规则清单来自 scripts/rule_registry.py（单一数据源，27 项）
  - 平台归属正确：iOS 不会被要求 Android 专属规则
  - advisory 规则（NS-21/29/SEC-012）执行但不阻断门禁
  - 子进程退出码不视为脚本失败：以输出 JSON 的 status 为准
  - 所有中间证据保存在 results/scan/，可复查
"""
import argparse
import html
import json
import os
import re
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(SCRIPTS_DIR / "shared"))

from rule_registry import (  # noqa: E402
    ALL_RULES, RULE_SCRIPTS, required_rules_for, rules_to_run_for,
    ADVISORY_RULES, normalize_status,
)

STATUS_COLORS = {
    "PASS": "#15803d", "FAIL": "#c0392b", "REVIEW": "#b45309",
    "SKIP": "#6b7280", "ADVISORY": "#1d4ed8", "ERROR": "#7c3aed",
}


# ---------------------------------------------------------------------------
# 1. 产物发现
# ---------------------------------------------------------------------------
DISCOVERY_PATTERNS = {
    "apk": ["**/app-release.apk", "**/*.apk"],
    "ipa": ["**/*.ipa"],
    "manifest": ["**/AndroidManifest.xml"],
    "info_plist": ["**/Info.plist", "**/Info.plist"],
    "build_log": ["**/build.log"],
    "pubspec": ["**/pubspec.yaml"],
    "build_gradle": ["**/build.gradle"],
    "mapping": ["**/mapping.txt"],
}
DIR_KEYS = {"symbols": "**/symbols", "dart_lib": "**/lib", "assets_dir": "**/assets",
            "log_dir": "**/logs"}


def discover(root: Path):
    found = {}
    for key, patterns in DISCOVERY_PATTERNS.items():
        hits = []
        for pat in patterns:
            hits = sorted(root.glob(pat))
            if hits:
                break
        found[key] = hits[0] if hits else None
    for key, pat in DIR_KEYS.items():
        hits = sorted(p for p in root.glob(pat) if p.is_dir())
        found[key] = hits[0] if hits else None
    return found


def extract_embedded(artifacts: dict, workdir: Path):
    """从 APK/IPA 提取内嵌的 manifest / Info.plist，供只接受路径的脚本使用。"""
    extracted = {}
    ext = workdir / "extracted"
    ext.mkdir(parents=True, exist_ok=True)

    apk = artifacts.get("apk")
    if apk and not artifacts.get("manifest"):
        try:
            with zipfile.ZipFile(apk) as z:
                if "AndroidManifest.xml" in z.namelist():
                    target = ext / "AndroidManifest.xml"
                    target.write_bytes(z.read("AndroidManifest.xml"))
                    found = dict(artifacts)
                    found["manifest"] = target
                    artifacts = found
                    extracted["manifest"] = str(target)
        except Exception:
            pass

    ipa = artifacts.get("ipa")
    if ipa and not artifacts.get("info_plist"):
        try:
            with zipfile.ZipFile(ipa) as z:
                plist = [n for n in z.namelist() if n.endswith("Info.plist")]
                if plist:
                    target = ext / "Info.plist"
                    target.write_bytes(z.read(plist[0]))
                    found = dict(artifacts)
                    found["info_plist"] = target
                    artifacts = found
                    extracted["info_plist"] = str(target)
        except Exception:
            pass
    return artifacts, extracted


# ---------------------------------------------------------------------------
# 2. 每个规则的命令行参数装配
# ---------------------------------------------------------------------------
# (flag, artifact key) — 仅当产物存在时加入
ARG_MAP = {
    "NS-01": [("--apk", "apk"), ("--ipa", "ipa"), ("--manifest", "manifest"), ("--info-plist", "info_plist")],
    "NS-02": [("--manifest", "manifest"), ("--info-plist", "info_plist"), ("--artifacts-dir", "artifacts_dir")],
    "NS-03": [("--manifest", "manifest")],
    "NS-04": [("--apk", "apk"), ("--log-dir", "log_dir")],
    "NS-05": [("--apk", "apk"), ("--ipa", "ipa")],
    "NS-06": [("--ipa", "ipa"), ("--info-plist", "info_plist"), ("--artifacts-dir", "artifacts_dir")],
    "NS-07": [("--apk", "apk"), ("--ipa", "ipa"), ("--pubspec", "pubspec"), ("--dart-lib", "dart_lib"), ("--assets-dir", "assets_dir")],
    "NS-08": [("--apk", "apk"), ("--ipa", "ipa"), ("--artifacts-dir", "artifacts_dir"), ("--build-log", "build_log")],
    "NS-09": [("--apk", "apk"), ("--ipa", "ipa"), ("--manifest", "manifest"), ("--info-plist", "info_plist")],
    "NS-10": [("--pubspec", "pubspec"), ("--build-dir", "build_dir")],
    "NS-11": [("--apk", "apk")],
    "NS-12": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-13": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-14": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-15": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-16": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-17": [("--apk", "apk"), ("--manifest", "manifest")],
    "NS-18": [("--apk", "apk"), ("--ipa", "ipa")],
    "NS-19": [("--apk", "apk"), ("--ipa", "ipa"), ("--build-log", "build_log")],
    "NS-20": [("--build-dir", "build_dir"), ("--apk", "apk")],
    "NS-21": [("--apk", "apk")],
    "NS-22": [("--ipa", "ipa"), ("--info-plist", "info_plist"), ("--artifacts-dir", "artifacts_dir")],
    "NS-23": [("--ipa", "ipa"), ("--info-plist", "info_plist")],
    "NS-24": [("--ipa", "ipa"), ("--info-plist", "info_plist"), ("--manifest", "manifest")],
    "NS-28": [("--info-plist", "info_plist")],
    "NS-29": [],
    "SEC-012": [("--build-log", "build_log"), ("--build-gradle", "build_gradle"), ("--pubspec", "pubspec")],
}

DIR_ARTIFACTS = {"artifacts_dir", "build_dir", "dart_lib", "assets_dir", "log_dir"}
# 这些脚本对相应参数设置 required=True；缺失时提供空占位避免 argparse 报错，
# 脚本内部会按"无输入"优雅降级为 SKIP。
REQUIRED_ARGS = {
    "NS-02": {"--manifest", "--info-plist"},
    "NS-08": {"--artifacts-dir"},
}


def build_args(rule, artifacts, out_json, workdir, platform):
    cmd = [sys.executable, str(SCRIPTS_DIR / RULE_SCRIPTS[rule])]
    required = REQUIRED_ARGS.get(rule, set())
    for flag, key in ARG_MAP.get(rule, []):
        val = artifacts.get(key)
        if val is None:
            if flag in required:
                cmd += [flag, ""]
            continue
        val = str(val)
        if key not in DIR_ARTIFACTS and not Path(val).exists():
            if flag in required:
                cmd += [flag, ""]
            continue
        cmd += [flag, val]
    cmd += ["--output-json", str(out_json)]
    # 需要输出目录的脚本（iOS 专项）
    if rule in ("NS-22", "NS-23", "NS-24", "NS-28", "NS-29"):
        cmd += ["--output-dir", str(workdir / "detail" / rule)]
    if rule == "NS-29":
        cmd += ["--platform", platform]
    return cmd


# ---------------------------------------------------------------------------
# 3. 执行单个规则
# ---------------------------------------------------------------------------
def run_rule(rule, artifacts, evidence_dir, workdir, platform, timeout=120):
    out_json = evidence_dir / f"{rule}.json"
    cmd = build_args(rule, artifacts, out_json, workdir, platform)
    log_path = evidence_dir / f"{rule}.log"
    entry = {"id": rule, "script": RULE_SCRIPTS[rule], "advisory": rule in ADVISORY_RULES}
    try:
        proc = subprocess.run(cmd, cwd=str(SCRIPTS_DIR), capture_output=True,
                              text=True, errors="replace", timeout=timeout)
        log_path.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8")
        if out_json.exists():
            data = json.loads(out_json.read_text(encoding="utf-8"))
            # 统一 id / status
            data["id"] = rule
            raw_status = data.get("status", "UNKNOWN")
            data["status"] = normalize_status(raw_status)
            entry.update({k: data[k] for k in ("status", "test_name", "findings", "notes",
                                               "manifest_source", "reason", "severity")
                          if k in data})
            entry["exit_code"] = proc.returncode
            entry["evidence"] = str(out_json.relative_to(workdir.parent))
        else:
            entry["status"] = "ERROR"
            entry["notes"] = f"脚本未产出证据 (exit={proc.returncode}): {(proc.stderr or '')[:200]}"
    except subprocess.TimeoutExpired:
        entry["status"] = "ERROR"
        entry["notes"] = f"脚本超时 (> {timeout}s)"
    except Exception as e:
        entry["status"] = "ERROR"
        entry["notes"] = f"执行异常: {e}"
    return entry


# ---------------------------------------------------------------------------
# 4. 聚合与报告
# ---------------------------------------------------------------------------
def aggregate(results, platform):
    required = required_rules_for(platform)
    auto = [r for r in results if not r["advisory"]]
    advisory = [r for r in results if r["advisory"]]
    statuses = {r["id"]: r["status"] for r in auto}
    missing = [rid for rid in required if rid not in statuses]
    failed = [r["id"] for r in auto if r["status"] not in ("PASS",)]
    bundle = {
        "status": "PASS" if not missing and not failed else "FAIL",
        "platform": platform,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "rules": [{"id": r["id"], "status": r["status"]} for r in auto],
        "missing_rules": missing,
        "advisories": [{"id": r["id"], "status": r["status"], "notes": r.get("notes", "")} for r in advisory],
    }
    return bundle


def render_html(report, out_path):
    def esc(s):
        return html.escape(str(s or ""))
    rows = []
    for r in report["results"]:
        color = STATUS_COLORS.get(r["status"], "#374151")
        findings = r.get("findings") or []
        ftext = "<br>".join(
            f"<b>{esc(f.get('id',''))}</b> [{esc(f.get('severity',''))}] {esc(f.get('note',''))}"
            for f in findings if isinstance(f, dict)
        ) or esc(r.get("notes", ""))
        tag = "advisory" if r["advisory"] else "auto"
        rows.append(
            f"<tr><td><code>{esc(r['id'])}</code></td><td>{esc(r.get('test_name',''))}</td>"
            f"<td><span style='color:{color};font-weight:700'>{esc(r['status'])}</span></td>"
            f"<td>{tag}</td><td>{ftext}</td><td><code>{esc(r.get('evidence',''))}</code></td></tr>"
        )
    summary = report["summary"]
    p = esc(report["platform"])
    ts = esc(report["generated_at"])
    html_doc = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<title>负向安全扫描报告 — {p}</title><style>
body{{font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;color:#1f2329;background:#f7f8fa;margin:0;padding:28px}}
.wrap{{max-width:1200px;margin:0 auto}} h1{{font-size:24px;margin:0 0 6px}}
.meta{{color:#5f6672;font-size:13px;margin-bottom:20px}}
.cards{{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:14px 20px;min-width:120px}}
.card .n{{font-size:26px;font-weight:800}} .card .l{{color:#5f6672;font-size:12px}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;font-size:13px}}
th,td{{border:1px solid #e5e7eb;padding:8px 10px;text-align:left;vertical-align:top}}
th{{background:#f1f5f9}} code{{background:#f1f5f9;padding:1px 4px;border-radius:4px}}
.gate{{padding:14px 18px;border-radius:10px;font-weight:700;margin-bottom:20px}}
</style></head><body><div class="wrap">
<h1>负向安全扫描报告 — {p}</h1>
<div class="meta">生成时间 {ts} · APP_Negative-Security-Test v1.0.2</div>
<div class="cards">
<div class="card"><div class="n">{summary['total']}</div><div class="l">规则总数</div></div>
<div class="card"><div class="n" style="color:#15803d">{summary['PASS']}</div><div class="l">PASS</div></div>
<div class="card"><div class="n" style="color:#c0392b">{summary['FAIL']}</div><div class="l">FAIL</div></div>
<div class="card"><div class="n" style="color:#b45309">{summary['REVIEW']}</div><div class="l">REVIEW</div></div>
<div class="card"><div class="n" style="color:#6b7280">{summary['SKIP']}</div><div class="l">SKIP</div></div>
<div class="card"><div class="n" style="color:#7c3aed">{summary['ERROR']}</div><div class="l">ERROR</div></div>
</div>
<div class="gate" style="background:{'#eefaf1' if report.get('gate',{}).get('decision')=='ALLOW' else '#fdf0ee'};color:{'#15803d' if report.get('gate',{}).get('decision')=='ALLOW' else '#c0392b'}">
门禁结论：{esc(report.get('gate',{}).get('decision','未执行'))}</div>
<table><thead><tr><th>规则</th><th>名称</th><th>状态</th><th>类型</th><th>发现 / 说明</th><th>证据</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</div></body></html>"""
    out_path.write_text(html_doc, encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. 主流程
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="开箱即用负向安全扫描（APK / IPA）")
    parser.add_argument("--apk", help="APK 路径")
    parser.add_argument("--ipa", help="IPA 路径")
    parser.add_argument("--dir", help="产物目录，递归发现 APK/IPA 及配套文件")
    parser.add_argument("--out", default="results/scan", help="输出目录（默认 results/scan）")
    parser.add_argument("--platform", help="强制平台 android/ios；默认按输入产物推断")
    parser.add_argument("--gate", action="store_true", help="扫描后执行发布门禁")
    parser.add_argument("--fail-on-fail", action="store_true", help="存在 FAIL 时返回退出码 1（CI 用）")
    parser.add_argument("--allowlist", help="白名单 YAML（--gate 时传给门禁）")
    parser.add_argument("--timeout", type=int, default=120, help="单规则超时秒数")
    args = parser.parse_args()

    out_root = Path(args.out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    workdir = out_root

    # 发现产物
    if args.dir:
        artifacts = discover(Path(args.dir).resolve())
    else:
        seed = Path.cwd()
        artifacts = discover(seed)

    if args.apk:
        artifacts["apk"] = Path(args.apk).resolve()
    if args.ipa:
        artifacts["ipa"] = Path(args.ipa).resolve()
    if args.dir:
        resolved_dir = Path(args.dir).resolve()
        if not artifacts.get("artifacts_dir"):
            artifacts["artifacts_dir"] = resolved_dir
        if not artifacts.get("build_dir"):
            artifacts["build_dir"] = resolved_dir

    apk, ipa = artifacts.get("apk"), artifacts.get("ipa")
    if not apk and not ipa:
        print("错误：未发现 APK/IPA。请用 --apk / --ipa 指定，或用 --dir 指向产物目录。", file=sys.stderr)
        print("示例：python scan.py --apk app-release.apk", file=sys.stderr)
        return 2

    artifacts, extracted = extract_embedded(artifacts, workdir)

    # 平台列表
    if args.platform:
        platforms = [p.strip().lower() for p in args.platform.split(",") if p.strip()]
    else:
        platforms = []
        if apk:
            platforms.append("android")
        if ipa:
            platforms.append("ios")

    print(f"[scan] 平台: {', '.join(platforms)}")
    print(f"[scan] APK: {apk or '—'}")
    print(f"[scan] IPA: {ipa or '—'}")
    if extracted:
        print(f"[scan] 自动提取: {', '.join(extracted.values())}")

    all_results = []
    bundles = {}
    for platform in platforms:
        print(f"\n[scan] === 平台 {platform} ===")
        evidence_dir = workdir / "evidence" / platform
        evidence_dir.mkdir(parents=True, exist_ok=True)
        rules = rules_to_run_for(platform)
        results = []
        for rule in sorted(rules):
            entry = run_rule(rule, artifacts, evidence_dir, workdir, platform, args.timeout)
            results.append(entry)
            icon = {"PASS": "✓", "FAIL": "✗", "SKIP": "-", "REVIEW": "?", "ERROR": "!"}.get(entry["status"], "?")
            print(f"  {icon} {rule:8s} {entry['status']:8s} {entry.get('test_name','')[:40]}")
        all_results.extend([dict(r, platform=platform) for r in results])
        bundles[platform] = aggregate(results, platform)
        (workdir / "evidence" / f"{platform}.json").write_text(
            json.dumps(bundles[platform], ensure_ascii=False, indent=2), encoding="utf-8")

    # 汇总
    summary = {s: 0 for s in ("PASS", "FAIL", "REVIEW", "SKIP", "ERROR", "ADVISORY")}
    for r in all_results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "platform": "+".join(platforms),
        "artifacts": {k: str(v) for k, v in artifacts.items() if v is not None},
        "summary": dict(summary, total=len(all_results)),
        "results": all_results,
        "bundles": bundles,
    }

    # 可选门禁：用聚合 bundle 直接构造门禁输入
    if args.gate:
        gate_input_dir = workdir / "gate_input"
        gate_input_dir.mkdir(parents=True, exist_ok=True)
        for platform, bundle in bundles.items():
            (gate_input_dir / f"{platform}.json").write_text(
                json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        cmd = [sys.executable, str(SCRIPTS_DIR / "gate_decision.py"),
               "--evidence-dir", str(gate_input_dir),
               "--policy-dir", str(ROOT / "policies"),
               "--platform", ",".join(platforms),
               "--output-json", str(workdir / "gate_decision.json")]
        if args.allowlist:
            cmd += ["--allowlist", args.allowlist]
        print("\n[scan] 执行发布门禁 ...")
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        print(proc.stdout)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        decision_file = workdir / "gate_decision.json"
        if decision_file.exists():
            report["gate"] = json.loads(decision_file.read_text(encoding="utf-8"))
        else:
            report["gate"] = {"decision": "BLOCK", "reason": "门禁脚本未产出决策"}

    # 输出
    (workdir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    render_html(report, workdir / "report.html")

    # SARIF（如可用）
    sarif_script = SCRIPTS_DIR / "generate_sarif.py"
    if sarif_script.exists():
        try:
            subprocess.run([sys.executable, str(sarif_script), "--results-dir", str(workdir),
                            "--output", str(workdir / "negative.sarif")],
                           capture_output=True, timeout=60)
        except Exception:
            pass

    print("\n[scan] 扫描完成")
    print(f"  规则: {report['summary']['total']} 项 | PASS {summary['PASS']} | FAIL {summary['FAIL']} | "
          f"REVIEW {summary['REVIEW']} | SKIP {summary['SKIP']} | ERROR {summary['ERROR']}")
    print(f"  HTML 报告: {workdir / 'report.html'}")
    print(f"  JSON 证据: {workdir / 'report.json'}")

    if args.fail_on_fail and summary["FAIL"] > 0:
        return 1
    if args.gate and report.get("gate", {}).get("decision") == "BLOCK":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
