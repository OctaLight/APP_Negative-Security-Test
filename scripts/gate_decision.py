#!/usr/bin/env python3
"""
发布门禁（Release Gate）决策脚本
基于 OPA 策略评估反向安全测试证据，决定发布是否允许
优先调用 opa eval；OPA 不可用时 fallback 到内置逻辑并输出 WARNING

修复记录（2026-12-09 审查）：
  - 必需规则清单改为单一来源 rule_registry.py，补齐 NS-22~29
  - 新增 --allowlist 参数并注入 input.allowlist，修复 rego 中未定义引用
  - 证据归一化：支持 rules 为 dict 或 list，自动补齐平台 status
"""
import argparse, json, subprocess, sys, shutil
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

try:
    from rule_registry import required_rules_for, FORBIDDEN_STATUSES
except ImportError:
    # 允许从仓库根目录以 python scripts/gate_decision.py 方式运行
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from rule_registry import required_rules_for, FORBIDDEN_STATUSES


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_allowlist(path):
    """加载白名单 YAML，返回 {rule_id 或字符串: True} 形式的映射。"""
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        print(f"WARNING: 白名单文件不存在: {p}", file=sys.stderr)
        return {}
    text = p.read_text(encoding="utf-8")
    result = {}
    if yaml is not None:
        try:
            data = yaml.safe_load(text) or {}
            # 支持 allowlist / whitelist / 顶层 dict 三种写法（仓库实际使用 whitelist）
            entries = data
            if isinstance(data, dict):
                for key in ("allowlist", "whitelist"):
                    if key in data:
                        entries = data[key]
                        break
            if isinstance(entries, dict):
                for k, v in entries.items():
                    if v is not None:
                        result[str(k)] = True
            elif isinstance(entries, list):
                for item in entries:
                    if isinstance(item, dict):
                        key = item.get("id") or item.get("value") or item.get("pattern")
                        if key:
                            result[str(key)] = True
                    else:
                        result[str(item)] = True
            return result
        except Exception as e:
            print(f"WARNING: 白名单 YAML 解析失败: {e}", file=sys.stderr)
    # 无 PyYAML 时的最小化 fallback：逐行提取 "- xxx" / "key:"
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("- "):
            result[line[2:].strip().strip('"\'')] = True
    return result


def normalize_evidence(raw):
    """把平台证据归一化为 gate/rego 期望的结构：
       {"status": "PASS|FAIL", "rules": [{"id": ..., "status": ...}, ...]}
    兼容 rules 为 dict({id: status}) 或 list 两种输入。
    """
    if not isinstance(raw, dict):
        return {"status": "FAIL", "rules": [], "error": "证据不是 JSON 对象"}
    out = dict(raw)
    rules = raw.get("rules", [])
    normalized = []
    if isinstance(rules, dict):
        for rid, status in rules.items():
            if isinstance(status, dict):
                normalized.append({
                    "id": status.get("id", rid),
                    "status": status.get("status", "UNKNOWN"),
                    **{k: v for k, v in status.items() if k not in ("id", "status")},
                })
            else:
                normalized.append({"id": rid, "status": status})
    elif isinstance(rules, list):
        for item in rules:
            if isinstance(item, dict):
                normalized.append({
                    "id": item.get("id", item.get("test_case", "UNKNOWN")),
                    "status": item.get("status", "UNKNOWN"),
                    **item,
                })
            else:
                normalized.append({"id": "UNKNOWN", "status": str(item)})
    out["rules"] = normalized
    # 平台级 status：缺失时按规则聚合推导，不默认 PASS（Fail-Closed）
    if "status" not in out or out.get("status") in (None, ""):
        out["status"] = "PASS" if normalized and all(
            r.get("status") == "PASS" for r in normalized
        ) else "FAIL"
    return out


def opa_available():
    return shutil.which("opa") is not None


def run_opa_eval(policy_path, input_data, output_json):
    """调用 OPA 执行策略，返回 allow 决策"""
    tmp_input = Path(output_json).parent / "opa_input.json"
    try:
        tmp_input.parent.mkdir(parents=True, exist_ok=True)
        tmp_input.write_text(json.dumps(input_data), encoding="utf-8")
        r = subprocess.run(
            ["opa", "eval",
             "--data", str(policy_path),
             "--input", str(tmp_input),
             "--format", "json",
             "data.release"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            print(f"WARNING: opa eval 失败 (rc={r.returncode}): {r.stderr.strip()}", file=sys.stderr)
            return None
        result = json.loads(r.stdout)
        try:
            value = result["result"][0]["expressions"][0]["value"]
            return value
        except (KeyError, IndexError):
            print(f"WARNING: OPA 输出格式异常: {r.stdout[:200]}", file=sys.stderr)
            return None
    except subprocess.TimeoutExpired:
        print("WARNING: opa eval 超时", file=sys.stderr)
        return None
    except Exception as e:
        print(f"WARNING: opa eval 异常: {e}", file=sys.stderr)
        return None
    finally:
        tmp_input.unlink(missing_ok=True)


def simplified_policy_decision(policy_input):
    """OPA 不可用时的简化 fallback：所有平台所有规则必须 PASS（Fail-Closed）。
    与 negative.rego 语义保持一致：禁止状态、非 PASS 规则、证据不全都阻断。
    """
    allowlist = policy_input.get("allowlist", {}) or {}
    all_pass = True
    for platform, evidence in policy_input.get("evidence", {}).items():
        if evidence.get("status") != "PASS":
            all_pass = False
        rules = evidence.get("rules", [])
        for rule in rules:
            status = rule.get("status")
            if status in FORBIDDEN_STATUSES or status != "PASS":
                all_pass = False
            if status == "THIRDPARTY" and rule.get("id") not in allowlist:
                all_pass = False
        required = policy_input.get("required_rules", {}).get(platform, [])
        present_ids = {r.get("id") for r in rules}
        if not set(required).issubset(present_ids):
            all_pass = False
        if len(rules) != len(required):
            all_pass = False
    return {"allow": all_pass, "method": "simplified_fallback"}


def evaluate_gate(policy_decision, test_results):
    all_tests_pass = all(r.get("status") == "PASS" for r in test_results)
    policy_allow = policy_decision.get("allow", False)
    allow = policy_allow and all_tests_pass
    return {
        "decision": "ALLOW" if allow else "BLOCK",
        "policy_decision": policy_decision,
        "all_tests_pass": all_tests_pass,
        "test_results": test_results,
    }


def main():
    parser = argparse.ArgumentParser(description="发布门禁决策脚本")
    parser.add_argument("--evidence-dir", required=True, help="证据目录")
    parser.add_argument("--policy-dir", help="策略目录")
    parser.add_argument("--policy-file", default=None, help="OPA rego 文件路径（默认 policy-dir/negative.rego）")
    parser.add_argument("--allowlist", default=None, help="白名单 YAML 路径，注入 OPA 的 input.allowlist")
    parser.add_argument("--output-json", help="输出 JSON 结果文件")
    parser.add_argument("--platform", default="android,ios", help="测试平台，逗号分隔")
    args = parser.parse_args()

    evidence_dir = Path(args.evidence_dir)
    policy_dir = Path(args.policy_dir) if args.policy_dir else evidence_dir
    policy_path = Path(args.policy_file) if args.policy_file else policy_dir / "negative.rego"

    platform_list = [p.strip() for p in args.platform.split(",") if p.strip()]
    policy_input = {
        "platforms": platform_list,
        # 单一规则来源：rule_registry（含 NS-22~29 与 SEC-012）
        "required_rules": {platform: required_rules_for(platform) for platform in platform_list},
        "allowlist": load_allowlist(args.allowlist),
        "evidence": {},
    }

    for platform in platform_list:
        platform_evidence_path = evidence_dir / f"{platform}.json"
        if platform_evidence_path.exists():
            policy_input["evidence"][platform] = normalize_evidence(load_json(platform_evidence_path))
        else:
            policy_input["evidence"][platform] = {
                "status": "FAIL",
                "rules": [],
                "artifacts": {},
                "error": f"缺少平台证据文件: {platform_evidence_path}",
            }

    # 收集测试结果
    test_results = []
    for platform in platform_list:
        platform_result_path = evidence_dir / f"{platform}_results.json"
        if platform_result_path.exists():
            data = load_json(platform_result_path)
            items = data if isinstance(data, list) else [data]
            test_results.extend(normalize_evidence({"rules": items})["rules"])
        else:
            test_results.extend(policy_input["evidence"][platform].get("rules", []))

    # 策略决策
    opa_ok = opa_available() and policy_path.exists()
    if opa_ok:
        opa_result = run_opa_eval(policy_path, policy_input, args.output_json or "/tmp/opa_eval.json")
        if opa_result is not None:
            policy_decision = {
                "allow": bool(opa_result.get("allow", False)),
                "method": "opa_eval",
                "details": opa_result,
            }
            print(f"策略评估方式: opa_eval (allow={policy_decision['allow']})")
        else:
            policy_decision = simplified_policy_decision(policy_input)
            print(f"WARNING: OPA 评估失败，使用简化 fallback: {json.dumps(policy_decision, ensure_ascii=False)}",
                  file=sys.stderr)
    else:
        policy_decision = simplified_policy_decision(policy_input)
        if not opa_available():
            print("WARNING: opa 命令未找到，使用简化 fallback 策略", file=sys.stderr)
        if not policy_path.exists():
            print(f"WARNING: 策略文件 {policy_path} 不存在，使用简化 fallback 策略", file=sys.stderr)

    gate_decision = evaluate_gate(policy_decision, test_results)
    gate_decision["evaluated_at"] = "now"
    gate_decision["required_rules"] = policy_input["required_rules"]
    gate_decision["allowlist_source"] = str(args.allowlist) if args.allowlist else None

    if args.output_json:
        output_path = Path(args.output_json)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(gate_decision, f, ensure_ascii=False, indent=2)

    print(f"门禁决策: {gate_decision['decision']}")
    print(f"  策略允许: {policy_decision.get('allow', False)}  (method: {policy_decision.get('method','?')})")
    print(f"  所有测试通过: {gate_decision['all_tests_pass']}")
    print(f"  失败测试数: {sum(1 for r in test_results if r.get('status') != 'PASS')}")

    if gate_decision["decision"] == "BLOCK":
        for result in test_results:
            if result.get("status") != "PASS":
                print(f"  - 失败: {result.get('test_name', result.get('test_case', result.get('id', 'unknown')))}")

    sys.exit(0 if gate_decision["decision"] == "ALLOW" else 1)


if __name__ == "__main__":
    main()
