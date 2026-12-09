# 复测跟踪表（Retest Tracking）

用于跟踪门禁阻断（FAIL/REVIEW）问题的修复与复测闭环。每次 `BLOCK` 的发现都应在此登记，
直到复测 PASS 且 git commit 记录完整，方可视为关闭。

## 记录格式（CSV）

```csv
rule_id,finding_id,severity,status,first_seen_commit,fixed_commit,retest_build,retest_status,retest_evidence
```

| 字段 | 说明 |
|---|---|
| rule_id | 规则编号（NS-01~NS-29 / SEC-012，见 `test_matrix.md`） |
| finding_id | 发现项唯一标识（建议 `规则-序号`，如 `NS-07-001`） |
| severity | CRITICAL / HIGH / MEDIUM / LOW（reporting 分级） |
| status | OPEN / FIXED / RETESTED / CLOSED |
| first_seen_commit | 首次发现的 commit SHA |
| fixed_commit | 修复提交的 commit SHA |
| retest_build | 复测所用构建产物标识（版本/哈希） |
| retest_status | PASS / FAIL / REVIEW / SKIP |
| retest_evidence | 复测证据路径（如 `results/evidence/NS-07.json`） |

## 示例

```csv
rule_id,finding_id,severity,status,first_seen_commit,fixed_commit,retest_build,retest_status,retest_evidence
NS-07,NS-07-001,HIGH,CLOSED,abc1234,def5678,build-1.3.3,PASS,results/evidence/NS-07.json
```

## 关闭条件

1. `fixed_commit` 与 `retest_build` 均已填写；
2. `retest_status` 为 PASS；
3. `retest_evidence` 指向的证据文件存在且状态与记录一致；
4. 重新执行门禁 `gate_decision.py` 得到 ALLOW。
