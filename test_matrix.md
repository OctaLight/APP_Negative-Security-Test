# 反向安全测试矩阵（Security Test Matrix）

> 口径统一（2026-12-09 修订）：本矩阵为规则清单的**唯一编号来源**，全仓库统一使用 `NS-XX` / `SEC-XXX` 编号。
> 共 **27 项**：NS-01~NS-21（21 项）+ iOS 专项 NS-22/23/24/28/29（5 项）+ SEC-012（1 项）。
> 机器可读的权威清单见 `scripts/rule_registry.py`，门禁（gate_decision.py）、证据校验（validate_evidence_bundle.py）
> 与一键脚本均引用该模块，避免编号分叉。

| ID | 安全目标 | 类型 | 失败级别 | 对应脚本 | 平台 | 说明 |
|---|---|---|---|---|---|---|
| NS-01 | Debug 面板 / 抓包隔离 | 静态 + 动态 | Critical | `check_debug_isolation.py` | Android/iOS | 静态扫 debug 符号 + 动态触发面板 |
| NS-02 | 接口 / 域名 / Associated Domains 隔离 | 静态 | Critical | `check_domain_isolation.py` | Android/iOS | 比对生产域名白名单与 forbidden_domains.yaml |
| NS-03 | Android 深链白名单 | 静态 | High | `check_deep_link_isolation.py` | Android | 解析 AndroidManifest intent-filter / host |
| NS-04 | Debug / 敏感日志 | 动态 | Critical | `check_log_isolation.py` | Android | 运行 App → logcat → 分级扫描 |
| NS-05 | Token 本地存储 | 静态 + 动态 | Critical | `check_encryption_storage.py` | Android/iOS | 旧版 Hive / SharedPreferences 明文扫描 |
| NS-06 | iOS Documents 文件共享 | 静态 | High | `check_ios_file_sharing.py` | iOS | 检查 UIFileSharingEnabled |
| NS-07 | Mock 数据移除 | 静态 | High | `check_mock_data_removal.py` | Android/iOS | 扫描 mock_ / fixture_ 资源 |
| NS-08 | Dart 混淆 + 符号文件 | 构建检查 | High | `check_dart_obfuscation.py` | Android/iOS | 检查 --obfuscate + 映射文件 |
| NS-09 | 发布前 IPA/APK 校验 | 构建检查 | High | `check_binary_integrity.py` | Android/iOS | apksigner / codesign + SHA256 |
| NS-10 | 第三方依赖 / SDK 安全 | 静态 | High | `check_dependency_audit.py` | Android/iOS | pubspec.yaml / build.gradle + SBOM |
| NS-11 | Secret / 凭证上下文检测 | 静态 | Critical | `check_secret_context.py` | Android/iOS | 熵值 / PEM / JWT / 上下文分类 |
| NS-12 | 网络安全配置 | 静态 | High | `check_network_security.py` | Android/iOS | cleartext / CA bypass / pinning |
| NS-13 | 权限最小化审计 | 静态 | Medium | `check_permission_audit.py` | Android | 高风险权限与业务映射 |
| NS-14 | Android 组件暴露 | 静态 | High | `check_component_exposure.py` | Android | exported 组件 / DebugActivity / MockServer |
| NS-15 | Deep Link / Intent 注入 | 静态 + 动态 | Medium | `check_intent_injection.py` | Android | open redirect / javascript: 注入 |
| NS-16 | WebView 安全 | 静态 + 动态 | Medium | `check_webview_security.py` | Android/iOS | JS 接口 / file:// / debugging |
| NS-17 | 本地敏感数据残留 | 静态 + 动态 | Medium | `check_local_data_residue.py` | Android/iOS | SharedPreferences / Hive / SQLite / Cache |
| NS-18 | 屏幕隐私 / 截图保护 | 静态 + 动态 | Low | `check_screen_privacy.py` | Android/iOS | FLAG_SECURE / App Switcher 快照 |
| NS-19 | 产物一致性 / SBOM 对比 | 构建检查 | High | `check_artifact_consistency.py` | Android/iOS | SHA256 + 构建日志 + 版本/包名/签名 |
| NS-20 | 发布产物清单 / 安全库存 | 静态 | Low | `check_release_inventory.py` | Android/iOS | dex / .so / assets / test/mock 路径 |
| NS-21 | 禁止能力动态测试 | 动态 | High | `check_forbidden_capability.py` | Android/iOS | Oops/DevMenu / dev 深链 / Mock Server |
| NS-22 | iOS Entitlements / 系统权限 | 静态 + 动态 | High | `check_ns22_entitlements.py` | iOS | Profile vs codesign vs Info.plist 三方对照 |
| NS-23 | Universal Link / AASA | 静态 + 动态 | High | `check_ns23_aasa.py` | iOS | AASA JSON 解析 / appID / paths 过宽 |
| NS-24 | Custom URL Scheme / OAuth | 静态 + 动态 | High | `check_ns24_custom_url.py` | iOS/Android | Scheme 用途表 / OAuth 回调测试计划 |
| NS-28 | iOS ATS / TLS | 静态 + 动态 | High | `check_ns28_ats_tls.py` | iOS | NSAllowsArbitraryLoads / 无效证书信任 |
| NS-29 | Authentication & Authorization 负向 | 静态 + 动态 + 人工 | High | `check_ns29_authz_negative.py` | Android/iOS | 角色-资源矩阵 / 越权测试计划 |
| SEC-012 | Release 构建配置 | 构建检查 | Critical | `check_release_config.py` | Android/iOS | --release / --obfuscate / minifyEnabled |

## 状态词表（统一）

门禁仅接受以下状态；历史别名 `SKIPPED`→`SKIP`、`FRAMEWORK_READY`/`UNKNOWN`→`REVIEW` 由 `rule_registry.normalize_status()` 归一化。

| 状态 | 含义 | 门禁行为 |
|---|---|---|
| PASS | 已完成规定测试，证据满足安全要求 | 放行（需全部规则 PASS） |
| FAIL | 已确认存在问题 | BLOCK |
| REVIEW | 证据不足，需人工复核后写回 PASS/FAIL | BLOCK |
| SKIP | 当前产品不适用（须有理由记录） | BLOCK（人工确认后可移除该规则适用范围） |
| THIRDPARTY | 第三方 SDK / 域名，需白名单审计 | 在 allowlist 中才放行 |

## 执行流程

```
git push → Build Release → Generate IPA/APK → Security Gate → PASS / FAIL
                                  ↓
                       Collect all rule evidence (NS-XX.json)
                                  ↓
                       evidence_adapter → 平台 bundle (android.json / ios.json)
                                  ↓
                       gate_decision.py → OPA policy (negative.rego) → ALLOW / BLOCK
```

## 分级标准（NS-04 日志检测）

| 级别 | 模式示例 | 说明 |
|---|---|---|
| Critical | `token=...` / `Bearer ...` / `password=...` | 完整凭证泄露，立即阻断 |
| High | `userId=...` / `email=...` / `phone=...` | 用户标识信息 |
| Medium | `requestBody=...` / `responseBody=...` | 业务参数（需结合业务判断） |

## 白名单治理

- `policies/forbidden_domains.yaml`：定义禁止出现的测试/开发域名
- `policies/allowlist.yaml`：定义已审计通过的第三方 SDK 字符串（白名单）
- 门禁通过 `gate_decision.py --allowlist policies/allowlist.yaml` 注入白名单；更新必须 `Signed-off-by` 审批
