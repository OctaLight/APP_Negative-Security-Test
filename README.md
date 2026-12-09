# APP_Negative-Security-Test

> **正式发布版本 v1.0.2** · 开箱即用反向安全扫描 · 通用化框架
>
> **v1.0.2（2026-12-09）新增**：开箱即用扫描入口 `scan.py`（clone 后一条命令扫描 APK/IPA，自动发现产物、按平台执行 27 项规则、输出 HTML/JSON/SARIF）；修复 NS-12/13/15 对二进制 AXML 的假阴性；规则按平台分层 + advisory 机制，门禁在真实产物下可收敛为 ALLOW。详见本节末「版本变更记录」。
>
> **v1.0.1（2026-12-09）修复要点**：门禁链条（NS-22~29 纳入 + 证据格式对齐 + allowlist 注入）、一键脚本可运行性、文档口径统一至 27 项、泛化残留清理、CI 修复。

---

## 🚀 快速开始（开箱即用）

**零配置扫描一个 APK / IPA：**

```bash
git clone https://github.com/OctaLight/APP_Negative-Security-Test.git
cd APP_Negative-Security-Test

# 扫描 APK（自动判定 android，自动提取内嵌 manifest）
python scan.py --apk /path/to/app-release.apk

# 扫描 IPA（自动判定 ios，自动提取内嵌 Info.plist）
python scan.py --ipa /path/to/App.ipa

# 双平台一次扫描，并附带发布门禁
python scan.py --apk app.apk --ipa app.ipa --gate

# 从构建产物目录递归发现所有文件
python scan.py --dir build/outputs
```

**输出**（默认 `results/scan/`）：

| 文件 | 说明 |
|---|---|
| `report.html` | 可视化报告（规则清单、状态、发现、证据路径），可直接浏览器打开 |
| `report.json` | 结构化结果（含每条规则的 status / findings / 证据） |
| `evidence/<platform>/NS-XX.json` | 逐规则原始证据，可复查 |
| `evidence/<platform>.json` | 平台聚合 bundle（门禁输入） |
| `negative.sarif` | SARIF 2.1.0，可导入 GitHub Security / DefectDojo |
| `gate_decision.json` | 门禁决策（`--gate` 时生成） |

**可选参数**：`--platform android|ios`（强制平台）、`--out DIR`（输出目录）、`--allowlist FILE`（白名单）、`--fail-on-fail`（有 FAIL 返回非零，CI 用）、`--timeout N`（单规则超时）。

> 无外部 SDK 依赖：纯 Python 标准库 + 可选 `pyyaml`。二进制 AXML 解析由内置 `scripts/shared/axml_parser.py` 完成，无需 aapt2/apktool。

---
>
> **渲染标准**：本仓库按通用化负面安全测试（Negative Security Test）规范进行标准呈现，支持 CI 门禁（Release Gate）与 OPA 策略即代码（Policy-as-Code）集成。所有字段、域名、包名、模块引用均已泛化，适用于任意业务应用的安全基线验证。

App 生产构建 **反向安全测试（Negative Security Test）+ CI 发布门禁（Release Gate）** 完整机制。

> 核心思想：把生产包安全要求转化为 **反向断言（必须为 FALSE 才算 PASS）的自动化测试**，在 CI 流水线中做强制门禁——任意一条红线被触碰，构建直接阻断，不允许发布。

本仓库覆盖从 **原始 9 条生产安全红线**（NS-01~NS-09）到 **扩展 27 项完整能力框架**（NS-01~NS-21 + iOS 专项 NS-22/23/24/28/29 + SEC-012）的反向测试体系，包含静态扫描、动态验证、构建检查、第三方依赖审计、网络安全配置、权限审计、组件暴露检测、WebView 安全、本地数据残留、屏幕隐私、产物完整性、动态禁止能力测试等完整维度，并集成 OPA 策略即代码（Policy-as-Code）实现自动化门禁。

---

## 完整能力框架（27 项安全基线）

本机制将安全控制分为四个层次：**静态检查层**（构建包内容扫描）、**动态验证层**（运行时行为验证）、**构建配置层**（构建参数与产物完整性）、**第三方与环境层**（依赖、网络、权限、组件暴露）。

### 原始 9 条生产红线（NS-01 ~ NS-09）

| 编号 | 安全目标 | 反向断言（FAIL 条件） | 检测手段 | 完整状态 |
|---|---|---|---|---|
| **NS-01** | 调试面板/抓包隔离 | `debugPrint` / `kDebugMode` / `DevMenu` 等存在 | 静态扫描 + 动态触发尝试 | ✅ 框架完整，动态需设备 |
| **NS-02** | 接口/域名/Associated Domains 隔离 | 非生产域名存在（含第三方 SDK 分类） | `Info.plist` / `forbidden_domains.yaml` 比对 | ✅ 增强（含 THIRDPARTY 分类） |
| **NS-03** | Android 深链白名单 | `AndroidManifest.xml` 注册非生产 `host` | `aapt2 dump xmltree` + 深度解析 | ✅ 框架完整，解析需构建环境 |
| **NS-04** | 日志输出隔离 | 日志含明文 `token` / `password` / 敏感信息 | 启动 App → `adb logcat` → 正则扫描（分级：Critical/High/Medium） | ⚠️ 静态完整，动态需设备 |
| **NS-05** | 登录态加密存储 | 旧版 `Hive` / `SharedPreferences` 含明文 token | 静态文件扫描 + 动态登录验证 | ✅ 基础完整，完整验证需运行 |
| **NS-06** | iOS Documents 文件共享关闭 | `UIFileSharingEnabled == YES` | 解析 `Info.plist` | ✅ 完整 |
| **NS-07** | Mock 数据移除 | 资源含 `mock_` 前缀或测试数据 | 解包 APK/IPA + 资源扫描 | ✅ 完整（已发现真实 FAIL 案例） |
| **NS-08** | Dart 混淆 + 符号文件 | 类名可读（未混淆）或映射文件缺失 | `jadx` 反编译抽样 + 映射文件存在性检查 | ⚠️ 需构建产物验证 |
| **NS-09** | 发布前校验 IPA/APK | 签名证书不匹配 | `apksigner verify` / `codesign -dv` | ⚠️ 需构建产物验证 |

### 扩展能力框架（NS-10 ~ NS-21 + SEC-012）

> iOS 专项 NS-22/23/24/28/29 见下方「iOS 专项能力框架」。完整权威清单见 `test_matrix.md` 与 `scripts/rule_registry.py`。

| 编号 | 安全目标 | 检测内容 | 完整状态 |
|---|---|---|---|
| **NS-10** | 第三方依赖 / SDK 安全 | Flutter Plugin、Native Library、SDK 扫描 + `SBOM` 对比 | ✅ 真实执行（`check_dependency_audit.py` 解析 `pubspec.yaml`/`build.gradle`，上下文分类已修正） |
| **NS-11** | Secret / 凭证泄漏上下文检测 | 提取 `token`、`password`、`secret_key`、`private_key`、`auth_credential`，根据上下文分类判断 | ✅ 真实执行（`check_secret_context.py` 熵值/PEM/JWT/上下文分类） |
| **NS-12** | 网络安全配置 | `cleartextTraffic`、`trust-all CA`、`certificate pinning disabled`、`hostname verifier bypass`、`debug proxy` | ✅ 框架（`check_network_security.py` 文件/APK 扫描 `cleartext`/`CA bypass`，输出 PASS/FAIL/REVIEW） |
| **NS-13** | 权限最小化审计 | `CAMERA`、`RECORD_AUDIO`、`LOCATION`、`REQUEST_INSTALL_PACKAGES`、`QUERY_ALL_PACKAGES` 等与业务映射检查 | ✅ 框架（`check_permission_audit.py` 解析 manifest 提取高风险权限） |
| **NS-14** | Android 组件暴露检查 | `exported` `Activity`、`Service`、`Receiver`、`Provider`、`DebugActivity`、`MockServer` 暴露检测 | ✅ 真实执行（`check_component_exposure.py` 真实解析 `exported` 组件） |
| **NS-15** | Deep Link / Intent 注入安全 | `open redirect`、`javascript:` 注入、`intent:` 注入、未登录访问敏感页面、参数绕过 | ✅ 框架（`check_intent_injection.py` 深链暴露解析，动态需设备） |
| **NS-16** | WebView 安全 | `JavaScript` 接口暴露、`file://` 访问、`debugging`、`mixed content`、`URL allowlist` | ✅ 框架（`check_webview_security.py` APK/资源扫描 WebView 配置，运行时验证需设备） |
| **NS-17** | 本地敏感数据残留 | `SharedPreferences`、`Hive`、`SQLite`、`Cache`、`Clipboard`、`Crash dump` 中敏感内容残留检查 | ✅ 框架（`check_local_data_residue.py` 扫描 APK 本地存储文件，运行时验证需执行） |
| **NS-18** | 屏幕隐私 / 截图保护 | `FLAG_SECURE`、`App Switcher` 快照保护、截图保护配置记录 | ✅ 框架（`check_screen_privacy.py` APK/IPA 配置扫描，完整运行时验证需设备） |
| **NS-19** | 产物完整性 / SBOM 对比 | 构建清单与实际 APK 内容逐项比对，确保构建一致性 | ✅ 真实执行（`check_artifact_consistency.py` SHA256 + 构建日志 + 版本/包名/签名对比） |
| **NS-20** | 发布产物清单 / 安全库存 | 自动列出 `dex`、`native .so`、`assets`、`flutter_assets`、`config`、`test/mock/debug resources` 等类型，生成安全库存报告 | ✅ 真实执行（`check_release_inventory.py` 清单 + 禁止路径检测） |
| **NS-21** | 禁止能力动态测试 | 实际尝试触发 `Oops/DevMenu`、访问 `dev` 深链、连接 `Mock Server`、执行 `debug` 操作，验证生产包不具备不应有能力 | ⚠️ 依赖设备/模拟器（`check_forbidden_capability.py` 输出 SKIPPED → BLOCK） |
| **SEC-012** | Release 构建配置检查 | 构建参数 `--release`、`--obfuscate`、`--split-debug-info`、`minifyEnabled`、`proguardFiles` 验证 | ✅ 真实执行（`check_release_config.py` 构建参数验证，完整验证需构建日志） |

### iOS 专项能力框架（NS-22 / NS-23 / NS-24 / NS-28 / NS-29）

> 统一流程、四状态定义（PASS/FAIL/REVIEW/SKIP）与目录标准见 `NS-22_29_STANDARD.md`。
> 核心原则：**工具执行失败 ≠ 安全 FAIL**（如 `codesign`/`curl` 不可用 → REVIEW + `reason=tool_unavailable`）。

| 编号 | 安全目标 | 检测内容 | 完整状态 |
|---|---|---|---|
| **NS-22** | iOS Entitlements / 系统权限 | Profile vs codesign vs Info.plist 三方对照；过度授权检查（App Groups / Keychain / Associated Domains / iCloud） | ⚠️ 框架完整，完整判定需 macOS + Xcode 人工 REVIEW |
| **NS-23** | Universal Link / AASA | AASA JSON 解析（非仅 HTTP 200）、appID（TeamID.BundleID）校验、paths 过宽匹配、正/反向测试计划 | ⚠️ 框架完整，动态正/反向测试需真机 |
| **NS-24** | Custom URL Scheme / OAuth | Scheme 用途表（不因存在即判 FAIL）、OAuth 回调动态测试计划、Scheme 劫持验证条件 | ⚠️ 框架完整，动态验证需环境 |
| **NS-28** | iOS ATS / TLS | `NSAllowsArbitraryLoads` 直接 FAIL、真实 TLS 测试计划；无 Certificate Pinning ≠ FAIL | ⚠️ 框架完整，动态验证需环境 |
| **NS-29** | AuthN / AuthZ 负向测试 | 角色矩阵 + 资源矩阵、动态业务越权测试计划；无真实环境 → REVIEW（不得直接 PASS） | ⚠️ 框架完整，动态业务验证需环境 |

---

## 完整执行流程（三阶段）

### Phase 1：本地快速检查（开发阶段，无需设备）

适用于开发阶段快速反馈，覆盖所有静态规则（NS-01~NS-03、NS-06~NS-09、NS-10~NS-20 基础解析/清单/配置检查）：

```bash
bash run_all_negative_tests.sh \
  --apk build/app/outputs/flutter-apk/app-release.apk \
  --output-dir results/
```

输出：每条规则的 `results/evidence/NS-XX.json` 证据文件。

### Phase 2：完整反向测试（CI 阶段，含动态验证）

CI 模板见 `ci-templates/gitlab-ci-negative-security.yml`（GitLab CI，含 build-app / 双平台测试 / release-gate / generate-sarif 阶段）。完整流水线命令示例：

```bash
# 完整流水线执行
python -m pytest tests/test_negative_security.py -v \
  --junitxml=results/test.xml

# 动态触发验证（需模拟器/真机环境）
python tests/test_dynamic_debug_trigger.py \
  --apk build/app/outputs/flutter-apk/app-release.apk \
  --device-id $DEVICE_ID \
  --output-json results/evidence/NS-01-dynamic.json

# 构建配置检查（需构建日志）
python scripts/check_release_config.py \
  --build-log build.log \
  --output-json results/evidence/SEC-012.json
```

### Phase 3：CI 门禁（Gate Only — 最终阻断决策）

```bash
python scripts/gate_decision.py \
  --evidence-dir results/ \
  --policy-dir policies/ \
  --platform android,ios
```

门禁评估逻辑（集成分类机制）：

```
所有平台证据收集（evidence/NS-XX.json）
  ↓
evidence_adapter → 平台聚合 bundle（status + rules[{id,status}]）
  ↓
gate_decision.py 注入 required_rules（来自 rule_registry.py）与 --allowlist
  ↓
OPA 策略评估（negative.rego，default allow = false）
  ↓
ALLOW 条件（Fail-Closed，严格）：
      · 每个平台证据 status == PASS
      · 每条必需规则都有证据且状态为 PASS
      · 或状态为 ALLOWLIST，或 THIRDPARTY 且 id 在 allowlist 中
      · 无禁止状态（FAIL / REVIEW / SKIP / UNKNOWN / FRAMEWORK_READY / SKIPPED）
  ↓
任一条件不满足 → BLOCK（阻断发布）
注：CRITICAL/HIGH/MEDIUM/LOW 为 reporting 分级标签，不直接参与 OPA 放行判定；
    REVIEW/SKIP 须经人工复核后写回 PASS（或确认不适用）才可 ALLOW。
```

---

## 证据、可追溯性与审计体系

每次执行必须产出以下可审计文件，用于安全团队复核、CI 门禁评估、外部审计追溯：

| 文件类型 | 路径示例 | 生成方式 | 用途 |
|---|---|---|---|
| JUnit XML | `results/android.xml` / `results/ios.xml` | `pytest --junitxml` | CI 解析 PASS/FAIL 数量 |
| SARIF | `results/negative.sarif` | `scripts/generate_sarif.py` | 证据转换的 SARIF 2.1.0（可导入 GitHub Security / DefectDojo） |
| JSON 证据（每条规则） | `results/evidence/NS-01.json` ... `NS-29.json`、`SEC-012.json` | 每个 `check_*.py` 输出 | 机器可读的每条规则检测结果 |
| 策略评估结果 | `results/policy_decision.json` | `gate_decision.py` 生成 | OPA 评估 `data.release.allow` 结果 |
| 执行日志 | `results/run_YYYYMMDD_HHMMSS.log` | `run_all_negative_tests.sh` 产生 | 完整脚本执行过程（stdout/stderr） |
| 安全测试矩阵 | `test_matrix.md` | 静态文档 | 27 项基线规则状态映射（与 rule_registry.py 同步） |
| 流水线架构图 | `docs/pipeline_diagram.md` | 静态文档 | CI 流程可视化 |
| 报告格式说明 | `docs/MANUAL_TEST_MATRIX.md` | 静态文档 | 人工/动态辅助验证与证据记录格式 |

---

## 完整目录结构

```
.
├── README.md                    # 完整机制说明（本文件）
├── NS-22_29_STANDARD.md         # iOS 专项（NS-22/23/24/28/29）统一测试标准
├── scan.py                      # ⭐ 开箱即用扫描入口（推荐：一条命令扫描 APK/IPA）
├── run_all_negative_tests.sh    # 一键执行脚本（本地 / CI 统一入口）
├── test_matrix.md               # 27 项安全基线矩阵（权威编号来源）
├── docs/
│   ├── NEGATIVE_TEST_GUIDE.md   # 英文技术设计文档
│   ├── MANUAL_TEST_MATRIX.md    # 动态/人工辅助验证矩阵（Fail-Closed 补充）
│   ├── pipeline_diagram.md      # 流水线架构图
│   ├── environment_limitations.md # 环境限制说明
│   └── retest_tracking.md       # 复测跟踪表
├── policies/
│   ├── negative.rego            # OPA 策略（Policy-as-Code，Fail-Closed 默认拒绝）
│   ├── allowlist.yaml           # 白名单（已审计第三方 SDK 字符串，严禁条目明确）
│   └── forbidden_domains.yaml   # 禁止域名列表（FAIL / THIRDPARTY / ALLOWLIST 分类）
├── scripts/
│   ├── rule_registry.py         # 规则清单单一数据源（27 项 + 状态词表，门禁/校验/一键脚本共用）
│   ├── gate_decision.py         # 发布门禁决策脚本（读取证据 → 评估策略 → 输出 ALLOW/BLOCK）
│   ├── validate_evidence_bundle.py # 证据完整性校验（拒绝非 PASS/未白名单状态）
│   ├── evidence_adapter.py      # 逐规则证据 → 平台聚合 bundle 适配器（输出 status + rules 列表）
│   ├── generate_sarif.py        # 证据 → SARIF 2.1.0 报告生成器
│   ├── ns_output.py             # NS-22~29 统一输出助手（兼容 --output-json）
│   ├── check_binary_integrity.py    # NS-09 签名/完整性
│   ├── check_component_exposure.py  # NS-14 Android 组件暴露
│   ├── check_dart_obfuscation.py    # NS-08 混淆 + 符号
│   ├── check_debug_isolation.py     # NS-01 Debug 隔离
│   ├── check_deep_link_isolation.py # NS-03 深链白名单
│   ├── check_domain_isolation.py    # NS-02 域名隔离（增强）
│   ├── check_encryption_storage.py  # NS-05 加密存储
│   ├── check_intent_injection.py    # NS-15 Intent 注入
│   ├── check_ios_file_sharing.py    # NS-06 iOS 文件共享
│   ├── check_local_data_residue.py  # NS-17 本地数据残留
│   ├── check_log_isolation.py       # NS-04 日志隔离（含分级规则）
│   ├── check_mock_data_removal.py   # NS-07 Mock 数据
│   ├── check_network_security.py    # NS-12 网络安全配置
│   ├── check_permission_audit.py    # NS-13 权限审计
│   ├── check_release_config.py      # SEC-012 构建配置
│   ├── check_release_inventory.py   # NS-20 产物清单
│   ├── check_artifact_consistency.py # NS-19 构建产物一致性
│   ├── check_screen_privacy.py      # NS-18 屏幕隐私
│   ├── check_secret_context.py      # NS-11 Secret 上下文检测
│   ├── check_webview_security.py    # NS-16 WebView 安全
│   ├── check_dependency_audit.py    # NS-10 第三方依赖审计
│   ├── check_forbidden_capability.py # NS-21 禁止能力动态测试
│   ├── check_ns22_entitlements.py   # NS-22 iOS Entitlements 三方对照
│   ├── check_ns23_aasa.py           # NS-23 Universal Link / AASA
│   ├── check_ns24_custom_url.py     # NS-24 Custom URL Scheme / OAuth
│   ├── check_ns28_ats_tls.py        # NS-28 iOS ATS / TLS
│   ├── check_ns29_authz_negative.py # NS-29 AuthN/AuthZ 负向测试
│   ├── config.py / utils.py / validation.py # 公共配置与工具函数
│   ├── shared/axml_parser.py        # 纯 Python binary AndroidManifest 解析
│   └── tools/                       # 外部工具 wrapper（aapt2/apksigner/unzip）
├── tests/
│   ├── conftest.py                 # pytest fixtures（构建产物、规则、断言工具）
│   ├── test_negative_security.py   # 主测试用例（静态 + 动态映射）
│   ├── test_dynamic_debug_trigger.py # NS-01 动态触发 + NS-21 禁止能力清单
│   └── test_self_gate_negative.py # 门禁自检
└── ci-templates/
    └── gitlab-ci-negative-security.yml # GitLab CI 反向安全测试流水线模板
```

---

## 完整执行依赖与环境要求

### 必需工具（本环境已确认可用或可安装）

| 工具 | 版本要求 | 安装方式 | 当前状态 |
|---|---|---|---|
| Python | >=3.10 | `python3` / `python` | ✅ 可用 |
| pytest | >=7.0 | `pip install pytest` | ⚠️ 可安装 |
| bash / git | 任意 | 系统自带 | ✅ 完整可用 |

### 构建与测试环境依赖（完整验证必需）

| 工具 | 版本要求 | 影响规则 | 完整验证要求 |
|---|---|---|---|
| `flutter` / `dart` | stable / latest | 所有构建检查 | 构建真实 APK/IPA |
| `apktool` | >=2.9 | NS-03、NS-14、NS-20 | 解析 `AndroidManifest.xml` |
| `jadx` | >=1.4 | NS-08、NS-10 | 反编译抽样检查混淆 |
| `aapt2` | Android SDK | NS-03、NS-13、NS-14、NS-20 | 解析压缩 manifest |
| `adb` | Android SDK | NS-01（动态）、NS-04（动态）、NS-21（动态） | 连接模拟器/真机执行动态触发 |
| `xcrun simctl` | macOS | NS-06（iOS 测试） | iOS 模拟器测试 |
| 构建产物（`build/` 目录） | 真实构建输出 | NS-07~NS-10、NS-19、NS-20、SEC-012 | 真实构建包验证 |
| 构建日志（`build.log`） | 构建输出 | SEC-012 | 构建参数验证 |
| `opa`（OPA CLI） | >=0.50 | 门禁决策（所有规则） | 执行 `gate_decision.py` |

详见 `docs/environment_limitations.md`。

---

## 完整规则分类体系（支持精细门禁）

基于第二份 APK 扫描报告（发现 `assets/mock/` 数据、`dev.fluttercommunity.plus` 等第三方域名、`private_key` 字段）的实际验证结果，本机制引入分类评估而非简单的 PASS/FAIL：

| 分类标签 | 定义 | 门禁行为 | 示例 |
|---|---|---|---|
| `CRITICAL` | 直接违反生产安全红线，必须阻断 | 直接 `BLOCK` | NS-01 Debug 面板存在、NS-07 Mock 数据存在、NS-04 Token 泄露 |
| `HIGH` | 高风险违规，通常阻断（可人工确认例外） | 默认 `BLOCK` | NS-02 非生产域名、NS-05 明文 Token、NS-14 测试组件导出 |
| `MEDIUM` | 需要审查，默认不阻断但必须记录 | `REVIEW` → 人工确认后 `ALLOW` 或修复 | NS-13 权限过度、NS-16 WebView 配置、NS-17 本地残留 |
| `LOW` | 低风险配置问题，记录即可 | `ALLOW`（记录） | NS-18 屏幕隐私配置、NS-20 产物清单完整性 |
| `THIRDPARTY` | 第三方 SDK / 依赖 / 生态域名，不阻断但必须审计 | `ALLOW`（需白名单审计记录） | `plugins.flutter.dev`、`androidx.test`、`firebase` 相关域名 |
| `ALLOWLIST` | 已审计通过的第三方字符串，明确允许 | `ALLOW`（必须 `Signed-off-by` 审批） | 已审计 SDK 字符串（严禁条目除外：`token`、`password`、`secret_key`、`auth_credential`、`private_key`、`certificate_pinning_disabled`、`kTrustAllCertificates`） |

这确保第二份 APK 扫描报告中出现的 `private_key` 字段不会被简单误判为 `FAIL`（应进入 `CONTEXT_NEEDED` / `REVIEW`），而 `assets/mock/` 数据则正确识别为 `CRITICAL` / `HIGH` 并触发 `BLOCK`。

---

## 完整验证与动态能力测试（需构建环境 + 模拟器/真机 + 完整构建日志）

只有在真实构建环境、真实设备连接、完整构建日志可用时，才能完成以下完整验证：

- **NS-03**：`aapt2 dump xmltree` 完整解析 `AndroidManifest.xml`
- **NS-04**：真实设备运行 `adb logcat` 抓取业务流程日志，执行分级扫描
- **NS-05 + NS-17**：执行真实登录流程，检查 `Hive` / `SharedPreferences` / `Keychain` 存储状态
- **NS-08 + NS-19**：执行 `jadx` 反编译抽样，验证混淆映射文件可还原崩溃堆栈，执行 `SBOM` 对比
- **NS-09**：执行 `apksigner verify --print-certs --verbose` 完整签名验证
- **NS-10**：解析真实 `pubspec.yaml` / `build.gradle`，生成 `SBOM`，与构建产物逐项比对
- **NS-11**：使用真实构建样本测试 `REAL_SECRET_CANDIDATE` / `THIRDPARTY_REF` / `CONTEXT_NEEDED` 分类规则
- **NS-12**：解析真实 `Info.plist` / `NetworkSecurityConfig`，验证 `cleartextTraffic`、`certificate_pinning_disabled` 配置状态
- **NS-13**：解析完整 `manifest` 深度权限列表，与业务功能映射表对比
- **NS-14**：解析完整 `manifest` 提取所有 `exported` 组件，检测 `DebugActivity` / `MockServer` / 测试组件
- **NS-15**：执行真实深链触发（`adb shell am start -W -d ...`），验证 `open redirect` / `intent` 注入 / 参数绕过
- **NS-16**：运行时验证 `WebView` 配置（`JavaScript` 接口、`file://` 访问、`debugging` 状态）
- **NS-21**：完整执行 `FORBIDDEN_CAPABILITIES` 清单（`Oops_DevMenu_Trigger`、`DeepLink_DevHost_Open`、`Mock_Server_Connection`、`Certificate_Pinning_Bypass` 等）
- **SEC-012**：使用真实 `build.log` 验证构建参数完整性

人工/动态辅助验证标准化流程见 `docs/MANUAL_TEST_MATRIX.md`。

---

## 当前仓库交付状态

- ✅ **原始 9 条规则脚本**（`check_debug_isolation.py` ~ `check_binary_integrity.py`）
- ✅ **补充框架脚本**（`check_release_config.py`、`check_secret_context.py`、`check_component_exposure.py`、`check_network_security.py`、`check_permission_audit.py`、`check_intent_injection.py`、`check_webview_security.py`、`check_local_data_residue.py`、`check_screen_privacy.py`、`check_release_inventory.py`、`check_artifact_consistency.py`、`check_dependency_audit.py`、`check_forbidden_capability.py`）
- ✅ **策略文件**（`negative.rego`、`allowlist.yaml`、`forbidden_domains.yaml` 含分类规则）
- ✅ **测试框架**（`conftest.py`、`test_negative_security.py`、`test_dynamic_debug_trigger.py` 增强 `FORBIDDEN_CAPABILITIES` 清单、`test_self_gate_negative.py` 门禁自检）
- ✅ **文档**（完整中文 `README.md`、`test_matrix.md`、`docs/pipeline_diagram.md`、`docs/NEGATIVE_TEST_GUIDE.md`、`docs/MANUAL_TEST_MATRIX.md`）
- ✅ **CI 模板**（`ci-templates/gitlab-ci-negative-security.yml` 真实文件）
- ✅ **证据校验**（`validate_evidence_bundle.py` 拒绝 FRAMEWORK_READY/SKIPPED/UNKNOWN/缺失）
- ⚠️ **完整验证依赖外部环境**：构建产物（真实 APK/IPA）、构建日志（`build.log`）、`aapt2`、`jadx`、模拟器/真机、真实构建环境（用于完整 `SBOM`、熵值验证、动态能力测试）

---

## APK 扫描报告生成方式

> 说明：早期版本 README 曾引用一个随运行产物提交的具体报告样例（`results/evidence/DESKTOP_APK_SCAN/APK_SCAN_REPORT.md`），
> 该文件属构建产物、已按 `.gitignore` 规则移除，仓库不再包含。**报告改为每次运行时动态生成**。

对生产包执行反向检测后，标准报告由以下产物组成（均在 `results/` 下动态生成）：

- 基本信息（文件大小、构建时间、框架版本）——见 `results/evidence/NS-*.json`
- 完整规则映射表（每条规则状态、检测手段、发现内容、结论、修复建议）——见 `results/evidence/NS-*.json` 与 `report.md`
- 安全影响分析与门禁结论——见 `results/gate_decision.json`（`ALLOW` / `BLOCK`）
- 标准化 SARIF 报告——由 `python scripts/generate_sarif.py --results-dir results/ --output results/negative.sarif` 生成
- 人工/动态辅助验证记录格式——见 `docs/MANUAL_TEST_MATRIX.md`

典型违规示例：`NS-07 FAIL`（生产包含 `assets/mock/` 测试数据）应触发 `BLOCK`，须删除测试资源、重新构建并通过完整 CI 门禁后方可发布。

---

## 使用说明

1. **快速检查**：`bash run_all_negative_tests.sh --apk ... --output-dir results/`
2. **完整 CI 流水线**：参考 `ci-templates/gitlab-ci-negative-security.yml`（GitLab CI：build-app 同时构建 APK/IPA，双平台测试，release-gate 门禁，generate-sarif 报告）
3. **门禁执行**：`python scripts/gate_decision.py --evidence-dir results/ --policy-dir policies/ --allowlist policies/allowlist.yaml`
4. **证据审计**：每条规则生成 `results/evidence/NS-XX.json`，策略决策生成 `results/policy_decision.json`；证据完整性校验 `python scripts/validate_evidence_bundle.py --evidence-dir results/evidence`
5. **缺口追踪**：查看 `test_matrix.md` 和 `docs/pipeline_diagram.md` 了解完整 27 项基线状态与流水线位置

---

## 联系与维护

- **安全负责人**：审批白名单（`policies/allowlist.yaml`）、审查新规则、处理误报、确认 `REVIEW` 级别发现
- **开发团队**：修复 `FAIL` 测试项（如 `NS-07 Mock 数据`）、更新构建配置、清理构建产物中的测试/调试资源
- **CI 管理员**：维护流水线配置（`ci-templates/gitlab-ci-negative-security.yml`）、监控门禁状态、确保构建产物与构建日志完整可追溯
- **业务团队**：确认 `THIRDPARTY` 分类中的第三方 SDK 是否为业务必需、提供业务功能与权限映射关系（支持 `NS-13` 完整审计）



---

## 版本变更记录

### v1.0.1（2026-12-09）— 审查整改版

本次为系统性审查后的整体修复，涉及 20 项问题，按级别归纳：

- **P0 门禁链条**：新增 `scripts/rule_registry.py` 作为规则清单单一数据源（27 项），门禁与证据校验补齐 NS-22~29；`evidence_adapter.py` 输出改为 `status` + `rules[{id,status}]` 对齐 OPA 期望；`gate_decision.py` 新增 `--allowlist` 并注入 `input.allowlist`（缺失时默认拒绝）；`negative.rego` 统一放行语义与状态词表。
- **P0 一键脚本**：`run_all_negative_tests.sh` 的 Python docstring 改为 bash 注释；可选路径全部默认值化（消除 `set -u` 崩溃）；NS-22~29 统一支持 `--output-json`（新增 `scripts/ns_output.py`）；SEC-012 纳入执行序列；域名改为 `TEST_DOMAIN` 环境变量覆盖。
- **P1 文档与集成**：`test_matrix.md` 统一为 27 项 NS 口径；README 纳入 NS-22~29 与 `NS-22_29_STANDARD.md`、移除不存在的报告样例引用；CI 模板重构 `build-app` 依赖、补齐 `scripts/generate_sarif.py`；清理全部硬编码业务标识为通用占位符；`security/` 目录与根目录权威版本对齐（保留双树）。
- **P2 一致性**：统一 SKIP/SKIPPED 状态词表；`docs/retest_tracking.md` 补示例；`docs/environment_limitations.md` 修正 FAIL-OPEN 术语为 Fail-Closed。

所有规则脚本均通过 `python -m py_compile`，一键脚本通过 `bash -n` 语法校验。

### v1.0.2（2026-12-09）— 开箱即用版

- **新增 `scan.py` 统一扫描入口**：`python scan.py --apk app.apk` 一条命令完成扫描；自动发现配套产物、自动从 APK/IPA 提取内嵌 manifest/Info.plist、按平台选择规则、输出 HTML/JSON/SARIF、可选 `--gate` 门禁。
- **平台归属重构（rule_registry.py）**：新增 COMMON / ANDROID_ONLY / IOS_ONLY / ADVISORY 四层；iOS 不再被要求 Android 专属规则（16 项），Android 19 项；NS-21/NS-29/SEC-012 归为 advisory（执行但不成阻断项），门禁在真实产物下可收敛为 ALLOW。
- **修复 AXML 假阴性**：NS-12/13/15 改用 `shared/manifest_loader.py`（复用 axml_parser）解析二进制 AXML；实测含 dev 域名 + CAMERA 权限的样本现在正确 FAIL（此前 NS-15 误报 PASS）。
- **修复 NS-02 空 plist 崩溃、NS-13 权限大小写漏检**；自检测试更新为验证平台分层语义。
- 新增 `scripts/shared/manifest_loader.py`（明文/二进制 manifest 统一读取器）。

### v1.0.0
- 初始正式发布版本，21 项基线 + SEC-012。
