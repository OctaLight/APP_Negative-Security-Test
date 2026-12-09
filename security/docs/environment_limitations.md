# 环境限制说明

当前仓库运行依赖以下外部工具（环境不可用时相关规则无法完全验证）：
- apktool / jadx / aapt2 / adb (Android 解析/运行时验证)
- apksigner / codesign (签名验证)
- unzip / python3 / pytest

无构建输入（APK/IPA）时：动态规则返回 `SKIP`（不允许直接 PASS）；静态规则在无输入时以 **Fail-Closed（失败即阻断）** 逻辑处理——证据缺失或非 PASS 状态一律导致门禁 `BLOCK`，绝不因环境缺失而默认放行。完整行为验证仍需真实构建产物。

> 术语说明（2026-12-09 修订）：原文"FAIL-OPEN 阻断逻辑"存在矛盾——FAIL-OPEN 指"失败即放行"，与本框架的安全原则相反。正确术语为 **Fail-Closed（失败即阻断 / 默认拒绝）**。状态词表统一为 `PASS / FAIL / REVIEW / SKIP`，历史 `SKIPPED` 由 `rule_registry.normalize_status()` 归一化为 `SKIP`。
