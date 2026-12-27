# B Claude 本地数据与通用恢复

## 先区分目标

| 用户请求 | 最小操作 | 需要保留或单独判断的对象 |
|---|---|---|
| 只退出 | 先区分桌面端或 Claude Code。桌面端用应用内退出，Code 使用官方 `claude auth logout` 或会话内 `/logout` | 项目、历史、技能、设置、浏览器数据保持不动。不同客户端单独确认 |
| 修锁 | `--stale-lock` 只接受本人 `~/.claude/.oauth_refresh.lock` 普通私有文件，内容是 PID 数字或仅含整数 pid 的 JSON，至少 15 分钟且对应进程已不存在 | 锁目录、陌生格式、PID 在用或查询受限都不处理 |
| 重置桌面缓存 | `--desktop-cache` 仅移动 `~/Library/Caches/com.anthropic.claudefordesktop` | 不触及登录凭据、会话、项目、设置和其他缓存。不能宣称已完全重置 |
| 保护权限配置 | `--permission-rule` 只对已有、有效、本人私有的 `~/.claude/settings.json` 合并针对 security 命令的两项 Bash 拒绝规则 | 先保留原始字节，保留其他配置，合并后读回。规则不能保证所有工具或间接调用都被阻止 |
| 移除用户应用 | `--user-app` 验证签名、应用标识和系统评估后只移动 `~/Applications/Claude.app` | 保留本地数据。系统目录应用、CLI 包、后台组件、钥匙串及不可逆删除按官方流程独立处理 |

只说“清理”先询问具体目标和保留范围。不要把退出升级为重置。`scripts/claude_clean.sh --logout-guide code` 仅输出指引。用户完成后可在本机用[官方身份状态](https://code.claude.com/docs/en/cli-reference)核对。`--check-logout-stdin` 只判读已给出的 `{"code":1,"status":{"loggedIn":false,"authMethod":"none"}}` 格式，必须来自当次实际检查。不要把示例当作真实凭证。`scripts/claude_clean.sh --audit` 只查进程。明确获准后可加 `--keychain-service 'Claude Safe Storage'` 等固定服务，以元数据判断是否存在，不读取密码，不删除任何钥匙串条目。

## 计划和确认

脚本从不自动重置所有目录。用户已确认具体目标后，先预览差异。若缓存有敏感内容，提前说明完整性校验会读取其中的文件。应用核验可能调用 Gatekeeper。退出相关进程后再计划。以下每条命令对应独立的用户意图，不能整段依次执行。

| 目的 | 命令 |
|---|---|
| 只预览 | `scripts/claude_clean.sh --desktop-cache --dry-run` |
| 保存本次计划 | `scripts/claude_clean.sh --desktop-cache --plan` |
| 执行已同意的差异 | `scripts/claude_clean.sh --apply "$ID" --confirm "$APPROVAL"` |
| 只查现状 | `scripts/claude_clean.sh --verify "$ID"` |
| 经复查继续 | `scripts/claude_clean.sh --resume "$ID" --confirm "$APPROVAL"` |
| 依用户要求恢复 | `scripts/claude_clean.sh --rollback "$ID" --confirm "$RECOVERY"` |

`ID`、`APPROVAL`、`RECOVERY` 分别来自同一份计划的 `plan_id`、`confirm`、`rollback_confirm`。摘要把操作和计划绑定，不能代替真实操作授权。执行与恢复摘要不同。待执行步骤的首次授权窗口 15 分钟。过期需重做差异，已经提交的动作先调查。系统变更将脚本换为 `scripts/harden_system.sh`，用户目录安装则换为 `scripts/download_deps.sh clash` 或 `scripts/download_deps.sh chrome`。不要向执行命令补加原目标参数。所有计划均需在创建它的本机用户下使用。并发写入会被同一用户目录的文件锁拒绝。

## 数据在哪里

- `~/Library/Application Support/mac-env-hardening/v2.6/` 是本机受限目录。计划包含选择、变更前后值或验证指纹，权限为目录 0700 和文件 0600。老的代理 URL 不会原样进入记录。安装暂存位于其中的 `install/编号/`。
- Claude 的恢复副本位于原目标父目录的 `.mac-env-hardening-recovery/编号/`，编号取预览后正式计划的 `recoverySlot`。缓存、锁和应用用同文件系统不可覆盖移动。设置用原子交换，回滚时保留更改后的 `after.json`。
- 不把记录、备份或用户配置提交版本库或导出诊断包。未自动删除恢复副本。验收完毕并经用户确认后才处理保留期限。日常保存或备份这些私有目录时按敏感信息处理。

## 中断后如何判断

| 现状 | 动作 |
|---|---|
| 记录缺失或校验不通过 | 只重建预览，禁止根据猜测复写旧值 |
| READY，且仍为原值 | 重新核对环境、目标和授权有效期，满足条件才继续 |
| 已提交但证据不完整 | `--verify` 后再判断。当前已是目标值时 `--resume` 只复核该步并记 OBSERVED。归属不明时不自动回滚 |
| 当前不同于原值与预期值，或同路径对象被替换 | 停止覆盖，保留恢复位置，用户核实外部变更 |
| 状态为 VERIFIED，仍是本次持有的值 | 可按依赖逆序恢复，并逐项读回。RESTORED 表示回到原状态 |
| 已更换服务、重启、睡眠唤醒、保护接管、恢复失败 | 自动操作停止。保存私有记录并使用受信任的人工恢复入口。禁止重复删除、重复安装或改写保护规则 |

若网络受影响，先从独立控制台确认当前保护状态。按产品维护流程恢复可用性，检查原有网络服务和原配置。避免直接修改 PF、Santa 或 RouteGuard 的规则和文件。未证明恢复完成时报告具体未恢复项。
