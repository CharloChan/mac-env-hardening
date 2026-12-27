# mac-env-hardening v2.6.0

给 Mac 用户的网络隐私检查、配置生成和可恢复操作 Skill。六个入口可以独立使用。先看[主指引](skills/mac-env-hardening/SKILL.md)。只咨询能力、评估仓库或提供节点时，不检查本机。不要把真实节点、凭据、历史、原始诊断输出或含秘密的文件放到会话或仓库中。

| 入口 | 能做什么 | 进一步了解 |
|---|---|---|
| A 部署 | 按八阶段安排预检、候选配置、应用身份、系统变更和验收 | [部署顺序](skills/mac-env-hardening/references/stage-playbooks.md) |
| B Claude | 指导独立退出，按明确目标移动缓存、过期锁、用户目录应用或合并权限规则 | [保留与恢复](skills/mac-env-hardening/references/recovery.md) |
| C 体检 | 按本机、基础版、完整版汇总当前证据，未证实项保留 UNKNOWN | [验收规范](skills/mac-env-hardening/references/deployment.md) |
| D 分流 | 单跳或双跳配置，按需选择额外订阅和扫描来源，批准后固定规则清单 | [配置与扫描](skills/mac-env-hardening/references/profiles.md) |
| E 浏览器 | 检查明确授权的本地 Chrome 调试会话，或核对用户提供的近期观察 | [浏览器检查](skills/mac-env-hardening/references/browser.md) |
| F iOS | 为指定版本的 sing-box、Stash、Shadowrocket 制作本地草稿 | [导出与限制](skills/mac-env-hardening/references/ios-claude-subscription.md) |

## 最小试用

将完整的 `skills/mac-env-hardening/` 目录作为一个 Skill 使用。保留脚本、说明、资源和可执行位。下面的命令在仓库根目录运行，仅使用合成样本和临时目录，无需管理员权限、真实节点或账户。

```sh
/usr/bin/python3 -IB skills/mac-env-hardening/scripts/selftest.py
```

期望 `status` 为 `PASS` 且 `liveSystem` 为 `NOT_TESTED`。若使用独立安装目录，则从该目录执行 `/usr/bin/python3 -IB scripts/selftest.py`。不要直接导入资源模板。模板须先由生成器填充和校验。

## 版本迁移与边界

- **v2.5.1 安全修复**　限制旧的批量清理、全网卡变更、自动覆盖安装和 HTTP 分发，默认不访问外部 IP，敏感输入改用私有文件或重定向标准输入，修复错误成功判定。此版本只作迁移对照。iOS 的 sing-box 格式修正包含在 v2.6.0。
- **v2.6.0 操作模型**　对受支持的修改使用 `--dry-run`、`--plan` 和独立的 `--apply`、`--verify`、`--resume`、`--rollback`。网络服务、本地数据、用户应用分别保存计划。验收计划只接受自己的范围和输入。旧的 `--yes` 不能批准写入。旧式不可逆清空、管理员自动安装和明文分发继续关闭。
- **分离检查与变更**　`--check-only` 只检查。单组不需要额外订阅。浏览历史和活跃连接需要单独选择。已有输出不覆盖。预览、保存、内核校验、导入和真实流量分别报告。配置生成成功后不要自动切换网络。
- **使用条件**　支持 macOS 的 zsh、Python 3.9+。浏览器脚本需 Node 22+。解析实际运行 YAML 和执行矩阵需安装于可信解释器的 PyYAML 6。系统 Python 缺少此依赖时请按[验收规范](skills/mac-env-hardening/references/deployment.md)选用已准备好的解释器。完整版面向 Apple Silicon、macOS 14+，需可核实的双跳、Santa 和 RouteGuard。基础版不依赖这些保护组件。
- **权限和恢复**　遇到受管设备、无法确认网络控制权、不可中断的远程连接或不完整的旧值时，停止有关切换。备份和计划留在用户本机。遇到错误先看[故障处理](skills/mac-env-hardening/references/troubleshooting.md)。脚本成功只表示所请求的具体动作成功。退出码 1 表示未通过或证据不足，2 表示参数或协议错误。

## 复现自动化测试

在仓库根目录使用可信工具运行。macOS 专属文件交换测试在其他平台会跳过。测试模拟系统命令、身份、服务响应与故障，不向真实账户提交动作。

```sh
python3 -IB -m unittest discover -s tests -v
node --test tests/browser.mjs
python3 -IB tests/matrix.py
python3 -IB tests/ios_matrix.py
```

如已独立核实本机校验器，可执行以下扩展测试。`MIHOMO` 指向含配套数据库的 Clash Verge Rev 包内内核。`SINGBOX_112`、`SINGBOX_113` 指向相应版本的独立校验器。测试使用传入的可执行文件，不能将未信任的下载或用户输入当作路径。

```sh
python3 -IB tests/matrix.py --engine "$MIHOMO"
python3 -IB tests/protocol_matrix.py --engine "$MIHOMO"
python3 -IB tests/ios_matrix.py --engine "$SINGBOX_112" --engine "$SINGBOX_113"
```

这些检查覆盖 96 种 Mac 规则组合、48 种协议组合和每个 iOS 客户端 96 个草稿。Mihomo 仅校验配置，sing-box 仅执行 check。控制器、TUN、DNS、受保护应用与 iPhone 实际效果仍需在可恢复的测试环境中验收。
