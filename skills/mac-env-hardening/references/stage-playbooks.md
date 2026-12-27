# A 部署与恢复顺序

只咨询时不运行命令。所有示例从本 Skill 目录执行。确认用户允许读取当前运行环境后，先检查 `xcode-select -p` 和 `/usr/bin/python3 -V`。脚本需要 Python 3.9+。完整运行配置比对另需受信任的 Python 和 PyYAML，浏览器模块另需 Node 22+。缺依赖时先告知影响。

## 八阶段看板

| 阶段 | 操作与放行条件 |
|---|---|
| 1 范围 | 区分基础版、完整版和独立模块。记录不改 DNS、离线或不能断线等约束 |
| 2 预检 | 查所需运行时、管理员条件、设备归属、恢复通道和软件身份。明确当前限制。仅本机体检可在这里结束 |
| 3 计划 | 按[配置与分流](profiles.md)生成新文件并在本机核对差异。用[验收规范](deployment.md)固定输入、范围和必需项。不同变更模块各有计划 ID |
| 4 依赖 | 维持原网络，准备官方来源、发布者、摘要和旧版。只安装获批项目，系统扩展授权由用户操作 |
| 5 切换 | 在 Clash Verge Rev 中保留原配置，手动导入候选，确认服务模式、选中的出口和 TUN。确有必要才调整一个获批的网络服务，逐项核对实际值 |
| 6 可选项 | 只有用户要求才分别进行 B、D、E、F 或偏好调整。重置缓存和合并权限分开验收 |
| 7 保护 | 完整版先保存工作，确认 Santa 可用、目标及前置和落地节点正确。用户在 RouteGuard 中检查配置、核对出口并决定启用。基础版跳过 |
| 8 验收 | 重新读取最终状态。用冻结的验收计划比对每一项，披露未证实的流量、身份和设备行为 |

看板表示当前实测覆盖范围。DEFINED 表示范围或计划已定义。启动产品、导入配置、操作系统授权、启停保护均需在相应产品中完成。脚本不自动点击这些控件。要求绝不中断连接时止于预检和离线文件。即使有备用通道也不能保证无中断。

## 依赖来源与身份

`scripts/download_deps.sh PRODUCT --dry-run` 只查是否存在，PRODUCT 取 clash、chrome、santa 或 routeguard。`ALREADY_PRESENT` 仅表示路径存在。`--assess-installed` 核对发行身份和系统评估。需联网时先获准，系统评估也可能由 macOS 联系 Apple。`--open-release` 只在默认浏览器打开指定官方发布页，下载由浏览器处理，保留隔离属性。

| 产品 | 固定来源 | 处理范围 |
|---|---|---|
| Clash Verge Rev | [发布页](https://github.com/clash-verge-rev/clash-verge-rev/releases) | 核对精确版本、主机架构、Bundle ID 和团队 JPH3Z7PPBB。签署者更换必须重新审查 |
| Chrome | [官方渠道](https://www.google.com/chrome/) | 仅稳定版通用 DMG，核对团队 EQHXZ8M8AV。滚动更新导致摘要不符须重审 |
| Santa | [官方发布](https://github.com/northpolesec/santa/releases)和[安装包定义](https://github.com/northpolesec/santa/blob/b2ad0227d89f6e517bdcb7bd644bee22a223bfc0/Conf/Package/package.sh) | 只核验标准 PKG、团队 ZMCG7MLDV9 及包 ID。已安装绝不自动重装。安装、升级和扩展权限使用厂商流程 |
| RouteGuard | [项目说明](https://github.com/CharloChan/RouteGuard)与[使用说明](https://github.com/CharloChan/RouteGuard/blob/main/docs/USAGE.md) | 自签名版本须人工核验来源与构建。只在信任建立后用独立保存的 CDHash 对照验收，禁止把待验应用自身的结果直接当成信任基准 |

### 只为用户目录应用准备安装

来源清单须是本人持有的 `0600` JSON，摘要来自独立核验的可信发布元数据。以下无效摘要专为展示结构。版本、架构、文件名和 URL 必须匹配，禁止第三方镜像自行决定发布者或摘要。

```json
{"version":"2.5.10","arch":"arm64","sha256":"REPLACE_WITH_INDEPENDENT_SHA256","url":"https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.5.10/Clash.Verge_2.5.10_aarch64.dmg"}
```

仅在获准暂存、只读挂载 DMG 和执行系统安全评估后，调用 `scripts/download_deps.sh clash --plan --manifest "$MANIFEST" --artifact "$DMG"`。首次安装目标是现有的 `~/Applications`，对已验证且由用户拥有的旧版升级还需 `--upgrade-user-app`。暂存和核验均完成才产生计划。使用[恢复说明](recovery.md)中的动作，保留产品名，例如 `scripts/download_deps.sh clash --verify "$ID"`。不会覆盖系统目录应用。若应用依赖系统目录或特权服务，按厂商说明人工安装和复核。

Santa 使用 `scripts/download_deps.sh santa --verify-package --manifest "$MANIFEST" --artifact "$PKG"`。只接受官方 `santa-版本.pkg`。`VERIFIED_PACKAGE_ONLY` 不表示已安装。清单格式和允许的源路径以 [installations.py](../scripts/installations.py) 为准。

## 精确到服务的系统修改

`scripts/harden_system.sh --list-services` 列出支持的实体服务。只选一个 UUID。不要把完整列表发到聊天中。系统更改仅支持个人、无管理且有本地恢复条件的会话。若有特殊组织策略，即使设备未登记 MDM，也不得声明为个人设备。不要替用户假定下列条件成立。

```sh
scripts/harden_system.sh --dry-run --personal-device --service-id "$SERVICE_ID" --allow-interruption --recovery-ready --https-proxy off
```

- `--dry-run` 仅预览，`--plan` 保存私有计划。未明确批准不可应用。更改前在本机检查服务名、ID、旧值和预期值。网络参数可选 `--http-proxy off`、`--https-proxy off`、`--socks-proxy off`、`--pac off`、`--ipv6 automatic|off`、重复的 `--dns` 或 `--clear-dns`。清空静态 DNS 后回到自动模式。不得随意推广到所有服务。
- `--remote` 表示远程，`--out-of-band` 仅在确认独立恢复通道后采用。`--no-disconnect` 和 `--preserve-dns` 是硬约束，脚本会阻止此类网络切换。TUN 的 DNS 接管也在约束内。
- 偏好与网络分别计划。`--timezone` 只在用户明确要求且系统自动时区已关闭时使用。`--sleep-ac` 与 `--sleep-battery` 分别设置分钟数，0 会禁止相应供电条件下的空闲休眠。语言与定位保留在系统界面人工设置。
- 变更命令只使用 `sudo -n`，不收集密码，不自动批准或续期。无现成授权时停止并报告。读回失败后按[恢复说明](recovery.md)处理，不反复提交。
