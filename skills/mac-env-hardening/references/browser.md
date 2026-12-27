# E 浏览器检查

首先核对用户选择的浏览器、配置文件和账号。日常 Chrome、独立调试目录和 RouteGuard 启动自检属于三个不同环境。任何一个通过都不能替代另两个。

## 只读本机调试会话

只有用户明确授权了调试访问，且已在独立配置文件中建立本机调试会话时使用。不要为本 Skill 启动、开放或复用来源不明的调试端口。Chrome 136 起普通默认数据目录受[额外调试限制](https://developer.chrome.com/blog/remote-debugging-port)，不要更改用户日常数据目录来规避限制。

```sh
node scripts/chrome_antipoison.mjs --allow-debug --identify
node scripts/chrome_antipoison.mjs --allow-debug --session "$SESSION" --check-only --scope location
```

第一条仅读取 127.0.0.1 上固定端口 9222 的调试版本元数据，返回本次会话摘要。用户确认预期配置文件后才调用第二条，其中 SESSION 取相同会话的摘要。调试接口本身无法证明用户账号和配置文件身份，报告中始终保留这一限制。

- `location` 需同时识别全局阻止、未勾选询问、允许例外列表已加载且为空。
- `policy` 仅检查显示的 DnsOverHttpsMode 和 WebRtcIPHandling 是否分别为 off、disable_non_proxied_udp。它们只是本配置约定的目标，不是对所有用户通用的强制建议。策略缺失或冲突应人工核实，受管设备遵循所属组织要求。
- `quota --site claude` 只核对请求来源的 IndexedDB 与 LocalStorage 使用量。可选 claude、www-claude、anthropic、www-anthropic、portal、console、platform。用量缺项返回 UNKNOWN。零用量无法独立证明 Cookie 或登录状态已清除。
- 所有调试检查仅创建本次临时标签页，结束时关闭并确认目标已消失。会话本身保持原状。收到退出信号时尽力清理。强制终止、连接断开或目标状态不明时核实本次临时页，不能关闭其他标签或调试服务。不要粘贴调试地址和页面原文。

## 账号与站点数据

默认不修改账户、不读 Cookie 值、不清站点数据。先告知预期影响。用户在正确账号中完成登录、验证码和设置操作。Google 核对 Web 与应用活动、个性化和时间轴。Facebook 与 Instagram 在各自账户中心单独检查站外活动。控件无法定位、需要重新登录或账号不明时停止，不能用空页面代替关闭证明。

如明确要求清理某个来源，先说明可能导致登出、丢失本地草稿或离线内容。逐一列明具体来源，经确认后在浏览器界面处理，分别读回 Cookie、IndexedDB、LocalStorage。不得批量清空整个浏览器。任何一项清理失败记 FAIL，无法读回记 UNKNOWN。

可选 `node scripts/chrome_antipoison.mjs --review-stdin --scope activity < "$OBSERVATION"` 对刚刚完成的人工核对进行一致性检查。只使用本机私有、无账号标识的记录。`observedAtMs` 必须是实际观察的 Unix 毫秒时间，最多 5 分钟。记录人工所见，禁止代填期望值。

| 范围 | 除 profileConfirmed、observedAtMs 外的字段 |
|---|---|
| activity | accountConfirmed、pageConfirmed 和 controls 对象。webApp、personalization、timeline 分别取 ON 或 OFF |
| meta | accountConfirmed、pageConfirmed、service 取 facebook 或 instagram，offPlatformActivity 取 ON 或 OFF |
| storage | sites 为已授权的来源简称数组，observations 每项含 origin 简称、rejected、readBack、cookies、indexedDB、localStorage。计数为非负整数 |

人工记录只会给出 USER_OBSERVATION_ONLY。不要把其结果记为独立设备探针通过。
