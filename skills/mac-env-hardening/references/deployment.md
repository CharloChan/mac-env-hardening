# C 本地体检和部署验收

## 只做本地检查

仅在用户要求设备体检时运行。下面第一条读取当前未限定范围的主 DNS。第二条加上明确的目标。示例地址来自文档保留段，实际使用需替换。

```sh
scripts/audit_env.sh --mode local
scripts/audit_env.sh --mode local --expected-dns 192.0.2.53 --expected-tz Etc/UTC
```

默认不查外部 IP、钥匙串、登录状态、历史或活动连接。主 DNS 存在只证明有解析器。访问 ipinfo.io 的授权明确后才加 `--check-ip`，网络失败还会请求 api.ipify.org。第二个来源仅有 IP 时，时区匹配仍为 UNKNOWN。`--offline` 禁止主动外部查询，要求的外部证据仍为 UNKNOWN。禁止用普通进程的出口代替保护链路证据。完整版可以只读取 RouteGuard 已有的本机自检记录，但 `--offline` 下实际出口一律标为 UNKNOWN，不能据此通过完整版。它不会关闭其他应用的网络活动。若要求整机绝对不产生流量，只在已有隔离环境中进行已获准的检查。

## 基础版与完整版

完整比对需要有 PyYAML 6 的可信 Python 3.9+。可用 `python3 -IB -c 'import yaml; print(yaml.__version__)'` 检查依赖。系统包装脚本用 `/usr/bin/python3`，其隔离环境没有 PyYAML 时会给出 `PY_YAML_REQUIRED`。可按下面命令明确使用已准备好的解释器。不要自动全局安装依赖。

验收仅在用户同意读取获批配置、指定运行文件、客户端状态和相关系统信息时执行。规范文件用本机私有 JSON。不要向聊天发送真实路径、目标或 IP。候选摘要取自生成器输出的 `profileSha256`。以下仅为结构示例。

```json
{
  "profile": "/absolute/private/candidate.yaml",
  "profile_sha256": "REPLACE_WITH_GENERATOR_DIGEST",
  "runtime": "service",
  "expected_dns": ["192.0.2.53"],
  "subscription": false
}
```

- `runtime` 取 `service` 或 `verge`，前者读取系统服务用户目录下的 runtime/config.yaml，后者读取 Clash Verge Rev 应用支持目录的 clash-verge.yaml。只支持标准服务模式的本地 Unix 控制器。禁止自动尝试自定义 TCP 控制器或发现口令。
- `expected_dns` 是明确批准的实际主解析器集合。`subscription` 与候选文件的提供者配置一致。如果本次有已批准的系统变更，加入 `network_plan` 和实际系统计划 ID，纳入独立读回。直接使用已有配置且未改系统设置时省略。
- 基础版可另外指定 `expected_ip`。只有明确同意外部请求才用 `--check-ip` 采集。没有当前授权就保持未知。时区检查是独立证据，不能用来推断账号地区。
- 完整版需要额外四项证据，包括兼容平台、Santa、保护目标、实际链路。向上面的对象增加以下三个字段，目标列表必须精确相同，最多 16 项，`kind` 为 app 或 cli。`guard_cdhash` 取独立可信记录，不能从同一个待核文件自行建立信任。

```json
{
  "expected_ip": "192.0.2.9",
  "guard_cdhash": "REPLACE_WITH_INDEPENDENT_40_HEX_CD_HASH",
  "targets": [
    {"kind":"app","path":"/Applications/Example.app","bundleID":"org.example.demo"}
  ]
}
```

先决定范围。获准保存计划后使用 `--plan`。它只冻结范围和输入摘要，不发送探测或启用服务。终验带同一规范和范围参数运行 `--verify`，每次重新读取状态。`--offline` 和 `--check-ip` 也要与计划一致，不能在复查时扩大访问范围。单次只读检查可以省去这两个选项。`$SPEC` 是授权读取的规范文件路径，`$AUDIT_ID` 是上一步的计划标识。

```sh
python3 -IB scripts/entry.py audit --mode basic --spec "$SPEC" --plan
python3 -IB scripts/entry.py audit --mode basic --spec "$SPEC" --verify "$AUDIT_ID"
```

完整版将两条命令中的 `basic` 都替换为 `full`。验收计划与安装、系统修改、本地数据的事务计划不能混用。换网、睡眠唤醒或切换目标后重新检查，旧报告不能复用。

## 结果如何解释

| 必需项 | 判定依据 | 不能得出的结论 |
|---|---|---|
| 应用与内核 | 应用签名、Bundle ID、签署团队、架构、包内内核签名及版本与本机服务报告的一致性。当前识别 Mihomo 1.19.x | 版本相同无法独立证明正在运行的每一字节 |
| 配置载入 | 候选文件摘要、本机运行文件的节点、分组、提供者、DNS 和规则，及控制器实际顺序、禁用状态和选择 | 无法比对的重写、认证接口或规则类型保持未通过 |
| TUN 与 DNS | 核心配置、接口、路由查询、主解析器集合与劫持配置符合计划 | 是本地路径证据。未抓取设备全部网络流量。局域网解析器路径不能证明接管时记 UNKNOWN |
| Santa | 验证应用及 CLI 签名、系统扩展处于激活并启用状态、守护进程返回 Monitor、Lockdown 或 Standalone 模式，其他模式须人工确认 | 不扫描其他应用的隐私权限 |
| RouteGuard | 已信任版本、服务、套接字、客户端、配置文件、双跳绑定、目标、GUARDED、25 个自检项与各自时效、实际出口 | 启动时独立浏览器自检不能代表日常 Chrome。守护进程的自检不等同于每个应用均有独立抓包 |

当前适配按 [RouteGuard 状态](https://github.com/CharloChan/RouteGuard/blob/9840e72b587f9c0c7efe1a9ab744d1c7887ab74f/daemon/resident.py)和[健康检查](https://github.com/CharloChan/RouteGuard/blob/9840e72b587f9c0c7efe1a9ab744d1c7887ab74f/daemon/health.py)核对。适用平台按上游要求为 Apple Silicon、macOS 14+。只读取已有证据，不触发新的保护自检。若未确认新版本的身份、字段和时效语义，停止放行并更新适配测试。
