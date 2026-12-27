# D 配置、分流和快照

## 私有输入

真实节点和订阅地址在用户本机处理，文件仅本人可读写，建议目录 0700、文件 0600。不接收命令行中的真实 URL。`--input-json -` 仅接收重定向的标准输入。下面的虚构地址用于演示格式，不可用于实际联网。

```json
{"front":"socks5://demo:fake@first.invalid:9000","landing":"socks5://demo:fake@last.invalid:9001"}
```

单跳只提供 `single`。额外订阅使用 `subscriptions` 数组，成员是受信任的 HTTPS URL。也能用 `--front` 和 `--landing` 或 `--single` 分别传入私有文件，用 `--subscriptions-file` 提供每行一个 URL 的文件。不要混用两种输入方式。节点值可以是支持的 URI、明确的 JSON 对象或简单 YAML。遇到复杂 YAML、重复键、未识别的安全字段或非 TCP 传输时中止，先核对格式。

## 只检查、生成和验收

```sh
/usr/bin/python3 -IB scripts/build_clash_profile.py --input-json "$NODES" --check-only
```

第一项不写文件。明确要求生成后，用 `--output "$NEW_PROFILE"` 替换 `--check-only`，目标必须不存在。未提供额外订阅时自动使用单组。只有用户明确选择额外订阅后才加 `--require-subscription`。`--allow-non-routeguard` 不能忽略协议、密码、TLS 或端口要求。Hysteria2 在保护模式仅可用作前置。双跳时 PROXY 只列出落地节点，前置由 `dialer-proxy` 引用。

- 默认仅静态生成。若要求内核验证，写入命令加 `--test-mihomo`，核验已安装的应用、内核署名和版本后，在私有临时目录中禁网运行 `-t`。内核、地理数据或测试沙盒不可用就停止发布。禁止把 `--skip-mihomo-test` 当成通过。
- 生成器展示静态格式、内核接受、配置载入和流量四种独立结论。输出包含私密节点和订阅。`profileSha256` 用于固定候选文件。真实部署需另按[部署验收](deployment.md)比对。
- 导入会使 TUN、DNS、IPv6 和分流规则可能生效，额外订阅会产生下载和健康检查。导入前展示相关差异并保留原配置。基础模板含局域网、国内应用和部分服务直连项，可选 `--no-apple-direct`、`--no-remote-direct`、`--no-docker-direct` 和 `--no-tailscale-direct`。区域数据库规则仅在 `--cn-geo-fallback` 明确选择时添加。
- `--preset` 只读取私有、无凭据的 JSON，例如 `{"omit":["remote"],"categories":["media"],"strategy":"fallback"}`。策略还可选 url-test。分类可选 dev_downloads、gaming、media、social_media。预设不保存授权、用户数据来源或验证结果。

## 扫描需单独选择来源

仅获得盘点许可后使用 `/usr/bin/python3 -IB scripts/scan_split_routing.py`。默认仅扫描应用及部分应用标识。`--no-apps` 可只查指定来源。每一个 `--source` 只新增一个来源。

| 选项 | 允许读取 |
|---|---|
| `--source dev` | 包管理器、Docker、镜像源配置和相关环境变量，文件可能含令牌 |
| `--source shell` | SSH 和 shell 配置中的镜像线索，可能含个人路径 |
| `--source services` | 启动项名称、云存储目录和部分 CLI 目录的存在性 |
| `--source storage` | HTTPStorages 目录名，不读 Cookie 文件 |
| `--source clis` | 规定二进制目录中的文件名，不执行这些程序 |
| `--source legacy` | 本地代理配置正文，获准后可用 `--legacy-config` 只选指定文件 |
| `--source live` | 当前 lsof 和本地控制器连接快照。不会主动向外探测 |
| `--source bookmarks` | 书签本地处理，与访问记录分开 |
| `--scan-browser-history --days 7` | 复制选中历史库及相关 WAL 等到私有临时目录，按访问记录时间统计，结束后清理临时目录 |

`--history-file` 可限制具体浏览器文件。若主文件和 WAL 等配套文件在复制过程中变化、出现重复来源、符号链接或读取失败，会标记结果不完整并停止导出。此时先等浏览器停止写入，在获准范围内重新预览。没有提供该选项时，会在已知浏览器的多个用户配置文件中查找。需用户明确接受这一范围。时间窗含开始、不含结束。域名聚合采用内置多级后缀表，不能覆盖所有公共后缀，需人工复核。默认只显示数量，`--details` 可能显示域名，限本机查看。

## 只使用确认过的列表

1. 先给候选计数。用户同意保存清单后，在同一次扫描加 `--export-rules "$RULES" --include feishu` 等明确选择。保存规则时必须显式提供 `--include`，可选指定 ID、recommended、browser_cn 或 legacy_direct，不默认扩大到所有类别。缺少必需来源或无有效候选时不导出。
2. 在本机查看实际文件，确认每一项、影响的应用及域名范围。记录 `snapshotSha256`。未识别条目不会加入，另行说明需人工处理的数量。
3. 生成器使用 `--extra-direct-file "$RULES" --extra-direct-sha256 "$DIGEST"`。选定清单中只有内置目录列出的应用路径规则可再加 `--approve-catalog-processes`。额外组文件需 `--extra-sub-file` 和 `--extra-sub-sha256`。不会再次扫描。文件变化需重审，不能自动刷新摘要。
4. 最终按 [Mihomo 匹配顺序](https://wiki.metacubex.one/en/config/rules/)检查保护域名、UDP、应用、域名、订阅组和最后的 MATCH。自定义规则仅限 DOMAIN 和 DOMAIN-SUFFIX。任意通配、进程、IP、逻辑表达式或隐式改组一律交人工复核。
