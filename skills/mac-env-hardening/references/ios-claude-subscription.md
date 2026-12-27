# F iOS 客户端草稿

先选择客户端和实际版本。使用[私有输入](profiles.md)中的单跳或双跳格式，不含额外订阅。仅预览无需指定版本，不写文件、不连接节点。实际导出必须指定版本。若已提供版本，预览也要带上该版本。遇到 `UNREVIEWED_CLIENT_SERIES` 时停止，不能省略版本来放行。例如 Stash 3.2.4 不在当前支持范围。

```sh
/usr/bin/python3 -IB scripts/build_ios_claude_sub.py --input-json "$NODES" --client singbox --client-version 1.12.20 --check-only
```

获准保存后把 `--check-only` 改为 `--output "$NEW_FILE"`。单个 singbox 和 stash 为新文件，shadowrocket 和 all 为不存在的新目录。多文件先在同一文件系统的私有目录内准备和核对，最后整目录发布。旧目标不覆盖。

| 客户端 | 允许生成的版本系列 | 需要额外验证 |
|---|---|---|
| singbox | 1.12.x、1.13.x | 双跳使用 detour。测试用 1.12.20 与 1.13.0 桌面核心执行 check。iOS 客户端实装、权限与实际流量另验 |
| stash | 3.3.x | [代理链](https://stash.wiki/proxy-protocols/dialer-proxy)使用 dialer-proxy。确认 iOS 实际版本支持规则、DNS 和链路 |
| shadowrocket | 2.2.x | 规则与节点订阅分别生成。双跳导出需明确选择 `--allow-manual-chain`，由用户在设备端设置链路并验证。导入两份文件本身不证明双跳成立 |

`--client all` 需分别传 `--client-version singbox=1.12.20 --client-version stash=3.3.0 --client-version shadowrocket=2.2.94`。这只是格式示例，版本换成本机实际值。任一目标不能表示安全属性时阻止整组导出。可单独选择确实支持的目标。遇到带 TLS 的 SOCKS、未支持的指纹或传输选项时，不要删掉安全字段强行生成。细节见[能力表](../scripts/ios_capabilities.py)。

默认不额外放行后台应用。启用 `--keep-cn-bg-direct` 会改变部分域名的路由，需要用户明确选择。输出含明文凭据或可逆的 Base64。默认仅保存在本地。传输前单独确认接收设备和保留期限，可选 [AirDrop](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web)。已关闭 HTTP、二维码和局域网监听。设备端必须核验导入、证书、DNS、路由和预期双跳，失败则恢复原配置，报告 UNKNOWN 或 FAIL。
