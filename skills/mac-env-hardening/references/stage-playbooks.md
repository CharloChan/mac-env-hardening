# v2.5.1 操作说明

仅按明确请求执行相应段落。使用 macOS 命令行工具中的 Python 3.9 或以上。先确认 `xcode-select -p` 成功并检查 `/usr/bin/python3 -V`。缺少运行时先说明依赖。

## A 配置

离线输入用仅本人能访问的目录和 `0600` 文件。示例只用于测试，`.invalid` 无法提供服务。

```json
{"front":"socks5://demo:fake@first.invalid:9000","landing":"socks5://demo:fake@last.invalid:9001"}
```

也可只给 `single`。额外组在 JSON 里增加 `subscriptions` 数组，成员必须为 HTTPS 地址。只检查不写入。生成授权后把第二条命令中的路径改为明确的本地新文件。

```sh
/usr/bin/python3 -IB scripts/build_clash_profile.py --input-json /path/to/private/nodes.json --check-only
/usr/bin/python3 -IB scripts/build_clash_profile.py --input-json /path/to/private/nodes.json --allow-single-group --output /path/to/private/candidate.yaml
```

双跳与单组互不冲突。指定额外订阅时换用 `--require-subscription`。导入或启用前，单独核对可信客户端、内核、规则、管理策略与恢复入口。远程不能断线或组织禁止 DNS 接管时仅做预检。不要切换网络或启动保护。激活保护可能退出所选应用或断网，先保存工作。

## B 退出和数据

只退出时使用产品内的退出登录或 Claude Code 的 `claude auth logout`，由用户在目标账号中完成。只退出保留对话、设置、项目与技能。进程、钥匙串元数据、账号状态分别报告。`scripts/claude_clean.sh --audit` 只查进程。单项 `--keychain-service` 需要单独授权。修锁、重置、卸载或删除密钥暂停。不要手工绕过。

## C 体检

`scripts/audit_env.sh --mode local` 只核查主解析器存在。`--expected-dns` 可重复指定预期地址。`--expected-tz` 指定预期时区。明确同意对外请求才加 `--check-ip`，会请求 ipinfo.io，网络失败时尝试 api.ipify.org。仅获得 IP 时，时区为未知。基础版和完整版当前缺少部署证据，因此保留 UNKNOWN。

## D 分流

仅获授权后使用 `/usr/bin/python3 -IB scripts/scan_split_routing.py` 做应用盘点。`--source` 分别选择 dev、services、storage、clis、legacy、live 或 bookmarks。历史需要 `--scan-browser-history --days 7`，会短暂复制数据库并在本地处理完整 URL。默认报告数量。`--details` 可能显示域名，限本地查看。导出是待审候选，不能直接覆盖现有配置。只接受明确的 DOMAIN 或 DOMAIN-SUFFIX 规则。

## E 浏览器

Node 22 以上。用户确认本机调试会话和配置文件后，`node scripts/chrome_antipoison.mjs --check-only --allow-debug --scope location` 检查定位。改用 `--scope policy` 检查策略。无匹配控件时保留 UNKNOWN。脚本不会启动浏览器，不读取全部 Cookie，不关闭原会话。站点数据和账户操作另行决定。
