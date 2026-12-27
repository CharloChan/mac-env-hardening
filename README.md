# mac-env-hardening v2.5.1

macOS 配置与网络隐私检查 Skill。提供本地审查、离线配置生成、分流盘点、浏览器与 iOS 草稿等六个入口。[查看使用说明](skills/mac-env-hardening/SKILL.md)。

## 本次安全修复

- 严格区分配置检查、运行时验证和实际用户授权。默认无外部 IP 请求。进程、钥匙串、DNS、时区或保护状态无法确认时返回未知。
- 配置输入改用本人受限文件或重定向的标准输入。输出从创建起限制为 `0600` 且不覆盖旧文件。只提供脱敏状态和错误码。错误的内联参数在脚本启动前可能已进入 shell 历史，请勿传入真实凭据。
- 旧的批量清理、系统写入、自动替换安装和 HTTP 分发已暂停。`--yes` 无法重新开启。旧版调用者须先迁移。
- 只访问获准的额外数据源。浏览历史按时间窗口内实际访问次数统计。浏览器仅检查显式选择的本地调试页面。禁用广泛的自定义规则注入。

## 离线测试

在仓库根目录执行。Python 3.9+，Node 22+。生产脚本使用标准库。矩阵测试另需 PyYAML。测试用虚构节点和临时数据。只有指定经验证的本地内核才执行 `-t` 测试。

```sh
python3 -IB -m unittest discover -s tests -p 'test_*.py'
node --test tests/browser.mjs
python3 -IB tests/matrix.py
```

需要真实内核校验时，在最后一行追加 `--engine '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'`。这会使用应用自带的地理数据。离线校验不启动代理、不导入或切换配置。运行结果不能替代真实设备验收。
