# iOS 离线转换

先明确目标客户端和版本。使用[输入格式](stage-playbooks.md)中的单节点或双节点私有文件，不含额外订阅。

```sh
/usr/bin/python3 -IB scripts/build_ios_claude_sub.py --input-json /path/to/private/nodes.json --client singbox --check-only
```

可选 singbox、stash、shadowrocket 或 all。获准写入后，将 `--check-only` 替换为 `--output` 和新路径。多文件请选择空的私有目录。Shadowrocket 的规则与节点订阅分开交付，需要核实客户端中的实际链路。Base64 不能保护秘密。转换报错时不要从输入中删除安全选项来强行通过。

默认保留在本机。传输需单独决定接收设备和保留期限，可选 [AirDrop](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web)。禁止使用明文 HTTP 发送。真机导入、证书验证、DNS 和路由行为须另验。
