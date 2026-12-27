# 故障定位

先读退出码和 JSON 范围。0 表示所请求的动作已完成，1 为失败或证据不足，2 是输入、范围或协议错误。`PLANNED`、`PREVIEW_ONLY`、`ALREADY_PRESENT`、`STATIC_VALID`、`VERIFIED_PACKAGE_ONLY`、`RESTORED` 均只描述相应步骤。

| 现象或原因码 | 最小处理 |
|---|---|
| INPUT_MUST_BE_PRIVATE 或路径拒绝 | 用当前用户私有的普通文件，不要用共享目录、符号链接、硬链接、路径回退或内联秘密 |
| DESTINATION_EXISTS | 保留现有文件，确认是否需要新目标。不可先移除旧版本 |
| SNAPSHOT_CHANGED 或 APPROVED_PROFILE_CHANGED | 在本机重新查看差异，重新确认，禁止只换摘要 |
| INVALID_CODE_SIGNATURE 或 UNVERIFIED_SIGNER | 系统评估服务不可访问、签名失效或发布者不同都可能阻断。核对官方来源和本机签名结果。禁止移除隔离属性 |
| KERNEL_TEST_NOT_CONFIRMED 或 OFFLINE_DATA_MISSING | 核实内核版本、附带数据库与禁网校验能力。不能声称已经内核验证 |
| PY_YAML_REQUIRED 或 PROFILE_FILE_UNAVAILABLE | 参考[部署验收](deployment.md)，选择可信解释器、正确运行文件和已有读取权限 |
| MANAGED_OR_UNKNOWN 或 PROTECTION_OWNERSHIP_UNCLEAR | 停止自动写入。向设备管理员或相应产品确认控制状态，不强行关闭保护 |
| WRITE_FAILED 或 READBACK_MISMATCH | 在[恢复流程](recovery.md)中先核实现状。看似成功的命令仍可能没有改变设置 |
| STALE_OR_CHANGED_CONTEXT 或 ENVIRONMENT_CHANGED | 网络、唤醒、配置或保护目标可能已变化。旧计划不能直接重放，必要时在当前环境重建差异 |
| SESSION_CHANGED 或标签页清理 UNKNOWN | 重新确认本机调试会话及刚才的临时页面。不要结束整个 Chrome 或所有调试会话 |
| HTTP_DELIVERY_DISABLED | 仅使用私有文件。另行确认接收方和加密传输方案 |

向用户反馈具体未通过项、影响范围、已完成的恢复、保留的私有副本及仍需人工验证的动作。不要附原始错误、IP、应用路径、站点数据或配置正文。
