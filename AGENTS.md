# Cybertron 项目协作与安全基线

本文件记录当前阶段的工程约束，供后续开发者和角色读取。架构目标与角色分工见 `design/cybertron_13_primes_architecture.md`；当前实现状态见 `DEVELOPMENT_PLAN.md` 和 `docs/stages/`。

## 当前执行边界

1. `cybertron/registry.py` 是角色权限的源头，`opencode.jsonc` 与 `.opencode/agents/*.md` 由导出器生成。业务、测试和构建角色不得通过文件编辑权限改写这些配置。修改权限须经代码审查和导出一致性测试。
2. 本地 `cybertron/policy.py` 只用于自检，不拦截 OpenCode 的真实工具调用。真实执行以 OpenCode V2 的权限检查为准。
3. 任何物理烧录、设备上电或远程部署都需明确的目标设备、固件、擦写范围、回滚方案和人工审批。模拟审批不构成真实授权。
4. `pytest`、`make`、`cmake`、`ruff` 等命令可能执行项目脚本或改写文件；隔离运行器接入宿主角色工具调用前，可以向普通角色开放直接 Shell 执行。
5. 任何 L1/L2/测试结果都要保存结构化证据。模型生成的文字不是工具运行回执；真实工具报告需单独核验。
6. 飞书自建应用的 App ID 与 App Secret 只从本机环境变量读取，不写入仓库或日志；网关自动获取并缓存 `tenant_access_token`。Wiki 正文读写仅由 `alpha-trion` 通过受空间约束的 Python 网关执行。真实测试只在指定测试空间运行。当前阶段 6 验收使用应用身份。

## 开发验收

运行 `python3 -m unittest discover -s tests -v`、`python3 -m cybertron.stage5_verify` 和 `python3 cybertron_primes_engine.py`。修改角色权限后，重新生成根目录和测试目录的 OpenCode 配置，核查 Markdown 与 JSON 权限一致，再由开发者运行 `opencode2 debug config`。用户于 2026-11-15 明确允许阶段 E 向外部模型发送项目文件；真实软件接力只在临时项目验收。飞书写入、真机上电、物理烧录和远程部署仍分别遵守上述专项边界。
