# Harness 项目资源总览

## 项目总览

GoRemote 是 Go 实现的审批制内网穿透（服务端 + Agent），`tunnel-rs` 已迁到独立仓库维护。入口为 `cmd/server`、`cmd/agent`；核心代码在 `internal/server`、`internal/agent`、`internal/common`。隧道数据帧使用 AES-256-GCM + AAD（v3 绑定方向与单调序号），设备身份为 ed25519 + X25519 ECDH，状态落盘支持 AES-256-GCM 加密与 generation 防回滚。

## 硬约束

- 文档禁止写入真实密码、密钥、Token、公网地址；统一使用 `CHANGE-ME` / `YOUR_SERVER` 等占位符。
- 临时二进制和构建产物放 `build/`，不放 `harness/res/`。
- 改动后先完成构建、测试与验证再汇报；资源分层固定为 `flow/`（流程）、`exp/`（经验）、`tool/`（脚本）、`res/`（参考/模板）。

## 资源入口

### flow
- [harness/flow/zero-config-deploy-verify.md](flow/zero-config-deploy-verify.md)：零配置部署与验证
- [harness/flow/stability-performance-completeness-verify.md](flow/stability-performance-completeness-verify.md)：稳定性/性能/完整性验收
- [harness/flow/encrypted-tunnel-deploy-verify.md](flow/encrypted-tunnel-deploy-verify.md)：旧版加密隧道流程（历史）
- [harness/flow/ssh-tunnel-direct-access.md](flow/ssh-tunnel-direct-access.md)：SSH 隧道直通内网服务
- [harness/flow/gitee-release-publish.md](flow/gitee-release-publish.md)：Gitee Release 发布

### exp
- [harness/exp/multi-platform-testing.md](exp/multi-platform-testing.md)：多平台集成测试与复盘
- [harness/exp/zero-config-testing-lessons.md](exp/zero-config-testing-lessons.md)：零配置测试避坑
- [harness/exp/go-remote-debugging.md](exp/go-remote-debugging.md)：调试排查手册
- [harness/exp/encrypted-tunnel-lessons.md](exp/encrypted-tunnel-lessons.md)：加密隧道开发经验
- [harness/exp/remote-deployment-pitfalls.md](exp/remote-deployment-pitfalls.md)：远程部署坑点
- [harness/exp/gin-auth-route-tips.md](exp/gin-auth-route-tips.md)：Gin 路由与管理员认证
- [harness/exp/gitee-release-utf8.md](exp/gitee-release-utf8.md)：Gitee Release 中文编码

### tool
- [harness/tool/deploy-server.ps1](tool/deploy-server.ps1)：服务端部署脚本（Windows→Linux）
- [harness/tool/deploy-agent.sh](tool/deploy-agent.sh)：Agent 部署脚本

### res
- [harness/res/zero-config-design.md](res/zero-config-design.md)：零配置设计
- [harness/res/server-design.md](res/server-design.md)：服务端设计
- [harness/res/agent-design.md](res/agent-design.md)：客户端设计
- [harness/res/tunnel-design.md](res/tunnel-design.md)：隧道协议与二进制帧
- [harness/res/project-structure.md](res/project-structure.md)：项目结构
- [harness/res/server-test.md](res/server-test.md)：服务端测试方案
- [harness/res/agent-test.md](res/agent-test.md)：客户端测试方案
- [harness/res/ssh-tunnel-test-cases.md](res/ssh-tunnel-test-cases.md)：SSH 隧道测试用例
- [harness/res/config-reference.md](res/config-reference.md)：配置与 CLI 参考
- [harness/res/tls-setup.md](res/tls-setup.md)：TLS 配置
- [harness/res/server.yaml.template](res/server.yaml.template)：服务端配置模板
- [harness/res/agent.yaml.template](res/agent.yaml.template)：Agent 配置模板

## 常用命令

```bash
go build ./...
go test ./...
go test -race ./internal/...
go vet ./...
./scripts/gen-swagger.sh
```
