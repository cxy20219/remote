# 零配置部署与验证直通流程

> 最后验证：2026-12-19 | 适用场景：首次部署零配置版、版本升级、功能验证 | 对应二进制：`./server`（无 config 文件）+ `./agent --server <ip>:<port>`

## 适用场景

- 全新部署 GoRemote（不兼容旧版共享 auth.key 模式）
- 从旧版迁移：需先清理旧 `server-state.json` 和 `auth.key` 配置
- 不适用：需要保留旧版 auth.key 认证的混合场景

## 前置条件

| 条件 | 说明 |
|------|------|
| 公网服务器 | Linux x86_64，已配置 SSH 访问 |
| 本地开发机 | Windows x86_64，安装 Go 1.26+ 和 plink.exe/pscp.exe |
| 端口 | 服务端 8080（默认）+ 隧道段 10000+（可配）可访问 |
| 磁盘 | `/root` 至少 50MB 可用空间 |

## 关联资源

- [设计文档](../res/zero-config-design.md)：架构设计与实现差异
- [部署脚本](../tool/deploy-server.ps1)：自动化部署（Windows→Linux）
- [Agent 部署脚本](../tool/deploy-agent.sh)：自动化 Agent 部署
- [稳定性、性能、完整性综合验证](stability-performance-completeness-verify.md)：隧道核心改动后的压测和回归验收
- [测试经验](../exp/zero-config-testing-lessons.md)：调试踩坑记录
- [远程部署坑点](../exp/remote-deployment-pitfalls.md)：binary in use、fuser、nohup 卡住

## 执行步骤

### 1. 交叉编译

```powershell
# 进入项目根目录
cd E:\AI-work\go-remote

# 生成 Swagger 文档（首次或 API 变更后）
swag init -g cmd/server/main.go -o docs

# 编译 Linux 服务端
$env:GOOS="linux"; $env:GOARCH="amd64"
go build -ldflags "-s -w" -o build/server-linux-amd64 ./cmd/server/

# 编译 Windows Agent
$env:GOOS="windows"; $env:GOARCH="amd64"
go build -ldflags "-s -w" -o build/agent-windows-amd64.exe ./cmd/agent/
```

> 生成产物放 `build/`，验证后可清理。`harness/res/` 只保存模板和静态资源，不保存临时二进制。

### 2. 检查服务器状态（首次连接需缓存主机密钥）

```powershell
# 首次连接：plink -batch 会因未缓存主机密钥而失败，需用 -hostkey 参数
# 指纹来自首次连接失败的提示信息
$hostkey = "ssh-ed25519 255 SHA256:服务器指纹"

# 检查磁盘
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER "df -h /root"

# 停止旧进程（需正确处理 PowerShell 转义）
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER 'kill -9 $(pgrep -f server) 2>/dev/null; mkdir -p /root/goremote/data; echo ready'
```

> **坑点**：PowerShell 双引号中 `$(...)` 会被展开为子表达式。必须用**单引号**包裹远程命令，或把命令存入变量再传给 plink。
> 
> **坑点**：`echo y \| plink ...` 管道方式不可用——plink 直接从控制台读取，不从 stdin。必须用 `-hostkey` 参数。

### 3. 上传并启动服务端

```powershell
# 上传二进制
pscp -P 22 -pw "PASSWORD" "E:\AI-work\go-remote\build\server-linux-amd64" root@YOUR_SERVER:/root/goremote/server

# 启动（零配置，无需任何 yaml）
plink -batch -pw "PASSWORD" root@YOUR_SERVER 'chmod +x /root/goremote/server; cd /root/goremote && nohup ./server --data /root/goremote/data --log-file /root/goremote/server.log --log-max-size-mb 50 --log-max-backups 5 > /dev/null 2>&1 < /dev/null & sleep 2; curl -s http://localhost:8080/health'
```

预期输出：`{"status":"ok"}`

### 4. 完成首次初始化（设置管理员密码）

首次启动**不再生成密码**，也不再向日志打印任何凭据。任选一种方式完成初始化：

**方式 A（仅限无反代直连）：本机 / SSH 转发打开向导，免令牌**

```powershell
# 在你自己的电脑上建立转发，把服务器的 8080 映射到本地
ssh -L 8080:127.0.0.1:8080 root@YOUR_SERVER
# 浏览器打开 http://127.0.0.1:8080/setup.html
```

> 只要服务端配置了 `--trusted-proxies`（任何反代，包括同机 nginx/caddy），loopback 免令牌即关闭，必须用下面的方式 B。

**方式 B：从日志取一次性初始化令牌**

```powershell
plink -batch -pw "PASSWORD" root@YOUR_SERVER 'grep 初始化 /root/goremote/server.log'
```

预期输出（令牌是占位符）：
```
{"level":"WARN","msg":"首次初始化令牌（仅用于首次初始化，30 分钟内有效，用一次即废）","token":"XXXXX-XXXXX","expires_at":"..."}
```

打开 `https://YOUR_SERVER:8080/setup.html`，填入令牌，设置管理员密码（≥12 位、≥3 类字符），可选当场扫码启用 TOTP。

> 令牌 10 位、30 分钟有效、用一次即废，错误 10 次立即作废；**重启会换新令牌**，部署后别急着重启，否则要重新看日志。
>
> 服务端前面挂了反向代理（同机或异机）时，初始化**必须**用上面的一次性令牌；`--trusted-proxies` 仍要按实际反代地址配置，但它的作用是按 IP 限流和 challenge 绑定，配置后 loopback 免令牌会关闭。格式非法时服务端会拒绝启动。
>
> 初始化完成后 `POST /api/setup/password` 永久返回 `409`，setup 页会重定向到 `/`。详见 `docs/FIRST-RUN-SETUP.md`。

### 5. 启动 Agent（本机 Windows）

```powershell
# 清理旧 identity（如要全新注册）
Remove-Item "$env:USERPROFILE\.goremote\identity" -ErrorAction SilentlyContinue

# 启动 Agent
Start-Process -FilePath ".\agent-windows-amd64.exe" -ArgumentList "--server YOUR_SERVER:8080" -WindowStyle Hidden
```

### 5a. 启动 Agent（Android 手机 via adb）

```powershell
# 0. 确认手机架构（当前仅 arm64 被测试验证）
adb shell getprop ro.product.cpu.abi

# 1. 交叉编译 arm64 Agent
$env:GOOS="android"; $env:GOARCH="arm64"
go build -ldflags "-s -w" -o build/agent-android-arm64 ./cmd/agent

# 2. 推送到手机
adb push build/agent-android-arm64 /data/local/tmp/agent
adb shell chmod +x /data/local/tmp/agent

# 3. 启动（--identity-dir 参数必须指定可写路径，因为 Android 的 HOME=/ 只读）
adb shell "nohup /data/local/tmp/agent --server YOUR_SERVER:8080 --identity-dir /data/local/tmp > /data/local/tmp/agent.log 2>&1 &"
```

预期日志输出：
```
"msg":"registering with new identity"
"msg":"waiting for admin approval","client_id":"client-ff155a09"
```

注意：adb shell 断开后 nohup 进程继续运行。再次连接后可查看日志。

### 5b. 启动 Agent（内网 Linux 服务器）

```bash
# 交叉编译 Linux amd64 后上传，启动
chmod +x ~/agent
rm -rf ~/.goremote  # 可选：清理旧身份进行全新注册
nohup ./agent --server YOUR_SERVER:8080 --log-file /opt/goremote/agent.log --log-max-size-mb 50 --log-max-backups 5 > /dev/null 2>&1 < /dev/null &
tail -5 agent.log
```

### 6. 审批设备

```powershell
# 1. 登录获取 session（密码是首次初始化时自己设置的）
$body = @{password="YOUR_ADMIN_PASSWORD"} | ConvertTo-Json
$login = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/login" -Method POST -Body $body -ContentType "application/json" -SessionVariable "session" -UseBasicParsing

# 2. 查看待审批设备
$pending = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/devices/pending" -WebSession $session -UseBasicParsing
$pending.Content

# 3. 批准设备
$approve = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/devices/pending/client-ff155a09/approve" -Method POST -WebSession $session -UseBasicParsing
$approve.Content
```

> 初始化时启用了 TOTP 的话，第 1 步会返回 `{"totp_required":true,"challenge":"..."}` 而不下发会话；需再调 `POST /api/login/totp`（`{password, totp, challenge}`）完成第二步。恢复码可代替动态码。

预期输出：`{"device_id":"client-ff155a09","status":"approved"}`

Agent 自动收到 `register_ok` 和加密密钥，日志出现：
```
"msg":"tunnel data encryption enabled (AES-256-GCM)"
"msg":"registered successfully","client_id":"client-ff155a09"
```

### 7. 将 127.0.0.1 加入全局白名单

```powershell
# 防止服务端本机 nc 测试被限流；高并发压测时还需加入压测来源公网 IP
$wl = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/security/global-whitelist" -Method PUT `
  -Body '{"ips":["127.0.0.1","YOUR_TEST_SOURCE_IP"]}' -ContentType "application/json" -WebSession $session -UseBasicParsing
$wl.Content
# → {"global_whitelist":["127.0.0.1","YOUR_TEST_SOURCE_IP"]}
```

### 8. 验证隧道

```powershell
# 1. 在本机起一个测试服务（TCP 回声或 HTTP）
# 例如用 PowerShell TCP listener
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 22222)
$listener.Start()

# 2. 创建隧道
$tunnel = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/tunnels" -Method POST `
  -Body '{"client_id":"client-ff155a09","local_addr":"127.0.0.1","local_port":22222,"protocol":"tcp"}' `
  -ContentType "application/json" -WebSession $session -UseBasicParsing
$tunnel.Content

# 3. 在服务端验证数据贯通
$hostkey = "ssh-ed25519 255 SHA256:服务器指纹"
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER 'echo test | timeout 3 nc -w 2 127.0.0.1 10000 2>&1'
```

预期输出：测试服务响应的数据（如 `HELLO FROM WINDOWS TEST SERVER`）。

### 8a. 验证高并发和长连接稳定性

```powershell
# 并发测试：从压测机通过公网隧道端口发起 30 个 SSH 命令，建议错峰 200ms
$count=30
$jobs = foreach($i in 1..$count) {
  Start-Sleep -Milliseconds 200
  Start-Job -ScriptBlock {
    param($i,$pw,$innerHostkey)
    $remote="echo SESSION_$i; hostname; for n in 1 2 3; do sha256sum /etc/hosts >/dev/null; done; echo DONE_$i"
    $out = & plink -batch -P TUNNEL_PORT -hostkey $innerHostkey -pw $pw user@YOUR_SERVER $remote 2>&1
    [pscustomobject]@{Id=$i; Code=$LASTEXITCODE; Text=($out -join ' | ')}
  } -ArgumentList $i,"PASSWORD",$innerHostkey
}
Wait-Job $jobs | Out-Null
$results=Receive-Job $jobs
Remove-Job $jobs
($results | Where-Object { $_.Code -eq 0 -and $_.Text -match 'DONE_' }).Count

# 数据传输测试（建议 50MB + SHA256；若耗时偏高，做公网直连/内网直连对照）
Get-FileHash -Algorithm SHA256 build/upload-50mb.bin
pscp -batch -P TUNNEL_PORT -hostkey $innerHostkey -pw "PASSWORD" build/upload-50mb.bin user@YOUR_SERVER:/tmp/upload-50mb.bin
plink -batch -P TUNNEL_PORT -hostkey $innerHostkey -pw "PASSWORD" user@YOUR_SERVER 'sha256sum /tmp/upload-50mb.bin'

# 长时间连接测试：检查 Agent 日志确认心跳正常
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER "grep -c 'client reconnected' /root/goremote/server.log"
# 预期：2-4 次以内（仅重启/断线场景），非持续增长
```

预期结果：
- 压测来源加入白名单后，30 并发 SSH 错峰 200ms 可达到 30/30
- 50MB 数据传输 SHA256 一致
- 服务端日志无持续连接断开重连记录

### 8b. 验证服务端重启后的设备恢复

```powershell
# 模拟服务端重启
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER 'fuser -k 8080/tcp 2>/dev/null; cd /root/goremote && nohup ./server --data /root/goremote/data --log-file /root/goremote/server.log --log-max-size-mb 50 --log-max-backups 5 > /dev/null 2>&1 < /dev/null & sleep 2'

# 检查 Agent 是否自动重连成功（已有 identity 应触发 reauth）
plink -batch -hostkey $hostkey -pw "PASSWORD" root@YOUR_SERVER 'grep -E "reconnect|register_ok" /root/goremote/server.log | tail -3'

# 注意：如果 server-state.json 丢失（如误删），所有设备消失，Agent 需重新审批
# v2.9.0+ 应额外确认 /health 的 online_devices 与 active_tunnels 恢复到重启前，并验证隧道真实流量
```

### 8c. 验证 key 轮换

```powershell
$regen = Invoke-WebRequest -Uri "http://YOUR_SERVER:8080/api/devices/client-ff155a09/regen-key" -Method PUT -WebSession $session -UseBasicParsing
$regen.Content
```

预期输出：`{"device_id":"client-ff155a09","status":"key_regenerated"}`

验证隧道在 key 轮换后仍正常工作（步骤 7.3）。

### 8d. 在线升级（服务端 & 客户端，保连通）

> 已用 v2.8.x → v2.9.0 实测：服务端与客户端都必须保留原 state/identity，不能清理后重装。

1. **构建**：从干净 tag 用 `scripts/release.sh` 生成同版本产物；记录 server/agent 的 sha256。
2. **备份**：服务端备份旧二进制、`data/` 与 `certs/`；客户端备份旧二进制（`*.bak-<时间>`）。
3. **服务端预检**：在 `/tmp` 复制一份生产 `data/`，用新 server 监听备用端口（如 `18080`）启动并检查 `/health`、日志设备/隧道数量、退出后 state 头（schema/encryption/generation）。确认预检不影响生产端口后再切换。
4. **自动回滚兜底**：替换前用 `systemd-run --on-active=45s` 或等价方式安排守护脚本：45 秒后若 `/health` 非 `ok`、在线设备数或 `active_tunnels` 低于升级前、或 `apply_failed_tunnels>0`，则自动恢复旧二进制 + 旧 `data/` + 删除 `server-state.json.generation` 并重启。人工验证通过后创建 cancel 标记。
5. **先服务端、后客户端**：原子替换 `/opt/goremote/server` 后 `systemctl restart`，轮询 `/health` 直到设备在线数、隧道数与升级前一致，并检查真实数据面（HTTP 返回 200、SSH 经隧道可登录）。现有 v2.8.0 已授权 Agent 可凭原 identity 完成签名 reauth，隧道定义由服务端持久化并在 `register_ok` 后自动重放。
6. **逐个升级客户端**：保留 `--identity-dir` 与已有 identity；先升有独立管理通道的客户端，再升“管理通道本身依赖该隧道”的客户端。后者必须先建立独立于 GoRemote 的管理通道（如临时受控反向 SSH）或远端自动回滚脚本，并验证新进程日志 `registered successfully`、定时任务/服务与隧道恢复。
7. **验收**：`/health` 为 `ok`、`online_devices`/`active_tunnels` 恢复、`ss -tlnp` 隧道端口存在、`curl`/SSH 真实流量通过；服务端 state 的 `encrypted.generation` 与 `.generation` 锚点同步。
8. **回滚**：v2.9.0 起 state 信封使用绑定 AAD 与 generation 锚点；只换回旧二进制无法读取新 state，必须**同时**恢复升级前 `data/` 并删除 `.generation`（或使用 `--state-kdf=legacy` 仅用于应急）。

## 部署脚本

- 服务端部署脚本 `harness/tool/deploy-server.ps1`（[脚本](../tool/deploy-server.ps1)）：Windows PowerShell 上传服务端二进制并配置 Linux systemd 服务。
- Agent 部署脚本 `harness/tool/deploy-agent.sh`（[脚本](../tool/deploy-agent.sh)）：Linux 侧安装并注册 Agent 服务。

```powershell
# 在仓库根目录执行（PowerShell，按脚本提示传入服务器参数）
pwsh harness/tool/deploy-server.ps1
```

```bash
# 在仓库根目录执行（Linux Agent 主机）
bash harness/tool/deploy-agent.sh
```

## 验证

部署脚本执行完成后，按下方「验证清单」逐项确认：`/health` 返回 `ok`、管理员可登录、Agent 审批通过后加密隧道连通。

## 验证清单

| 验证项 | 验证方式 | 预期 |
|--------|---------|------|
| 服务端健康 | `curl /health` | `{"status":"ok"}` |
| admin 登录 | `POST /api/login` | 返回 `status: ok` 并设置 HttpOnly `go_remote_token` Cookie |
| Agent 注册 | server.log | `waiting for admin approval` |
| 设备审批 | `POST /api/devices/pending/:id/approve` | `status: approved` |
| 加密激活 | agent.log | `tunnel data encryption enabled` |
| 隧道连通 | `nc <server> <port>` | 收到本地服务响应 |
| key 轮换 | `PUT /api/devices/:id/regen-key` | `status: key_regenerated` |
| 断线重连 | kill agent → 重启 | `client reconnected` |
| 状态持久化 | 检查 server-state.json | 设备、设置完整 |
| 高并发 SSH | 30 并发错峰 SSH 会话 | 压测源白名单后 30/30 成功 |
| 大数据传输 | 50MB 数据通过隧道加密传输 | SHA256 一致 |
| pending 长等待 | 临时 Agent pending 75s+ 后再查设备 | 同一 pending ID 不漂移 |
| 服务端重启恢复 | systemctl restart 后检查 /health 与隧道流量 | Agent 自动 reauth 重连，隧道自动恢复且 active_tunnels 一致 |
| Android Agent | adb push + nohup 启动 | 注册审批后加密激活 |

## 失败回退

| 失败表现 | 可能原因 | 排查/恢复 |
|----------|---------|----------|
| Agent 报 `unauthorized` | 设备被管理员删除 | 清空 `~/.goremote/identity` 重新注册 |
| 隧道不通 | 本地端口未监听 | 确认本地服务运行，`ss -tlnp \| grep <port>` |
| 审批后 Agent 无反应 | enc_key 传输失败 | 重新启动 Agent（携带已有 identity 自动重连获取密钥） |
| Agent 不断注册新 pending ID | 未部署 pending 心跳修复；或未知旧 Agent 持续重连；或服务端状态被重置 | 部署新版 Agent/Server；清理或拉黑未知 pending 来源；必要时清空 Agent identity 后重新注册 |
| 高并发 SSH 大量关闭 | 压测来源触发 `max_conn_per_min=10` 防扫描限流 | 将压测来源 IP 加入全局白名单后复测 |
| agent.log 出现 `registration failed` | 服务端重启后旧设备消失 | 清空 `~/.goremote/identity` 重新注册，或在服务端重新审批 |
| agent.log 出现 `non-fatal message error, continuing` | 二进制隧道帧处理失败或外部连接已关闭 | 正常行为（端口扫描器的短连接），不影响 Agent 连接 |
| server-state.json 损坏 | 磁盘写异常 | 手工修复 JSON 或删除后重启（密钥和设备信息丢失） |
| 服务端启动报端口占用 | 旧进程未清理 | `fuser -k 8080/tcp` 再启动 |

## 注意事项

- **首次启动前必须清理旧状态**：旧版 `server-state.json` 的格式与新版不兼容，必须删除；删除后重启会回到未初始化状态，需重新走初始化向导
- **Agent 身份文件**：`~/.goremote/identity` 包含设备私钥，丢失后需管理员删除旧设备后重新注册
- **端口扫描器**：公网服务器会持续收到扫端口的连接请求，会触发 `registration failed` 或限流日志——这是正常行为，不影响稳定运行；压测前应白名单压测源
- **密码安全性**：admin 密码只存 bcrypt hash，日志与 state 明文里都没有。项目不内置找回；如遗忘，删除 `server-state.json` 会回到未初始化状态并丢失设备/隧道/密钥，删除前先备份；启用过 TOTP 可用恢复码登录
