# 远程部署常见坑点与排查思路

## 1. Binary in use — 无法覆盖正在运行的程序

### 现象
```powershell
pscp server root@host:/root/goremote/server
# pscp: unable to open /root/goremote/server: failure
```

### 原因
Linux 上正在运行的程序文件无法被覆写（仍被进程引用）。必须先终止进程或重命名旧文件。

### 解决
```bash
# 先重命名旧 binary，进程继续运行但文件句柄已释放
mv /root/goremote/server /root/goremote/server_old

# 再上传新 binary
pscp server root@host:/root/goremote/server

# 最后杀旧进程、重启
fuser -k 8080/tcp
```

### 最佳实践
- **永远不要直接覆盖运行中的 binary**，先 mv 再上传
- 保留 1-2 个旧版本备份（`server_old`, `server_old2`）以便回滚
- 定期清理无用的旧 backup

---

## 2. 上传后 Permission denied

### 现象
```bash
nohup: failed to run command './server': Permission denied
```

### 原因
`pscp`/`scp` 传输后文件权限丢失，默认没有 `+x`。

### 解决
```bash
chmod +x /root/goremote/server
```

### 最佳实践
- 部署脚本中总在 upload 后加 `chmod +x`
- 或者上传前在本地设置好权限（Go 编译出的 binary 在 Linux 上默认有 execute 权限，但 SCP 后可能丢失）

---

## 3. 进程杀不掉 — `pkill` 配合 `fuser` 更可靠

### 问题
PowerShell 中 `plink` 执行 `ps aux | grep server | awk '{print $2}' | xargs kill` 会遇到 `$2` 被 PowerShell 解析的问题。

### 推荐方案
```bash
# 按端口杀（最可靠）
fuser -k 8080/tcp

# 或用 killall
killall -9 server

# 或用 pkill
pkill -9 -f '/root/goremote/server'
```

### 排查命令
```bash
# 查看哪个进程占用了端口
ss -tlnp | grep 8080

# 查看进程启动时间和完整命令行
ps aux | grep server | grep -v grep
```

---

## 4. `nohup` 启动后 plink 卡住

### 现象
```powershell
plink root@host "nohup ./server > log 2>&1 &"
# plink 一直不返回
```

### 原因
`nohup` 的后台进程可能继承了 stdout，需要关闭文件描述符。

### 解决
```bash
nohup ./server > server.log 2>&1 &
# 按 Ctrl+C 或等 plink 超时，进程已在后台运行
```

或更彻底：
```bash
nohup ./server --log-file /root/goremote/server.log --log-max-size-mb 50 --log-max-backups 5 </dev/null > /dev/null 2>&1 &
```

新版服务端和 Agent 支持程序内日志轮转；生产部署不要再只依赖 `nohup > server.log 2>&1` 这种无限追加方式。

### 验证
```bash
# 从另一 session 检查
curl -sk https://localhost:8080/health
```

---

## 5. 两台服务器目录混淆

### 现象
远程服务器上同时存在 `/root/go-remote/` 和 `/root/goremote/` 两个目录。

### 排查
```bash
# 找到真正的运行目录
cat /proc/<PID>/cmdline | tr '\0' ' '
pwdx <PID>
```

### 最佳实践
- 建立统一的部署目录约定，删除废弃的旧目录
- 在 AGENTS.md 中记录当前实际的部署路径

---

## 6. 在线升级保连通与回滚陷阱

### 现象
- `systemctl restart goremote` 后所有隧道 TCP 同时断开；旧 Agent 默认重连退避 5 秒（带抖动实测约 4.5 秒），管理面恢复不等于业务立即恢复。
- v2.9.0 起 `server-state.json` 使用绑定 AAD 的信封并维护 `server-state.json.generation`；只把 `server` 二进制换回旧版会因解密失败/防回滚拒绝启动。

### 根因
- 隧道 listener 与已建立 TCP 属于服务端/Agent 进程内存；重启必然中断现有连接。
- 隧道定义已持久化到 state，Agent 完成 reauth 并收到 `register_ok` 后服务端自动重放 `tunnel_open`；旧版文档“重启必丢隧道”已过时。
- 新 state 信封与 generation 锚点绑定；旧二进制不认识新的 AAD/generation 语义。

### 做法
- 服务端备份旧二进制 + 整份 `data/`；先在副本上以备用端口预检新二进制；替换后用定时守护脚本在 45 秒后检查 `/health` 的设备数、`active_tunnels`、`apply_failed_tunnels`，不达标自动恢复旧二进制+旧 `data/`+删除 `.generation` 并重启；人工确认后再取消。
- 升级顺序：服务端 → 有独立通道的客户端 → 依赖该隧道作为管理通道的客户端；客户端更新只换二进制，保留 `--identity-dir` 的 identity，不重新审批。
- v2.8.0 已授权 Agent 可用原 identity 对 v2.9.0 服务端 reauth；但 v2.9.0 新设备注册要求 ed25519 签名，旧 Agent 全新注册会失败，绝不能误清 identity。
- 通过当前隧道管理“该隧道所属 Agent”时，先准备脱离 GoRemote 的 OOB 通道（临时受限反向 SSH key）或远端自动回滚脚本；Windows 计划任务/看门狗方案需先停 watchdog、替换、`Start-ScheduledTask` 立即拉起、成功后恢复 watchdog。
- 验收必须同时看 `/health`（`status=ok`、设备与隧道数）、`ss -tlnp` 隧道端口、真实 HTTP/SSH 流量；仅 `systemctl is-active` 不够。

### 边界
- 重启服务端瞬间仍会断开现有长连接；保连通是“快速自动恢复 + 可回滚”，不是零丢包热升级。
- 旧 Agent 默认 5 秒退避无法从服务端强制缩短；可更新 Agent 后按需配置重连间隔，但注意同源 IP 的 `/ws` 限流。
- 无 sudo 的 Linux 客户端若用户在 `docker` 组，可用一次性 `--privileged --pid=host -v /:/host` 容器 `chroot /host` + `nsenter` 重启宿主机 systemd 服务；这是应急路径，需确认 Docker 权限边界。
