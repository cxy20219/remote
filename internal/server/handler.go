package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"goremote/internal/common"
)

// register_fail 里 DH 校验失败的两条固定原因：agent 会把它们当作「身份不可
// 用」，清掉本地 ClientID 后重新走注册与审批，所以文案要指向重新审批。
const (
	registerFailDHKeyMismatch = "device key mismatch; re-approval required"
	registerFailDHKeyCorrupt  = "device key state is corrupt"
)

type Handler struct {
	server *Server
}

func NewHandler(server *Server) *Handler {
	return &Handler{server: server}
}

func (h *Handler) Handle(client *Client, msg *common.Message) error {
	switch msg.Type {
	case "register":
		return h.handleRegister(client, msg)
	case "ping":
		return h.handlePing(client)
	case "tunnel_data_bin":
		return h.handleTunnelDataBinary(client, msg)
	case "tunnel_error":
		return h.handleTunnelError(client, msg)
	default:
		return fmt.Errorf("unknown message type: %s", msg.Type)
	}
}

func (h *Handler) handleRegister(client *Client, msg *common.Message) error {
	// 已进入工作态的连接不允许再发 register：原地改写 ClientID 会让
	// readLoop 的清理按新 ID 找不到连接，旧设备的监听器和隧道变成孤儿。
	if client.registerOKWritten.Load() {
		return fmt.Errorf("connection is already registered; open a new connection to re-register")
	}
	var payload common.RegisterPayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return h.sendRegisterFail(client, "invalid payload")
	}
	// 防御性长度上限：这些字段来自未认证注册帧，超长值不应进入查表、审计
	// 或错误信息（错误信息里可能携带 client_id）。
	if len(payload.ClientID) > 128 || len(payload.DevicePubkey) > 128 ||
		len(payload.DeviceDHPubkey) > 128 || len(payload.Signature) > 256 ||
		len(payload.Hostname) > 512 || len(payload.OS) > 256 {
		return h.sendRegisterFail(client, "invalid device identity fields")
	}
	payload.Hostname = strings.TrimSpace(payload.Hostname)
	payload.OS = strings.TrimSpace(payload.OS)

	if payload.ReAuth {
		return h.handleReconnect(client, &payload)
	}

	return h.handleNewRegistration(client, &payload)
}

func (h *Handler) handleNewRegistration(client *Client, payload *common.RegisterPayload) error {
	deviceID, err := h.server.deviceMgr.RegisterNewClientVerified(
		payload.DevicePubkey,
		payload.DeviceDHPubkey,
		payload.Hostname,
		payload.OS,
		client.RemoteAddr,
		payload.ClientID,
		payload.Timestamp,
		payload.Signature,
	)
	if err != nil {
		if errors.Is(err, errRegistrationClockSkew) {
			delta := time.Since(time.Unix(common.TimestampUnixSeconds(payload.Timestamp), 0))
			seconds := int64(delta / time.Second)
			return h.sendRegisterFail(client, fmt.Sprintf("%s%+ds", common.ClockSkewReasonPrefix, seconds))
		}
		return h.sendRegisterFail(client, err.Error())
	}

	client.ClientID = deviceID
	client.Hostname = payload.Hostname
	client.OS = payload.OS
	client.SetEncryptionEnabled(false)

	remoteIP := client.RemoteIP
	if remoteIP == "" {
		remoteIP = extractIP(client.RemoteAddr)
	}
	h.server.deviceMgr.AddPendingConn(deviceID, client, remoteIP)

	slog.Info("new device registration pending",
		"device_id", deviceID,
		"hostname", payload.Hostname,
		"ip", remoteIP)

	pendingPayload := common.RegisterPendingPayload{
		ClientID: deviceID,
		Message:  "waiting for admin approval",
	}
	payloadJSON, _ := json.Marshal(pendingPayload)
	return client.WriteJSON(common.Message{
		Type:    "register_pending",
		Payload: payloadJSON,
	})
}

func (h *Handler) handleReconnect(client *Client, payload *common.RegisterPayload) error {
	ok, device, err := h.server.deviceMgr.ReauthClient(
		payload.ClientID,
		payload.DevicePubkey,
		payload.DeviceDHPubkey,
		payload.Timestamp,
		payload.Signature,
	)
	if err != nil {
		// 签名有效但时间戳超窗：设备时钟漂移，不是身份问题。降级成新注册会
		// 让设备丢掉 ClientID、要重新审批。按协议版本分流：
		//   proto>=2：回 clock_skew:<带符号秒数>，agent 保留身份并退避重试；
		//   老 agent：静默关闭连接（它收到 register_fail 会 clearRegistration），
		//   让它自己重连，身份与隧道定义都保住。
		var skew *errReauthClockSkew
		if errors.As(err, &skew) {
			seconds := int64(skew.delta / time.Second)
			slog.Warn("reauth rejected: device clock is outside the allowed window",
				"client_id", payload.ClientID,
				"skew_seconds", seconds,
				"proto", client.Proto())
			auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
				"device:"+payload.ClientID, "reauth", "denied", "clock_skew",
				slog.Int64("skew_seconds", seconds), slog.Int("proto", client.Proto()))
			if client.Proto() >= 2 {
				return h.sendRegisterFail(client, fmt.Sprintf("%s%+ds", common.ClockSkewReasonPrefix, seconds))
			}
			return nil
		}
		// DH 公钥与审批时绑定的不一致，或者记录里的公钥已损坏：这两种情况
		// 不能降级成新注册——降级会让带着合法签名私钥的重放方把设备顶成
		// pending（记录里的公钥由它带来），正是本次要堵的路径。直接回失败，
		// 由管理员重新审批来绑定公钥。
		if errors.Is(err, errDeviceDHKeyMismatch) {
			slog.Warn("reauth rejected: device dh pubkey does not match the approved key",
				"client_id", payload.ClientID)
			auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
				"device:"+payload.ClientID, "reauth", "denied", "dh_mismatch")
			return h.sendRegisterFail(client, registerFailDHKeyMismatch)
		}
		if errors.Is(err, errDeviceDHKeyCorrupt) {
			slog.Error("reauth rejected: stored device dh pubkey is corrupt",
				"client_id", payload.ClientID)
			auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
				"device:"+payload.ClientID, "reauth", "denied", "dh_corrupt")
			return h.sendRegisterFail(client, registerFailDHKeyCorrupt)
		}
		if errors.Is(err, errReauthReplayed) || errors.Is(err, errReplayCacheFull) {
			slog.Warn("reauth rejected: signed message replayed or replay cache full",
				"client_id", payload.ClientID, "error", err)
			auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
				"device:"+payload.ClientID, "reauth", "denied", "replayed")
			return h.sendRegisterFail(client, "reauth message replayed; reconnect with a fresh signature")
		}
		if errors.Is(err, errReauthInvalidSignature) {
			slog.Warn("reauth rejected: invalid signature", "client_id", payload.ClientID)
			auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
				"device:"+payload.ClientID, "reauth", "denied", "invalid_signature")
			return h.sendRegisterFail(client, "reauth signature verification failed")
		}
		slog.Warn("reauth failed; refusing to downgrade into unsigned registration",
			"client_id", truncateForAudit(payload.ClientID),
			"error", truncateForAudit(err.Error()))
		auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
			"device:"+payload.ClientID, "reauth", "denied", "signature_or_replay",
			slog.String("error", truncateForAudit(err.Error())))
		return h.sendRegisterFail(client, "reauth failed; register again")
	}

	if !ok {
		// pending 设备重连：ReauthClient 已验签并核对了 DH 与重放缓存，
		// 复用原待审批记录并把连接重新挂到 pendingConns。
		if device != nil && device.Status == deviceStatusPending {
			client.ClientID = device.ID
			client.Hostname = device.Hostname
			client.OS = device.OS
			client.SetEncryptionEnabled(false)
			remoteIP := client.RemoteIP
			if remoteIP == "" {
				remoteIP = extractIP(client.RemoteAddr)
			}
			h.server.deviceMgr.AddPendingConn(device.ID, client, remoteIP)
			slog.Info("pending device reconnected", "device_id", device.ID, "hostname", device.Hostname)
			pendingPayload := common.RegisterPendingPayload{
				ClientID: device.ID,
				Message:  "waiting for admin approval",
			}
			payloadJSON, _ := json.Marshal(pendingPayload)
			return client.WriteJSON(common.Message{Type: "register_pending", Payload: payloadJSON})
		}
		slog.Warn("reauth device not authorized; requiring fresh signed registration",
			"client_id", truncateForAudit(payload.ClientID))
		auditAgent(payload.ClientID, client.RemoteIP, auditEventDeviceReauthReject,
			"device:"+payload.ClientID, "reauth", "denied", "not_authorized")
		return h.sendRegisterFail(client, "reauth rejected; register again")
	}

	if payload.Hostname != "" || payload.OS != "" {
		if err := validateDeviceTextField(payload.Hostname, 255, "hostname"); err != nil {
			return err
		}
		if err := validateDeviceTextField(payload.OS, 128, "os"); err != nil {
			return err
		}
		h.server.stateStore.UpdateDevice(device.ID, func(d *DeviceState) {
			if payload.Hostname != "" {
				// Keep an administrator-defined alias; only mirror the
				// hostname while the device still uses the default alias.
				if d.Name == "" || d.Name == d.Hostname {
					d.Name = payload.Hostname
				}
				d.Hostname = payload.Hostname
			}
			if payload.OS != "" {
				d.OS = payload.OS
			}
			// DeviceDHPubkey 是审批时绑定的身份，不在这里跟随 payload 更新：
			// 不一致的情况已在 ReauthClient 里拒绝。
		})
		if updated := h.server.stateStore.GetDeviceByID(device.ID); updated != nil {
			device = updated
		}
	}

	// 设备可能就在握手期间被删除或改配置：写 register_ok / 加入 clients 前
	// 重新取最新记录，用它的密钥/开关/主机信息构造应答。
	fresh := h.server.stateStore.GetDeviceByID(device.ID)
	if fresh == nil || fresh.Status != deviceStatusAuthorized {
		_ = h.sendRegisterFail(client, "device is no longer authorized")
		return nil
	}
	device = fresh
	okPayload, err := h.registerOKPayloadForDevice(device, client)
	if err != nil {
		slog.Warn("failed to prepare register_ok",
			"client_id", device.ID,
			"error", err)
		return h.sendRegisterFail(client, err.Error())
	}

	client.ClientID = device.ID
	client.Hostname = device.Hostname
	client.OS = device.OS
	h.server.applyClientEncryption(client, device.ID, h.server.deviceEncryptionActive(device))
	h.server.clients.Add(client)
	// 与删除设备并发：加入 clients 之后再确认设备仍在；不在则立即摘掉。
	if fresh := h.server.stateStore.GetDeviceByID(device.ID); fresh == nil || fresh.Status != deviceStatusAuthorized {
		h.server.clients.RemoveIfMatch(device.ID, client)
		_ = h.sendRegisterFail(client, "device is no longer authorized")
		return nil
	}
	h.server.recordAgentBuild(client)
	h.server.deviceMgr.RemovePendingConn(client.ClientID)
	if h.server.tunnelManager != nil {
		// 只解绑，不删定义：register_ok 之后要按原端口重放。必须在新连接
		// 登记之后解绑——DetachClient 靠“当前连接是不是我”区分迟到的收尾。
		h.server.tunnelManager.DetachClient(device.ID, client)
	}

	slog.Info("client reconnected",
		"client_id", device.ID,
		"hostname", device.Hostname)

	payloadJSON, _ := json.Marshal(okPayload)
	if err := client.WriteJSON(common.Message{
		Type:    "register_ok",
		Payload: payloadJSON,
	}); err != nil {
		return err
	}
	// 必须在 register_ok 写成功之后才重放 tunnel_open：agent 在注册期间
	// 对未知消息是直接丢弃的（agent/agent.go 的 default 分支）。
	client.markRegisterOKWritten()
	h.server.scheduleTunnelRestore(client)
	return nil
}

func (h *Handler) registerOKPayloadForDevice(device *DeviceState, client *Client) (common.RegisterOKPayload, error) {
	if device == nil {
		return common.RegisterOKPayload{}, fmt.Errorf("device is nil")
	}

	encEnabled := device.EncEnabled && device.EncKey != "" && device.DeviceDHPubkey != ""
	var encKeyEncrypted, serverDHPubkey string
	if encEnabled {
		key, err := hex.DecodeString(device.EncKey)
		if err != nil {
			return common.RegisterOKPayload{}, fmt.Errorf("invalid stored enc_key: %w", err)
		}
		if len(key) != 32 {
			return common.RegisterOKPayload{}, fmt.Errorf("invalid stored enc_key size: %d", len(key))
		}
		encKeyEncrypted, serverDHPubkey, err = sealEncKeyForDevice(device, key)
		if err != nil {
			return common.RegisterOKPayload{}, err
		}
	}

	payload := common.RegisterOKPayload{
		ClientID:        device.ID,
		EncKeyEncrypted: encKeyEncrypted,
		ServerDHPubkey:  serverDHPubkey,
		EncEnabled:      encEnabled,
	}
	if err := h.signRegisterOKPayload(&payload, client); err != nil {
		return common.RegisterOKPayload{}, err
	}
	return payload, nil
}

func (h *Handler) signRegisterOKPayload(payload *common.RegisterOKPayload, client *Client) error {
	if h == nil || h.server == nil || h.server.stateStore == nil || payload == nil {
		return fmt.Errorf("server signing context is unavailable")
	}
	priv := h.server.stateStore.GetServerSignPrivkey()
	pub := h.server.stateStore.GetServerSignPubkey()
	if len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("server signing key is unavailable or corrupted")
	}
	var signature []byte
	var err error
	if client != nil && common.HasCap(client.caps, common.CapKeyFresh) {
		payload.Timestamp = time.Now().Unix()
		signature, err = common.SignServerKeyPayloadFresh(priv, payload.ClientID, payload.EncEnabled, payload.ServerDHPubkey, payload.EncKeyEncrypted, payload.Timestamp)
	} else {
		payload.Timestamp = 0
		signature, err = common.SignServerKeyPayload(priv, payload.ClientID, payload.EncEnabled, payload.ServerDHPubkey, payload.EncKeyEncrypted)
	}
	if err != nil {
		return err
	}
	payload.ServerSignPubkey = common.EncodePublicKey(pub)
	payload.ServerSignature = common.EncodeBytes(signature)
	return nil
}

func (s *Server) sendRegisterOK(client *Client, payload common.RegisterOKPayload) error {
	if client == nil {
		return nil
	}
	if !client.markRegisterOKSent() {
		// 另一条路径（审批接口或 pendingLoop）已经拿到发送权：等待它写完
		// 或失败，返回与结果一致的状态，避免 pendingLoop 在写成功前误判。
		if client.waitRegisterOKDone(35*time.Second) && client.registerOKWritten.Load() {
			return nil
		}
		return fmt.Errorf("register_ok send was already attempted by another path")
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		client.markRegisterOKFailed()
		return err
	}
	if err := client.WriteJSON(common.Message{Type: "register_ok", Payload: payloadJSON}); err != nil {
		// 写失败必须释放发送权并断开连接，让 agent 重连后重新走 register_ok；
		// 否则 registerOKWritten 永远为 false，隧道恢复闸门不会打开。
		client.markRegisterOKFailed()
		closeClientConn(client)
		return err
	}
	client.markRegisterOKWritten()
	return nil
}

func (h *Handler) handlePing(client *Client) error {
	h.server.clients.TouchIfMatch(client.ClientID, client)
	// last_seen 就靠心跳推进：设备掉线后它就停在这个时刻，面板据此显示
	// 「2 分钟前活跃」。这里顺带标脏，同步循环会把最近的心跳时间落盘。
	if client.ClientID != "" && h.server.stateStore != nil {
		h.server.stateStore.TouchDeviceSeen(client.ClientID, time.Now())
	}
	return client.WriteJSON(common.Message{Type: "pong"})
}

func (h *Handler) handleTunnelDataBinary(client *Client, msg *common.Message) error {
	if h.server.tunnelManager == nil {
		return fmt.Errorf("tunnel is not enabled")
	}

	payload := msg.BinaryData
	if payload == nil {
		return fmt.Errorf("missing binary tunnel payload")
	}
	if len(payload.Data) > common.TunnelChunkSize+common.TunnelEncryptionOverhead {
		return fmt.Errorf("tunnel payload too large: %d bytes", len(payload.Data))
	}

	// 帧版本门控：AAD 加密连接只接受协商的最高版本（都声明 seqv3 时用 v3，
	// 否则 v2），连 EOF 也必须走认证帧；未协商 AAD 的连接拒绝 v2/v3。
	aadEncrypted := client.EncryptionEnabled() && client.AADEnabled()
	if aadEncrypted {
		wantVersion := common.TunnelFrameVersionAAD
		if client.SeqEnabled() {
			wantVersion = common.TunnelFrameVersionAADSeq
		}
		if payload.Version != wantVersion {
			return common.ErrTunnelAADRequired
		}
	} else if payload.Version != common.TunnelFrameVersionLegacy {
		return common.ErrTunnelAADUnexpected
	}

	if client.SeqEnabled() && aadEncrypted {
		if payload.Direction != common.TunnelFrameDirectionAgentToServer {
			return common.ErrTunnelFrameSequence
		}
		expected := client.InboundSeq() + 1
		if payload.Seq != expected {
			return common.ErrTunnelFrameSequence
		}
	}

	// 数据面只读不可变索引：GetTunnel 要取 tm.mu，会在建删隧道的 fsync
	// 窗口里卡住整条隧道数据流。归属校验语义不变。
	ownerID, ok := h.server.tunnelManager.TunnelOwner(payload.TunnelID)
	if !ok || ownerID != client.ClientID {
		return fmt.Errorf("tunnel not found or not owned by client")
	}

	if payload.IsEOF && len(payload.Data) == 0 {
		// 只有非加密连接走明文空 EOF；加密连接的空 EOF 也是带 nonce+tag 的帧。
		return h.server.tunnelManager.HandleAgentData(payload.TunnelID, payload.ConnID, nil, true)
	}

	data, err := h.server.decryptTunnelBytes(client, payload.Data, payload.AAD())
	if err != nil {
		// 解密失败只清理属于当前设备的连接。
		if ownerID == client.ClientID {
			h.server.tunnelManager.RemoveExternalConnIfTunnel(payload.ConnID, payload.TunnelID)
			h.server.tunnelManager.sendTunnelEOF(payload.TunnelID, payload.ConnID, client)
		}
		return fmt.Errorf("decrypt failed: %w", err)
	}
	if client.SeqEnabled() && aadEncrypted {
		client.SetInboundSeq(payload.Seq)
	}

	return h.server.tunnelManager.HandleAgentData(payload.TunnelID, payload.ConnID, data, payload.IsEOF)
}

func (h *Handler) handleTunnelError(client *Client, msg *common.Message) error {
	if h.server.tunnelManager == nil {
		slog.Warn("tunnel error from agent but tunnel is not enabled")
		return nil
	}

	var payload common.TunnelErrorPayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return err
	}

	slog.Warn("tunnel error from agent",
		"tunnel_id", truncateForAudit(payload.TunnelID),
		"conn_id", truncateForAudit(payload.ConnID),
		"error", truncateForAudit(payload.Error))

	if payload.ConnID != "" {
		if ownerID, ok := h.server.tunnelManager.TunnelOwner(payload.TunnelID); !ok || ownerID != client.ClientID {
			return fmt.Errorf("tunnel not owned by client")
		}
		h.server.tunnelManager.RemoveExternalConnIfTunnel(payload.ConnID, payload.TunnelID)
	}
	return nil
}

func (h *Handler) sendRegisterFail(client *Client, reason string) error {
	payload := common.RegisterFailPayload{Reason: reason}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		slog.Error("failed to marshal register_fail", "error", err)
		return err
	}
	return client.WriteJSON(common.Message{
		Type:    "register_fail",
		Payload: payloadJSON,
	})
}

func sendRegisterUpdate(client *Client, updateType string, payload common.RegisterOKPayload) error {
	if client == nil {
		return fmt.Errorf("tunnel client is not connected")
	}
	updatePayload := common.RegisterUpdatePayload{
		Type:             updateType,
		ClientID:         payload.ClientID,
		EncKeyEncrypted:  payload.EncKeyEncrypted,
		ServerDHPubkey:   payload.ServerDHPubkey,
		EncEnabled:       payload.EncEnabled,
		ServerSignPubkey: payload.ServerSignPubkey,
		ServerSignature:  payload.ServerSignature,
		Timestamp:        payload.Timestamp,
	}
	payloadJSON, err := json.Marshal(updatePayload)
	if err != nil {
		return err
	}
	return client.WriteJSON(common.Message{Type: "register_update", Payload: payloadJSON})
}

func sendDeviceDeleted(client *Client, reason string) error {
	if client == nil {
		return fmt.Errorf("client is nil")
	}
	payload := common.DeviceDeletedPayload{Reason: reason}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return client.WriteJSON(common.Message{
		Type:    "device_deleted",
		Payload: payloadJSON,
	})
}
