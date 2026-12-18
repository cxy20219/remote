package agent

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"goremote/internal/common"
)

var errAgentStopped = errors.New("agent stopped")

type Agent struct {
	config        *Config
	connector     *Connector
	handler       *Handler
	reconnect     *Reconnect
	tunnelManager *TunnelManager
	cryptoMgr     *common.CryptoManager
	cryptoCtx     atomic.Pointer[common.CryptoContext]
	hostname      string
	os            string
	identity      *AgentIdentity

	stopped         atomic.Bool
	pendingApproval atomic.Bool
	encEnabled      atomic.Bool
	clientID        atomic.Value // string
	inSeq           atomic.Uint64
	stopCh          chan struct{}
	stopOnce        sync.Once
}

func NewAgent(config *Config, identity *AgentIdentity) *Agent {
	hostname := config.Agent.Hostname
	if hostname == "" {
		hostname = common.GetHostname()
	}

	osName := config.Agent.OS
	if osName == "" {
		osName = common.GetOS()
	}

	cryptoMgr := common.NewCryptoManager()

	connector := NewConnector(
		config.Server.Address,
		config.Server.TLS.Enabled,
		config.Server.TLS.CA,
		config.Server.TLS.InsecureSkipVerify,
		identity,
	)
	connector.legacyHandshake = config.Server.LegacyHandshake

	agent := &Agent{
		config:        config,
		connector:     connector,
		reconnect:     NewReconnect(config.Reconnect.Interval, config.Reconnect.MaxAttempts, config.Reconnect.MaxInterval),
		tunnelManager: NewTunnelManager(nil),
		cryptoMgr:     cryptoMgr,
		hostname:      hostname,
		os:            osName,
		identity:      identity,
		stopCh:        make(chan struct{}),
	}

	agent.clientID.Store("")
	agent.tunnelManager.agent = agent
	agent.handler = NewHandler(agent)

	if identity != nil && identity.EncEnabled && identity.EncKey != "" {
		encKeyBytes, err := common.DecodeBytes(identity.EncKey)
		if err != nil {
			slog.Error("failed to decode enc_key from identity", "error", err)
		} else if err := agent.setCryptoKey(identity.ClientID, encKeyBytes); err != nil {
			slog.Error("failed to set enc_key", "error", err)
		} else {
			agent.encEnabled.Store(true)
			slog.Info("tunnel data encryption enabled (AES-256-GCM)")
		}
	}

	return agent
}

func (a *Agent) Run() error {
	slog.Info("agent starting",
		"server", a.config.Server.Address,
		"hostname", a.hostname,
		"os", a.os)

	for {
		if a.isStopped() {
			return nil
		}

		if err := a.connect(); err != nil {
			if errors.Is(err, errAgentStopped) || a.isStopped() {
				return nil
			}
			slog.Warn("connection failed", "error", err)

			if !a.reconnect.shouldRetry() {
				slog.Error("max reconnect attempts reached")
				return fmt.Errorf("max reconnect attempts reached")
			}
			if !a.reconnect.wait(a.stopCh) {
				return nil
			}
			continue
		}

		a.reconnect.reset()

		if err := a.handleConnection(); err != nil && !a.isStopped() {
			slog.Warn("connection error", "error", err)
		}

		a.connector.Close()
		a.tunnelManager.Cleanup()

		if a.isStopped() {
			return nil
		}
		if !a.reconnect.wait(a.stopCh) {
			return nil
		}
	}
}

func (a *Agent) Stop() {
	a.stopOnce.Do(func() {
		a.stopped.Store(true)
		close(a.stopCh)
		a.connector.Close()
		a.tunnelManager.Cleanup()
	})
}

func (a *Agent) isStopped() bool {
	return a.stopped.Load()
}

func (a *Agent) connect() error {
	if err := a.connector.Connect(); err != nil {
		return err
	}
	if a.isStopped() {
		a.connector.Close()
		return errAgentStopped
	}

	identity := a.identity
	if identity != nil && identity.ClientID != "" {
		if err := a.connector.RegisterReauth(identity.ClientID, time.Now().UnixNano(), a.hostname, a.os); err != nil {
			a.connector.Close()
			return err
		}
		slog.Info("reconnecting with existing identity", "client_id", identity.ClientID)
	} else {
		if err := a.connector.RegisterNew(a.hostname, a.os); err != nil {
			a.connector.Close()
			return err
		}
		slog.Info("registering with new identity")
	}

	for {
		msg, err := a.connector.Receive()
		if err != nil {
			a.connector.Close()
			return err
		}

		switch msg.Type {
		case "register_ok":
			var payload common.RegisterOKPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
				a.connector.Close()
				return err
			}
			if err := a.processRegisterOK(&payload); err != nil {
				a.connector.Close()
				return err
			}
			a.SetClientID(payload.ClientID)
			slog.Info("registered successfully", "client_id", payload.ClientID)
			return nil

		case "register_pending":
			var payload common.RegisterPendingPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
				a.connector.Close()
				return err
			}
			a.SetClientID(payload.ClientID)
			if a.identity != nil {
				a.identity.ClientID = payload.ClientID
				if err := a.identity.Save(a.config.IdentityDir); err != nil {
					slog.Error("failed to save pending identity", "error", err)
				}
			}
			a.pendingApproval.Store(true)
			slog.Info("waiting for admin approval", "client_id", payload.ClientID)
			return nil

		case "register_fail":
			var payload common.RegisterFailPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
				a.connector.Close()
				return err
			}
			a.connector.Close()
			return a.handleRegisterFail(payload.Reason)

		case "ping":
			continue

		default:
			slog.Debug("unexpected message during registration", "type", msg.Type)
		}
	}
}

// handleRegisterFail 处理服务端的 register_fail。时钟漂移是唯一可以保留本地
// 身份的错误：服务端已经验签成功，只是时间戳超出允许窗口，此时清掉 ClientID
// 只会把设备退化成需要重新审批的新设备。其他原因（DH 公钥不一致、记录损坏）
// 仍然清身份重注册，由管理员重新审批。
func (a *Agent) handleRegisterFail(reason string) error {
	if strings.HasPrefix(reason, common.ClockSkewReasonPrefix) {
		skew := strings.TrimPrefix(reason, common.ClockSkewReasonPrefix)
		slog.Error("server rejected reauthentication because this device clock is out of sync with the server; keeping the device identity",
			"skew", skew,
			"hint", "sync this device clock (enable NTP) and the agent will retry automatically")
		return fmt.Errorf("registration failed: device clock is out of sync with the server (%s); enable NTP and the agent will retry", skew)
	}
	if a.identity != nil && a.identity.ClientID != "" {
		slog.Warn("reauth failed, clearing identity for re-registration", "reason", reason)
		a.clearRegistration()
	}
	return fmt.Errorf("registration failed: %s", reason)
}

// clearRegistration forgets the server-side device identity while keeping the
// local key pairs and the pinned server signing key.
func (a *Agent) clearRegistration() {
	clientID := a.GetClientID()
	if a.identity != nil && a.identity.ClientID != "" {
		clientID = a.identity.ClientID
	}
	if clientID != "" {
		a.removeCryptoKey(clientID)
	}
	a.encEnabled.Store(false)
	a.SetClientID("")
	a.pendingApproval.Store(false)
	if a.identity != nil {
		a.identity.ClientID = ""
		a.identity.EncKey = ""
		a.identity.EncEnabled = false
		if err := a.identity.Save(a.config.IdentityDir); err != nil {
			slog.Error("failed to save identity", "error", err)
		}
	}
}

func (a *Agent) processRegisterOK(payload *common.RegisterOKPayload) error {
	identity := a.identity
	if identity == nil {
		return nil
	}
	if err := a.verifyServerKeySignature(payload.ClientID, payload.EncEnabled, payload.ServerDHPubkey, payload.EncKeyEncrypted, payload.ServerSignPubkey, payload.ServerSignature, payload.Timestamp); err != nil {
		return err
	}
	if identity.ClientID != "" && identity.ClientID != payload.ClientID {
		return fmt.Errorf("register_ok client_id mismatch: got %q, expected %q", payload.ClientID, identity.ClientID)
	}

	identity.ClientID = payload.ClientID

	if !payload.EncEnabled {
		a.encEnabled.Store(false)
		identity.EncEnabled = false
		identity.EncKey = ""
		a.removeCryptoKey(payload.ClientID)
	} else if payload.EncKeyEncrypted != "" && payload.ServerDHPubkey != "" && identity.DeviceDHPrivkey != "" {
		if err := a.requireNegotiatedAAD(); err != nil {
			return err
		}
		encKey, err := identity.DecryptEncKey(payload.EncKeyEncrypted, payload.ServerDHPubkey)
		if err != nil {
			return fmt.Errorf("decrypt enc_key: %w", err)
		}
		identity.EncKey = common.EncodeBytes(encKey)
		identity.EncEnabled = true
		if err := a.setCryptoKey(payload.ClientID, encKey); err != nil {
			return fmt.Errorf("set encryption key: %w", err)
		}
		a.encEnabled.Store(true)
		slog.Info("tunnel data encryption enabled (AES-256-GCM)")
	} else if payload.EncKeyEncrypted != "" || payload.ServerDHPubkey != "" {
		return fmt.Errorf("cannot decrypt enc_key: missing device DH private key")
	} else if a.cryptoMgr.HasKey(payload.ClientID) {
		if err := a.requireNegotiatedAAD(); err != nil {
			return err
		}
		identity.EncEnabled = true
		a.refreshCryptoContext(payload.ClientID)
		a.encEnabled.Store(true)
	} else {
		return fmt.Errorf("server enabled encryption but sent no key")
	}

	if err := identity.Save(a.config.IdentityDir); err != nil {
		slog.Error("failed to save identity", "error", err)
	}
	return nil
}

func (a *Agent) verifyServerKeySignature(clientID string, encEnabled bool, serverDHPubkey, encKeyEncrypted, serverSignPubkey, serverSignature string, timestamp int64) error {
	identity := a.identity
	if identity == nil {
		return nil
	}

	freshRequired := a.connector != nil && a.connector.FreshRequired()
	if serverSignPubkey == "" || serverSignature == "" {
		if identity.ServerSignPubkey != "" || freshRequired {
			return fmt.Errorf("missing server signature")
		}
		// 未 pin 的旧版明文兼容路径只允许不涉及任何密钥字段的响应；
		// 启用加密或携带 DH/密钥的响应必须带有效签名，否则中间人可剥离
		// 签名或自签并在首次握手把公钥 pin 到自己。
		if encEnabled || serverDHPubkey != "" || encKeyEncrypted != "" {
			return fmt.Errorf("missing server signature for encrypted key exchange")
		}
		return nil
	}
	if clientID == "" {
		return fmt.Errorf("missing client_id in signed server key payload")
	}
	if identity.ServerSignPubkey != "" && identity.ServerSignPubkey != serverSignPubkey {
		return fmt.Errorf("server sign key changed")
	}

	pub, err := common.DecodePublicKey(serverSignPubkey)
	if err != nil {
		return fmt.Errorf("decode server sign pubkey: %w", err)
	}
	signature, err := common.DecodeBytes(serverSignature)
	if err != nil {
		return fmt.Errorf("decode server signature: %w", err)
	}
	var valid bool
	if timestamp > 0 {
		if !common.IsTimestampValid(timestamp, 5*time.Minute) {
			return fmt.Errorf("stale server key payload timestamp")
		}
		if identity.LastServerTimestamp > 0 && timestamp <= identity.LastServerTimestamp {
			return fmt.Errorf("replayed server key payload (timestamp not newer)")
		}
		valid = common.VerifyServerKeyPayloadFresh(pub, clientID, encEnabled, serverDHPubkey, encKeyEncrypted, timestamp, signature)
	} else {
		if freshRequired {
			return fmt.Errorf("missing timestamp in server key payload")
		}
		valid = common.VerifyServerKeyPayload(pub, clientID, encEnabled, serverDHPubkey, encKeyEncrypted, signature)
	}
	if !valid {
		return fmt.Errorf("invalid server signature")
	}

	if timestamp > 0 {
		identity.LastServerTimestamp = timestamp
	}
	if identity.ServerSignPubkey == "" {
		identity.ServerSignPubkey = serverSignPubkey
	}
	return nil
}

func (a *Agent) handleConnection() error {
	if a.pendingApproval.Load() {
		if err := a.handlePending(); err != nil {
			return err
		}
	}

	hbDone := make(chan struct{})
	go a.startHeartbeat(hbDone)
	defer close(hbDone)

	for {
		msg, err := a.connector.Receive()
		if err != nil {
			return err
		}

		if err := a.handler.Handle(msg); err != nil {
			if errors.Is(err, common.ErrTunnelAADRequired) || errors.Is(err, common.ErrTunnelAADUnexpected) {
				// 帧版本与协商不一致：断开重连，让下一轮重新握手。
				slog.Error("tunnel frame AAD negotiation violated, reconnecting",
					"type", msg.Type, "error", err)
				return err
			}
			switch msg.Type {
			case "register_ok", "register_fail", "register_update", "device_deleted":
				slog.Error("fatal message error, reconnecting", "type", msg.Type, "error", err)
				return err
			default:
				slog.Warn("non-fatal message error, continuing", "type", msg.Type, "error", err)
			}
		}
	}
}

func (a *Agent) handlePending() error {
	hbDone := make(chan struct{})
	go a.startHeartbeat(hbDone)
	defer close(hbDone)

	for {
		msg, err := a.connector.Receive()
		if err != nil {
			return err
		}

		switch msg.Type {
		case "register_ok":
			var payload common.RegisterOKPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
				return err
			}
			if err := a.processRegisterOK(&payload); err != nil {
				return err
			}
			a.SetClientID(payload.ClientID)
			a.pendingApproval.Store(false)
			slog.Info("approved, entering work state", "client_id", payload.ClientID)
			if err := a.connector.SendPing(); err != nil {
				slog.Warn("failed to notify server after approval", "client_id", payload.ClientID, "error", err)
			}
			return nil

		case "register_fail":
			var payload common.RegisterFailPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
				a.connector.Close()
				return err
			}
			a.clearRegistration()
			a.connector.Close()
			return fmt.Errorf("registration denied: %s", payload.Reason)

		case "device_deleted":
			a.clearRegistration()
			a.connector.Close()
			return fmt.Errorf("device deleted by admin")

		case "ping", "pong":
			continue

		default:
			slog.Debug("unexpected message while pending", "type", msg.Type)
		}
	}
}

func (a *Agent) startHeartbeat(done chan struct{}) {
	interval := time.Duration(a.config.Heartbeat.Interval) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := a.connector.SendPing(); err != nil {
				slog.Warn("heartbeat failed", "error", err)
				return
			}
		case <-done:
			return
		case <-a.stopCh:
			return
		}
	}
}

func (a *Agent) SetClientID(clientID string) {
	a.clientID.Store(clientID)
}

func (a *Agent) GetClientID() string {
	value := a.clientID.Load()
	if value == nil {
		return ""
	}
	return value.(string)
}

func (a *Agent) isEncryptionEnabled() bool {
	return a != nil && a.encEnabled.Load()
}

// aadEnabled 表示本次连接是否协商了 v2 帧 AAD。
func (a *Agent) aadEnabled() bool {
	return a != nil && a.connector != nil && a.connector.AADEnabled()
}

// SeqEnabled 表示本次连接是否使用带方向/序号的 v3 数据帧。
func (a *Agent) SeqEnabled() bool {
	return a != nil && a.connector != nil && a.connector.SeqEnabled()
}

// InboundSeq 返回已接受的最新入站 v3 帧序号。
func (a *Agent) InboundSeq() uint64 {
	if a == nil {
		return 0
	}
	return a.inSeq.Load()
}

// SetInboundSeq 记录已通过 GCM 认证的最新入站 v3 帧序号。
func (a *Agent) SetInboundSeq(seq uint64) {
	if a != nil {
		a.inSeq.Store(seq)
	}
}

// requireNegotiatedAAD 在启用加密时强制要求协商了 AAD 帧保护，防止中间人
// 剥离握手参数把加密隧道降级到帧头未认证的 v1 帧。
func (a *Agent) requireNegotiatedAAD() error {
	if a != nil && a.connector != nil && a.connector.legacyHandshake {
		// 显式诊断/兼容模式（模拟 pre-v2.8.0 agent）：允许旧 v1 加密帧。
		// 生产默认路径不会设置该标志，中间人剥离握手参数仍会被拒绝。
		return nil
	}
	if a != nil && a.connector != nil && a.connector.ServerProto() >= 2 && a.connector.AADEnabled() {
		return nil
	}
	return fmt.Errorf("server did not negotiate AAD frame protection; refusing to enable tunnel encryption")
}

func (a *Agent) setCryptoKey(clientID string, key []byte) error {
	if err := a.cryptoMgr.SetKey(clientID, key); err != nil {
		return err
	}
	a.cryptoCtx.Store(a.cryptoMgr.ContextFor(clientID))
	return nil
}

func (a *Agent) removeCryptoKey(clientID string) {
	a.cryptoMgr.RemoveKey(clientID)
	a.cryptoCtx.Store(nil)
}

func (a *Agent) refreshCryptoContext(clientID string) {
	a.cryptoCtx.Store(a.cryptoMgr.ContextFor(clientID))
}

func (a *Agent) contextForEncryption(clientID string) *common.CryptoContext {
	if ctx := a.cryptoCtx.Load(); ctx != nil {
		return ctx
	}
	return a.cryptoMgr.ContextFor(clientID)
}

// decryptTunnelBytes 解密一帧；aad 为 nil 表示 v1 帧。原地解密，避免每帧
// 明文分配与拷贝。
func (a *Agent) decryptTunnelBytes(data, aad []byte) ([]byte, error) {
	if !a.isEncryptionEnabled() {
		return data, nil
	}
	ctx := a.contextForEncryption(a.GetClientID())
	if ctx == nil {
		return nil, fmt.Errorf("encryption key not found for client: %s", a.GetClientID())
	}
	return ctx.DecryptInPlaceAAD(data, aad)
}
