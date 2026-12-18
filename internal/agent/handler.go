package agent

import (
	"fmt"
	"log/slog"

	"goremote/internal/common"
)

type Handler struct {
	agent *Agent
}

func NewHandler(agent *Agent) *Handler {
	return &Handler{agent: agent}
}

func (h *Handler) Handle(msg *common.Message) error {
	switch msg.Type {
	case "register_ok":
		return h.handleRegisterOK(msg)
	case "register_fail":
		return h.handleRegisterFail(msg)
	case "register_update":
		return h.handleRegisterUpdate(msg)
	case "device_deleted":
		return h.handleDeviceDeleted(msg)
	case "pong":
		return nil
	case "tunnel_open":
		return h.handleTunnelOpen(msg)
	case "tunnel_close":
		return h.handleTunnelClose(msg)
	case "tunnel_data_bin":
		return h.handleTunnelDataBinary(msg)
	default:
		return fmt.Errorf("unknown message type: %s", msg.Type)
	}
}

func (h *Handler) handleRegisterOK(msg *common.Message) error {
	// 工作态收到 register_ok 只可能是旧消息重放（握手/审批路径直接调
	// processRegisterOK，不经过这里）：拒绝并让连接重连重新走握手。
	return fmt.Errorf("unexpected register_ok in working state")
}

func (h *Handler) handleRegisterFail(msg *common.Message) error {
	var payload common.RegisterFailPayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return err
	}

	slog.Error("registration failed", "reason", payload.Reason)
	return fmt.Errorf("registration failed: %s", payload.Reason)
}

func (h *Handler) handleRegisterUpdate(msg *common.Message) error {
	var payload common.RegisterUpdatePayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return err
	}

	identity := h.agent.identity
	if identity == nil {
		return nil
	}
	clientID := payload.ClientID
	if clientID == "" {
		clientID = identity.ClientID
	}
	if err := h.agent.verifyServerKeySignature(clientID, payload.EncEnabled, payload.ServerDHPubkey, payload.EncKeyEncrypted, payload.ServerSignPubkey, payload.ServerSignature, payload.Timestamp); err != nil {
		return err
	}
	if clientID != "" && identity.ClientID != "" && clientID != identity.ClientID {
		return fmt.Errorf("register_update client_id mismatch: got %q, expected %q", clientID, identity.ClientID)
	}

	if !payload.EncEnabled {
		h.agent.encEnabled.Store(false)
		identity.EncEnabled = false
		identity.EncKey = ""
		h.agent.removeCryptoKey(clientID)
		if err := identity.Save(h.agent.config.IdentityDir); err != nil {
			slog.Error("failed to save identity after update", "error", err)
		}
		return nil
	}
	if err := h.agent.requireNegotiatedAAD(); err != nil {
		return err
	}

	if payload.EncKeyEncrypted != "" && payload.ServerDHPubkey != "" && identity.DeviceDHPrivkey != "" {
		encKey, err := identity.DecryptEncKey(payload.EncKeyEncrypted, payload.ServerDHPubkey)
		if err != nil {
			return fmt.Errorf("decrypt updated enc_key: %w", err)
		}
		identity.EncKey = common.EncodeBytes(encKey)
		identity.EncEnabled = true
		if err := h.agent.setCryptoKey(clientID, encKey); err != nil {
			return fmt.Errorf("update encryption key: %w", err)
		}
		h.agent.encEnabled.Store(true)
		slog.Info("encryption key updated")
	} else if payload.EncKeyEncrypted != "" || payload.ServerDHPubkey != "" {
		return fmt.Errorf("cannot decrypt updated enc_key: missing device DH private key")
	} else if h.agent.cryptoMgr.HasKey(clientID) {
		identity.EncEnabled = true
		h.agent.refreshCryptoContext(clientID)
		h.agent.encEnabled.Store(true)
	} else {
		return fmt.Errorf("server enabled encryption but sent no key")
	}

	if err := identity.Save(h.agent.config.IdentityDir); err != nil {
		slog.Error("failed to save identity after update", "error", err)
	}

	return nil
}

func (h *Handler) handleDeviceDeleted(msg *common.Message) error {
	h.agent.clearRegistration()
	slog.Warn("device deleted by admin, will need to re-register")
	return fmt.Errorf("device deleted by admin")
}

func (h *Handler) handleTunnelOpen(msg *common.Message) error {
	var payload common.TunnelOpenPayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return err
	}

	slog.Info("tunnel open request",
		"tunnel_id", payload.TunnelID,
		"local_addr", payload.LocalAddr,
		"local_port", payload.LocalPort,
		"protocol", payload.Protocol)

	h.agent.tunnelManager.CreateTunnel(
		payload.TunnelID,
		payload.LocalAddr,
		payload.LocalPort,
		payload.Protocol,
	)
	return nil
}

func (h *Handler) handleTunnelClose(msg *common.Message) error {
	var payload common.TunnelClosePayload
	if err := common.DecodeStrictJSON(msg.Payload, &payload); err != nil {
		return err
	}

	slog.Info("tunnel close request", "tunnel_id", payload.TunnelID)
	return h.agent.tunnelManager.CloseTunnel(payload.TunnelID)
}

func (h *Handler) handleTunnelDataBinary(msg *common.Message) error {
	payload := msg.BinaryData
	if payload == nil {
		return fmt.Errorf("missing binary tunnel payload")
	}
	if len(payload.Data) > common.TunnelChunkSize+common.TunnelEncryptionOverhead {
		return fmt.Errorf("tunnel payload too large: %d bytes", len(payload.Data))
	}

	aadEncrypted := h.agent.isEncryptionEnabled() && h.agent.aadEnabled()
	if aadEncrypted {
		wantVersion := common.TunnelFrameVersionAAD
		if h.agent.SeqEnabled() {
			wantVersion = common.TunnelFrameVersionAADSeq
		}
		if payload.Version != wantVersion {
			return common.ErrTunnelAADRequired
		}
	} else if payload.Version != common.TunnelFrameVersionLegacy {
		return common.ErrTunnelAADUnexpected
	}

	if h.agent.SeqEnabled() && aadEncrypted {
		if payload.Direction != common.TunnelFrameDirectionServerToAgent {
			return common.ErrTunnelFrameSequence
		}
		if payload.Seq != h.agent.InboundSeq()+1 {
			return common.ErrTunnelFrameSequence
		}
	}

	if payload.IsEOF && len(payload.Data) == 0 {
		if aadEncrypted {
			return common.ErrTunnelAADRequired
		}
		h.agent.tunnelManager.CloseLocalConn(payload.ConnID)
		return nil
	}

	data, err := h.agent.decryptTunnelBytes(payload.Data, payload.AAD())
	if err != nil {
		h.agent.tunnelManager.CloseLocalConn(payload.ConnID)
		return fmt.Errorf("decrypt failed: %w", err)
	}
	if h.agent.SeqEnabled() && aadEncrypted {
		h.agent.SetInboundSeq(payload.Seq)
	}

	h.agent.tunnelManager.Dispatch(payload.ConnID, payload.TunnelID, data, payload.IsEOF)
	return nil
}
