package agent

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"goremote/internal/common"
)

func TestVerifyServerKeySignatureRequiresSignatureForEncryption(t *testing.T) {
	a := &Agent{identity: &AgentIdentity{}}
	if err := a.verifyServerKeySignature("client-1", true, "", "", "", "", 0); err == nil {
		t.Fatal("missing server signature must be rejected when encryption is requested")
	}
	if err := a.verifyServerKeySignature("client-1", false, "dh", "", "", "", 0); err == nil {
		t.Fatal("missing server signature must be rejected when key material is present")
	}
	if err := a.verifyServerKeySignature("client-1", false, "", "", "", "", 0); err != nil {
		t.Fatalf("legacy plaintext response without signature should still be accepted: %v", err)
	}
}

func TestVerifyServerKeySignatureFreshRejectsReplay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	agent := &Agent{
		identity:  &AgentIdentity{},
		connector: &Connector{serverCaps: []string{common.CapKeyFresh}},
	}
	now := time.Now().Unix()
	sig, err := common.SignServerKeyPayloadFresh(priv, "client-1", false, "", "", now)
	if err != nil {
		t.Fatalf("SignServerKeyPayloadFresh: %v", err)
	}
	pubHex := common.EncodePublicKey(pub)
	sigHex := common.EncodeBytes(sig)
	if err := agent.verifyServerKeySignature("client-1", false, "", "", pubHex, sigHex, now); err != nil {
		t.Fatalf("valid fresh signature rejected: %v", err)
	}
	if err := agent.verifyServerKeySignature("client-1", false, "", "", pubHex, sigHex, now); err == nil {
		t.Fatal("replayed fresh signature must be rejected")
	}
	if err := agent.handler.Handle(&common.Message{Type: "register_ok", Payload: []byte(`{"client_id":"client-1","enc_enabled":false}`)}); err == nil && agent.handler != nil {
		t.Fatal("working-state register_ok must be rejected")
	}
}

func TestAgentTunnelDataV3SequenceAndDirection(t *testing.T) {
	agent := newAADTestAgent(t)
	agent.connector.mu.Lock()
	agent.connector.aad = true
	agent.connector.seqEnabled = true
	agent.connector.mu.Unlock()

	key := bytes.Repeat([]byte{3}, 32)
	ctx, err := common.NewCryptoContextFromKey(key)
	if err != nil {
		t.Fatalf("ctx: %v", err)
	}
	makeFrame := func(t *testing.T, seq uint64, dir byte, data []byte) *common.BinaryTunnelData {
		t.Helper()
		frame, payload, err := common.NewBinaryTunnelDataFrameV3("tunnel-1", "conn-1", len(data)+common.TunnelEncryptionOverhead, false, seq, dir)
		if err != nil {
			t.Fatalf("build v3: %v", err)
		}
		enc, err := ctx.EncryptToAAD(payload, data, frame)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		decoded, err := common.DecodeBinaryTunnelDataFrame(frame[:len(frame)+len(enc)])
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return decoded
	}

	data := []byte("ssh bytes")
	msg := func(p *common.BinaryTunnelData) *common.Message {
		return &common.Message{Type: "tunnel_data_bin", BinaryData: p}
	}
	if err := agent.handler.handleTunnelDataBinary(msg(makeFrame(t, 1, common.TunnelFrameDirectionServerToAgent, data))); err != nil {
		t.Fatalf("seq 1 valid frame rejected: %v", err)
	}
	if err := agent.handler.handleTunnelDataBinary(msg(makeFrame(t, 1, common.TunnelFrameDirectionServerToAgent, data))); !errors.Is(err, common.ErrTunnelFrameSequence) {
		t.Fatalf("replayed seq 1 error = %v, want ErrTunnelFrameSequence", err)
	}
	if err := agent.handler.handleTunnelDataBinary(msg(makeFrame(t, 2, common.TunnelFrameDirectionAgentToServer, data))); !errors.Is(err, common.ErrTunnelFrameSequence) {
		t.Fatalf("reflected direction error = %v, want ErrTunnelFrameSequence", err)
	}
	if err := agent.handler.handleTunnelDataBinary(msg(makeFrame(t, 2, common.TunnelFrameDirectionServerToAgent, data))); err != nil {
		t.Fatalf("seq 2 valid frame rejected: %v", err)
	}
}
