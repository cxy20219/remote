package common

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"strings"
	"testing"
)

func TestTunnelFrameV3RoundTripAndAADBinding(t *testing.T) {
	ctx, err := NewCryptoContextFromKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatalf("NewCryptoContextFromKey: %v", err)
	}
	data := []byte("hello v3")
	frame, payload, err := NewBinaryTunnelDataFrameV3("tunnel-1", "conn-1", len(data)+TunnelEncryptionOverhead, false, 1, TunnelFrameDirectionAgentToServer)
	if err != nil {
		t.Fatalf("NewBinaryTunnelDataFrameV3: %v", err)
	}
	ciphertext, err := ctx.EncryptToAAD(payload, data, frame)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	full := frame[:len(frame)+len(ciphertext)]
	decoded, err := DecodeBinaryTunnelDataFrame(full)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Version != TunnelFrameVersionAADSeq || decoded.Seq != 1 || decoded.Direction != TunnelFrameDirectionAgentToServer {
		t.Fatalf("decoded v3 header = version %d seq %d dir %d", decoded.Version, decoded.Seq, decoded.Direction)
	}
	plaintext, err := ctx.DecryptInPlaceAAD(decoded.Data, decoded.AAD())
	if err != nil || !bytes.Equal(plaintext, data) {
		t.Fatalf("decrypt v3 = %q err=%v", plaintext, err)
	}

	// 篡改序号/方向必须导致 GCM 认证失败。
	for _, mutate := range []func([]byte){
		func(b []byte) { binary.BigEndian.PutUint64(b[10:18], 2) },
		func(b []byte) { b[18] = TunnelFrameDirectionServerToAgent },
	} {
		tampered := append([]byte(nil), full...)
		mutate(tampered)
		changed, err := DecodeBinaryTunnelDataFrame(tampered)
		if err != nil {
			continue
		}
		if _, err := ctx.DecryptInPlaceAAD(changed.Data, changed.AAD()); err == nil {
			t.Fatal("tampered v3 header byte must fail AAD authentication")
		}
	}
}

func TestDecodeTunnelFrameV3RejectsZeroSeqOrBadDirection(t *testing.T) {
	frame, _, err := NewBinaryTunnelDataFrameV3("t", "c", 0, false, 1, TunnelFrameDirectionServerToAgent)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	zeroSeq := append([]byte(nil), frame...)
	for i := 10; i < 18; i++ {
		zeroSeq[i] = 0
	}
	if _, err := DecodeBinaryTunnelDataFrame(zeroSeq); err == nil {
		t.Fatal("seq=0 must be rejected")
	}
	badDirection := append([]byte(nil), frame...)
	badDirection[18] = 9
	if _, err := DecodeBinaryTunnelDataFrame(badDirection); err == nil {
		t.Fatal("invalid direction must be rejected")
	}
}

func TestDecodeStrictJSONRejectsDuplicateKeysAndNull(t *testing.T) {
	var dst map[string]any
	if err := DecodeStrictJSON([]byte(`null`), &dst); err == nil {
		t.Fatal("top-level null must be rejected")
	}
	if err := DecodeStrictJSON([]byte(`{"a":1,"a":2}`), &dst); err == nil {
		t.Fatal("duplicate exact key must be rejected")
	}
	if err := DecodeStrictJSON([]byte(`{"a":1,"A":2}`), &dst); err == nil {
		t.Fatal("case-variant duplicate key must be rejected")
	}
	if err := DecodeStrictJSON([]byte(`{"a":1,"b":{"c":1,"C":2}}`), &dst); err == nil {
		t.Fatal("nested duplicate key must be rejected")
	}
	if err := DecodeStrictJSON([]byte(`{"a":1,"b":[1,2]}`), &dst); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
}

func TestDeviceRegistrationSignatureBindsFields(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ts := int64(1700000000)
	sig := SignDeviceRegistration(priv, "pub-a", "dh-a", "host-a", "linux", ts)
	if !VerifyDeviceRegistration(pub, "pub-a", "dh-a", "host-a", "linux", ts, sig) {
		t.Fatal("valid registration signature must verify")
	}
	if VerifyDeviceRegistration(pub, "pub-a", "dh-b", "host-a", "linux", ts, sig) {
		t.Fatal("changing DH pubkey must invalidate signature")
	}
	if VerifyDeviceRegistration(pub, "pub-a", "dh-a", "host-b", "linux", ts, sig) {
		t.Fatal("changing hostname must invalidate signature")
	}
}

func TestDecryptInPlaceAADDoesNotAllocateNewPlaintext(t *testing.T) {
	ctx, err := NewCryptoContextFromKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("ctx: %v", err)
	}
	data := []byte(strings.Repeat("x", 1024))
	ciphertext, err := ctx.EncryptToAAD(nil, data, []byte("aad"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	plain, err := ctx.DecryptInPlaceAAD(ciphertext, []byte("aad"))
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(plain, data) {
		t.Fatal("plaintext mismatch")
	}
	no := 12
	if &plain[0] != &ciphertext[no] {
		t.Fatal("DecryptInPlaceAAD should return plaintext aliasing the input buffer's ciphertext area")
	}
}
