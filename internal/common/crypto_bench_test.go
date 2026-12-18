package common

import (
	"bytes"
	"testing"
)

func BenchmarkEncryptToAAD32KB(b *testing.B) {
	ctx, err := NewCryptoContextFromKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		b.Fatal(err)
	}
	plain := bytes.Repeat([]byte("a"), 32*1024)
	dst := make([]byte, 3+12) // room for nonce
	aad := []byte("header-aad")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := ctx.EncryptToAAD(dst[:0], plain, aad)
		if err != nil {
			b.Fatal(err)
		}
		_ = out
	}
}

func BenchmarkDecryptInPlaceAAD32KB(b *testing.B) {
	ctx, err := NewCryptoContextFromKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		b.Fatal(err)
	}
	plain := bytes.Repeat([]byte("a"), 32*1024)
	aad := []byte("header-aad")
	enc, err := ctx.EncryptToAAD(nil, plain, aad)
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, len(enc))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(buf, enc)
		if _, err := ctx.DecryptInPlaceAAD(buf, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeBinaryTunnelFrameV3(b *testing.B) {
	tunnelID, connID := "tunnel-12345678", "tunnel-12345678-conn-uuid"
	data := bytes.Repeat([]byte("x"), 32*1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frame, payload, err := NewBinaryTunnelDataFrameV3(tunnelID, connID, len(data), false, 1, TunnelFrameDirectionAgentToServer)
		if err != nil {
			b.Fatal(err)
		}
		copy(payload, data)
		_ = frame
	}
}
